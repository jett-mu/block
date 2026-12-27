"""The unlock page on 127.0.0.1:8081. All checking happens here, not in the browser."""
import asyncio
import json
import os

from . import sites
from .httputil import BadRequest, content_length, read_head, response
from .unlock import Refused, describe_minutes

SECURITY = ("Content-Security-Policy: default-src 'none'; style-src 'self'; "
            "script-src 'self'; connect-src 'self'; form-action 'none'; "
            "base-uri 'none'; frame-ancestors 'none'",
            "X-Content-Type-Options: nosniff", "Referrer-Policy: no-referrer")

FILES = {"/": ("index.html", "text/html; charset=utf-8"),
         "/advanced": ("advanced.html", "text/html; charset=utf-8"),
         "/style.css": ("style.css", "text/css; charset=utf-8"),
         "/page.js": ("page.js", "text/javascript; charset=utf-8")}


class Page:
    def __init__(self, unlocker, default_minutes, on_change=lambda: None, port=8081,
                 mode="allowlist"):
        self.unlocker, self.default_minutes = unlocker, default_minutes
        self.on_change, self.port = on_change, port
        self.locked_text = ("Games and social sites are blocked" if mode == "blocklist"
                            else "Only allowed sites will load")
        self.files = {}
        for path, (name, kind) in FILES.items():
            with open(os.path.join(os.path.dirname(__file__), "web", name), encoding="utf-8") as handle:
                self.files[path] = (handle.read(), kind)

    async def start(self):
        server = await asyncio.start_server(self.handle, "127.0.0.1", self.port)
        self.port = server.sockets[0].getsockname()[1]
        return server

    def status(self):
        unblocked, blocked = self.unlocker.site_changes()

        def shown(changes):
            return [{"name": sites.label(d), "remaining": round(left, 1)}
                    for d, left in changes.items() if sites.label(d)]
        return {"unblocked": shown(unblocked), "blocked": shown(blocked),
                "choices": list(sites.BUNDLES),
                "remaining": round(self.unlocker.remaining(), 1),
                "locked_text": self.locked_text,
                "default_minutes": self.default_minutes,
                "max_text": describe_minutes(self.unlocker.max_minutes)}

    async def handle(self, reader, writer):
        try:
            try:
                reply = await self._reply(reader)
            except (BadRequest, asyncio.IncompleteReadError, asyncio.TimeoutError):
                reply = response("400 Bad Request", "Bad request", extra=SECURITY)
            if reply:
                writer.write(reply)
                await writer.drain()
        except OSError:
            pass
        finally:
            writer.close()

    async def _reply(self, reader):
        head = await read_head(reader)
        if head is None:
            return None
        hosts = ("127.0.0.1:%d" % self.port, "localhost:%d" % self.port)
        # Another site must not be able to reach this page through DNS tricks...
        if head.get("host").lower() not in hosts:
            return response("403 Forbidden", "Wrong address", extra=SECURITY)
        if head.method == "GET" and head.target in self.files:
            return response("200 OK", *self.files[head.target], extra=SECURITY)
        if head.method == "GET" and head.target == "/status":
            return self._json("200 OK", self.status())
        if head.method == "POST" and head.target in ("/unlock", "/lock"):
            # ...or submit guesses from someone's browser to trigger lockouts.
            if (head.get("origin") not in ["http://" + h for h in hosts]
                    or head.get("content-type").split(";")[0].strip() != "application/json"):
                return response("403 Forbidden", "Use the unlock page", extra=SECURITY)
            length = content_length(head)
            if length > 4096:
                raise BadRequest("too large")
            raw = await asyncio.wait_for(reader.readexactly(length), 10)
            try:
                data = json.loads(raw)
            except ValueError:
                raise BadRequest("bad JSON")
            if not isinstance(data, dict):
                raise BadRequest("bad JSON")
            if head.target == "/lock":
                self.unlocker.lock()
                self.on_change()
                return self._json("200 OK", self.status())
            length_args = (data.get("minutes"), data.get("until"))
            action = data.get("action")
            try:
                if action == "unlock":
                    self.unlocker.unlock(data.get("code"), *length_args)
                else:
                    self.unlocker.change_sites(data.get("code"), action, data.get("sites"), *length_args)
            except Refused as error:
                return self._json("403 Forbidden", {"error": str(error)})
            self.on_change()
            return self._json("200 OK", self.status())
        return response("404 Not Found", "Not found", extra=SECURITY)

    def _json(self, status, data):
        return response(status, json.dumps(data), "application/json", SECURITY)
