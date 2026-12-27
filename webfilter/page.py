"""The unlock page on 127.0.0.1:8081. All checking happens here, not in the browser."""
import asyncio
import json
import os

from .httputil import BadRequest, content_length, read_head, response
from .unlock import Refused, describe_minutes

SECURITY = ("Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; "
            "script-src 'unsafe-inline'; connect-src 'self'; form-action 'none'; "
            "base-uri 'none'; frame-ancestors 'none'",
            "X-Content-Type-Options: nosniff", "Referrer-Policy: no-referrer")


class Page:
    def __init__(self, unlocker, default_minutes, on_unlock=lambda: None, port=8081,
                 mode="allowlist"):
        self.unlocker, self.default_minutes = unlocker, default_minutes
        self.on_unlock, self.port = on_unlock, port
        self.locked_text = ("Games and social sites are blocked" if mode == "blocklist"
                            else "Only allowed sites will load")
        with open(os.path.join(os.path.dirname(__file__), "page.html"), encoding="utf-8") as handle:
            self.html = handle.read()

    async def start(self):
        server = await asyncio.start_server(self.handle, "127.0.0.1", self.port)
        self.port = server.sockets[0].getsockname()[1]
        return server

    def status(self):
        return {"remaining": round(self.unlocker.remaining(), 1),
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
        if head.method == "GET" and head.target == "/":
            return response("200 OK", self.html, extra=SECURITY)
        if head.method == "GET" and head.target == "/status":
            return self._json("200 OK", self.status())
        if head.method == "POST" and head.target == "/unlock":
            # ...or submit guesses from someone's browser to trigger lockouts.
            if (head.get("origin") not in ["http://" + h for h in hosts]
                    or head.get("content-type").split(";")[0].strip() != "application/json"):
                return response("403 Forbidden", "Use the unlock page", extra=SECURITY)
            length = content_length(head)
            if length > 1024:
                raise BadRequest("too large")
            raw = await asyncio.wait_for(reader.readexactly(length), 10)
            try:
                data = json.loads(raw)
            except ValueError:
                raise BadRequest("bad JSON")
            if not isinstance(data, dict):
                raise BadRequest("bad JSON")
            try:
                self.unlocker.unlock(data.get("code"), data.get("minutes"), data.get("until"))
            except Refused as error:
                return self._json("403 Forbidden", {"error": str(error)})
            self.on_unlock()
            return self._json("200 OK", self.status())
        return response("404 Not Found", "Not found", extra=SECURITY)

    def _json(self, status, data):
        return response(status, json.dumps(data), "application/json", SECURITY)
