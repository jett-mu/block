"""The unprivileged service: proxy, unlock page, and the link to the firewall helper."""
import asyncio
import logging
import logging.handlers
import sys
import time

from . import files
from .allowlist import ListFile, Rules
from .page import Page
from .proxy import Proxy
from .unlock import Unlocker

REPEAT_SECONDS = 60


def log(message):
    print(time.strftime("%Y-%m-%d %H:%M:%S"), message, file=sys.stderr, flush=True)


class RefusedLog:
    """Logs refused domains only, at most once a minute each."""

    def __init__(self, path, clock=time.monotonic):
        self.clock, self.recent = clock, {}
        self.logger = logging.Logger("refused")
        handler = logging.handlers.RotatingFileHandler(path, maxBytes=1000000, backupCount=3)
        handler.setFormatter(logging.Formatter("%(asctime)s %(message)s", "%Y-%m-%d %H:%M:%S"))
        self.logger.addHandler(handler)

    def __call__(self, host):
        now = self.clock()
        if now - self.recent.get(host, -REPEAT_SECONDS) < REPEAT_SECONDS:
            return
        if len(self.recent) > 1000:
            self.recent = {h: t for h, t in self.recent.items() if now - t < REPEAT_SECONDS}
        self.recent[host] = now
        self.logger.info(host)


class HelperLink:
    """Keeps the firewall in step with the unlock. The helper locks by itself
    when this connection drops or the time runs out."""

    def __init__(self, path):
        self.path = path
        self.stream = None
        self.sent = None  # end time the helper was last told about
        self.healthy = True

    async def sync(self, remaining, end):
        wanted = end if remaining > 0 else None
        if wanted == self.sent and not (self.stream and self.stream[0].at_eof()):
            return
        try:
            if self.stream is None or self.stream[0].at_eof():
                self.drop()
                if wanted is None:
                    return  # nothing to say: a dropped link already means locked
                self.stream = await asyncio.wait_for(asyncio.open_unix_connection(self.path), 5)
            reader, writer = self.stream
            writer.write(b"open %d\n" % max(1, int(remaining)) if wanted else b"lock\n")
            if await asyncio.wait_for(reader.readline(), 15) != b"ok\n":
                raise OSError("helper refused")
            self.sent = wanted
            self.healthy = True
        except (OSError, ValueError, asyncio.TimeoutError):
            self.drop()
            if self.healthy:
                log("firewall helper not answering; non-browser apps stay blocked")
            self.healthy = False

    def drop(self):
        if self.stream:
            self.stream[1].close()
        self.stream = None
        self.sent = None


async def serve():
    config = files.load_config()
    unlocker = Unlocker(files.SECRET, files.STATE, config["max_unlock_minutes"], log)
    rules = Rules(config["mode"], ListFile(files.ALLOWLIST, log), ListFile(files.BLOCKLIST, log))
    proxy = Proxy(rules, unlocker.is_unlocked, RefusedLog(files.REFUSED_LOG),
                  unlocker.site_override)
    link = HelperLink(files.SOCKET)
    wake = asyncio.Event()
    page = Page(unlocker, config["default_unlock_minutes"], wake.set, mode=config["mode"])
    # Error details could name an allowed site, so log only the type.
    asyncio.get_running_loop().set_exception_handler(
        lambda loop, context: log("internal error: " + type(context.get("exception")).__name__))
    servers = [await proxy.start(), await page.start()]
    log("started, locked")
    was_unlocked = False
    while all(server.is_serving() for server in servers):
        remaining = unlocker.remaining()
        if (remaining > 0) != was_unlocked:
            was_unlocked = remaining > 0
            log("unlocked" if was_unlocked else "locked")
        proxy.close_forbidden()
        await link.sync(remaining, unlocker._end)
        try:
            await asyncio.wait_for(wake.wait(), 1)
        except asyncio.TimeoutError:
            pass
        wake.clear()


def main():
    asyncio.run(serve())
    raise SystemExit("a listener stopped")  # launchd restarts us
