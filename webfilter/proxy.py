"""Filtering HTTP proxy. HTTPS is filtered by CONNECT hostname and never decrypted."""
import asyncio
import concurrent.futures
import re

from .allowlist import normalize_host
from .httputil import MAX_HEAD, BadRequest, content_length, read_head, response

LOCKED_PORTS = (80, 443)
CONNECT_TIMEOUT = 20
LOOKUP_THREADS = 128
HALF_CLOSED_TIMEOUT = 300
CHUNK = 64 * 1024
_HOP = {"connection", "proxy-connection", "keep-alive", "proxy-authorization",
        "proxy-authenticate", "te", "trailer", "upgrade", "host"}

BLOCKED_PAGE = """<!doctype html><meta charset="utf-8"><title>Site blocked</title>
<body style="font:17px system-ui;max-width:32em;margin:15vh auto;padding:0 1em">
<h1>This site is blocked</h1><p>It isn't allowed right now.</p>
<p><a href="http://127.0.0.1:8081/">Enter an unlock code</a></p>"""


def split_host_port(value, default=None):
    """Parse host[:port] or [ipv6][:port]; raise BadRequest if malformed."""
    match = re.match(r"^(\[[0-9A-Fa-f:.]+\]|[^:\[\]@/\\\s]+)(?::([0-9]{1,5}))?$", value)
    if not match:
        raise BadRequest("bad host")
    host = normalize_host(match.group(1))
    port = int(match.group(2)) if match.group(2) else default
    if host is None or port is None or not 0 < port < 65536:
        raise BadRequest("bad host")
    return host, port


class Proxy:
    def __init__(self, rules, is_unlocked, log_refused, site_override=lambda host: None):
        self.rules = rules
        self.is_unlocked = is_unlocked
        self.log_refused = log_refused
        self.site_override = site_override
        self.connections = {}  # task -> (host, port)

    def permitted(self, host, port):
        override = self.site_override(host)
        if override is False:
            return False
        if self.is_unlocked():
            return True
        return port in LOCKED_PORTS and (override is True or self.rules.allows(host))

    def close_forbidden(self):
        """Drop every open connection the current rules would refuse."""
        for task, (host, port) in list(self.connections.items()):
            if not self.permitted(host, port):
                task.cancel()

    async def start(self, host="127.0.0.1", port=8080):
        # Name lookups each hold a thread. The default pool is so small that a few
        # stuck lookups would make every other site wait.
        asyncio.get_running_loop().set_default_executor(
            concurrent.futures.ThreadPoolExecutor(LOOKUP_THREADS, "lookup"))
        return await asyncio.start_server(self.handle, host, port, limit=MAX_HEAD)

    async def handle(self, reader, writer):
        task = asyncio.current_task()
        streams = [writer]
        try:
            try:
                await self._serve(reader, writer, streams, task)
            except BadRequest:
                writer.write(response("400 Bad Request", "Bad request"))
                await writer.drain()
        except asyncio.CancelledError:
            # Cut off by close_forbidden: abort so buffered data is not delivered.
            for stream in streams:
                stream.transport.abort()
        except (OSError, asyncio.TimeoutError):
            pass
        finally:
            self.connections.pop(task, None)
            for stream in streams:
                stream.close()

    async def _serve(self, reader, writer, streams, task):
        head = await read_head(reader)
        if head is None:
            return
        tunnel = head.method == "CONNECT"
        if tunnel:
            host, port = split_host_port(head.target)
            path = None
        else:
            match = re.match(r"^http://([^/?#]+)([^#]*)", head.target, re.I)
            if not match:
                raise BadRequest("proxy requests need an absolute http URL")
            host, port = split_host_port(match.group(1), 80)
            path = match.group(2)
            if not path.startswith("/"):
                path = "/" + path
        if not self.permitted(host, port):
            self.log_refused(host)
            writer.write(response("403 Forbidden", BLOCKED_PAGE))
            await writer.drain()
            return
        # Register before connecting, so a relock during the connect also counts.
        self.connections[task] = (host, port)
        try:
            up_reader, up_writer = await asyncio.wait_for(
                asyncio.open_connection(host, port, happy_eyeballs_delay=0.25), CONNECT_TIMEOUT)
        except (OSError, asyncio.TimeoutError):
            writer.write(response("502 Bad Gateway", "Could not reach that site."))
            await writer.drain()
            return
        streams.append(up_writer)
        if tunnel:
            writer.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            await writer.drain()
            await self._run_pair(pipe(reader, up_writer), pipe(up_reader, writer))
        else:
            await self._forward(head, host, port, path, reader, writer, up_reader, up_writer)

    async def _forward(self, head, host, port, path, reader, writer, up_reader, up_writer):
        """Forward one request only, so a later one can't reuse the connection unchecked."""
        encoding = head.get("transfer-encoding").lower()
        if encoding and (encoding != "chunked" or head.get_all("content-length")):
            raise BadRequest("ambiguous body")
        length = 0 if encoding else content_length(head)
        # Host always comes from the checked URL, never from the client's header.
        shown = "[%s]" % host if ":" in host else host
        lines = ["%s %s HTTP/1.1" % (head.method, path),
                 "Host: " + (shown if port == 80 else "%s:%d" % (shown, port))]
        drop = _HOP | {n.strip().lower() for v in head.get_all("connection") for n in v.split(",")}
        drop -= {"content-length", "transfer-encoding"}
        lines += ["%s: %s" % (n, v) for n, v in head.headers if n.lower() not in drop]
        lines.append("Connection: close")
        up_writer.write(("\r\n".join(lines) + "\r\n\r\n").encode("latin-1"))
        await up_writer.drain()
        body = copy_chunked(reader, up_writer) if encoding else copy_exact(reader, up_writer, length)
        sender = asyncio.ensure_future(body)
        try:
            await pipe(up_reader, writer)
        finally:
            sender.cancel()
            await asyncio.gather(sender, return_exceptions=True)

    async def _run_pair(self, first, second):
        tasks = [asyncio.ensure_future(first), asyncio.ensure_future(second)]
        try:
            await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
            await asyncio.wait(tasks, timeout=HALF_CLOSED_TIMEOUT)
        finally:
            for task in tasks:
                task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)


async def pipe(reader, writer):
    try:
        while True:
            data = await reader.read(CHUNK)
            if not data:
                break
            writer.write(data)
            await writer.drain()
        if writer.can_write_eof():
            writer.write_eof()
    except OSError:
        writer.close()


async def copy_exact(reader, writer, length):
    while length > 0:
        data = await reader.read(min(CHUNK, length))
        if not data:
            raise BadRequest("short body")
        length -= len(data)
        writer.write(data)
        await writer.drain()


async def copy_chunked(reader, writer):
    while True:
        line = await reader.readuntil(b"\r\n")
        size_text = line[:-2].split(b";", 1)[0].strip()
        if not re.match(rb"^[0-9A-Fa-f]{1,15}$", size_text):
            raise BadRequest("bad chunk")
        size = int(size_text, 16)
        writer.write(size_text + b"\r\n")
        if size == 0:
            while await reader.readuntil(b"\r\n") != b"\r\n":
                pass  # trailers are dropped
            writer.write(b"\r\n")
            await writer.drain()
            return
        await copy_exact(reader, writer, size)
        if await reader.readexactly(2) != b"\r\n":
            raise BadRequest("bad chunk")
        writer.write(b"\r\n")
        await writer.drain()
