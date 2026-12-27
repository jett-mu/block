"""Strict, minimal HTTP/1.x request-head parsing shared by the proxy and page."""
import asyncio
import re

MAX_HEAD = 64 * 1024
HEAD_TIMEOUT = 30
_TOKEN = re.compile(r"^[!#$%&'*+.^_`|~0-9A-Za-z-]+$")


class BadRequest(Exception):
    pass


class Head:
    def __init__(self, method, target, version, headers):
        self.method, self.target, self.version, self.headers = method, target, version, headers

    def get_all(self, name):
        return [value for key, value in self.headers if key.lower() == name]

    def get(self, name, default=""):
        values = self.get_all(name)
        if len(values) > 1:
            raise BadRequest("repeated header")
        return values[0] if values else default


async def read_head(reader):
    """Return a Head, or None if the client closed without sending one."""
    try:
        raw = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), HEAD_TIMEOUT)
    except asyncio.IncompleteReadError as error:
        if not error.partial:
            return None
        raise BadRequest("incomplete request")
    except (asyncio.LimitOverrunError, asyncio.TimeoutError):
        raise BadRequest("request too large or slow")
    lines = raw[:-4].decode("latin-1").split("\r\n")
    if any(c in line for line in lines for c in "\r\n\0"):
        raise BadRequest("illegal character")
    parts = lines[0].split(" ")
    if len(parts) != 3 or not _TOKEN.match(parts[0]) or parts[2] not in ("HTTP/1.0", "HTTP/1.1"):
        raise BadRequest("bad request line")
    headers = []
    for line in lines[1:]:
        name, colon, value = line.partition(":")
        if not colon or not _TOKEN.match(name):
            raise BadRequest("bad header")
        headers.append((name, value.strip()))
    return Head(parts[0], parts[1], parts[2], headers)


def content_length(head):
    value = head.get("content-length", "0")
    if not re.match(r"^[0-9]{1,18}$", value):
        raise BadRequest("bad content length")
    return int(value)


def response(status, body, content_type="text/html; charset=utf-8", extra=()):
    if isinstance(body, str):
        body = body.encode("utf-8")
    lines = ["HTTP/1.1 " + status, "Content-Type: " + content_type,
             "Content-Length: %d" % len(body), "Cache-Control: no-store", "Connection: close"]
    lines.extend(extra)
    return ("\r\n".join(lines) + "\r\n\r\n").encode("latin-1") + body
