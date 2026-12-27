import asyncio
import os
import tempfile
import unittest

from webfilter.allowlist import Allowlist, AllowlistFile
from webfilter.proxy import Proxy


class AllowlistTests(unittest.TestCase):
    def setUp(self):
        self.a = Allowlist.parse("classroom.google.com\n*.gstatic.com # note\n203.0.113.9\n")

    def test_exact_and_wildcard(self):
        for host in ("classroom.google.com", "CLASSROOM.google.com.", "ssl.gstatic.com",
                     "a.b.gstatic.com", "203.0.113.9"):
            self.assertTrue(self.a.allows(host), host)
        for host in ("google.com", "x.classroom.google.com", "gstatic.com", "evilgstatic.com",
                     "gstatic.com.evil.com", "classroom.google.com.evil.com", "203.0.113.90",
                     "", "a..gstatic.com", "evil.com/.gstatic.com", "evil.com@a.gstatic.com"):
            self.assertFalse(self.a.allows(host), host)

    def test_bad_entries_are_reported_and_ignored(self):
        a = Allowlist.parse("*\n*.com\nfoo.*.com\nhttps://x.com/\ngood.org")
        self.assertEqual(len(a.errors), 4)
        self.assertEqual(a.exact, {"good.org"})
        self.assertFalse(a.allows("x.com"))

    def test_shipped_file(self):
        path = os.path.join(os.path.dirname(__file__), "..", "allowlist.txt")
        a = AllowlistFile(path).get()
        self.assertEqual(a.errors, [])
        self.assertEqual(a.exact, {"classroom.google.com", "accounts.google.com"})
        self.assertEqual(a.wildcards, {"gstatic.com"})

    def test_reload_and_missing_file_allows_nothing(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "a.txt")
            with open(path, "w") as f:
                f.write("one.org\n")
            source = AllowlistFile(path)
            self.assertTrue(source.get().allows("one.org"))
            with open(path, "w") as f:
                f.write("two.example.org\n")
            self.assertFalse(source.get().allows("one.org"))
            self.assertTrue(source.get().allows("two.example.org"))
            os.unlink(path)
            self.assertFalse(source.get().allows("two.example.org"))


class ProxyTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.unlocked = False
        self.refused = []
        self.received = []
        self.origin = await asyncio.start_server(self.serve_origin, "127.0.0.1", 0)
        self.port = self.origin.sockets[0].getsockname()[1]
        # Tests can't bind 80/443, so treat the origin's port as a web port.
        import webfilter.proxy as module
        self.saved, module.LOCKED_PORTS = module.LOCKED_PORTS, (self.port,)
        self.module = module
        self.allow = Allowlist.parse("127.0.0.1")
        self.proxy = Proxy(lambda: self.allow, lambda: self.unlocked, self.refused.append)
        self.server = await self.proxy.start(port=0)
        self.proxy_port = self.server.sockets[0].getsockname()[1]

    async def asyncTearDown(self):
        self.module.LOCKED_PORTS = self.saved
        self.server.close()
        self.origin.close()

    async def serve_origin(self, reader, writer):
        try:
            data = await reader.readuntil(b"\r\n\r\n")
            self.received.append(data)
            if b"X-Echo" in data:
                while True:
                    writer.write(await reader.readexactly(1))
            if b"Content-Length: 5" in data:
                self.received.append(await reader.readexactly(5))
            if b"chunked" in data:
                self.received.append(await reader.readuntil(b"0\r\n\r\n"))
            writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi")
            await writer.drain()
        except (asyncio.IncompleteReadError, OSError):
            pass
        finally:
            writer.close()

    async def ask(self, text):
        reader, writer = await asyncio.open_connection("127.0.0.1", self.proxy_port)
        writer.write(text.encode())
        data = await asyncio.wait_for(reader.read(), 5)
        writer.close()
        return data

    async def tunnel(self, host="127.0.0.1"):
        reader, writer = await asyncio.open_connection("127.0.0.1", self.proxy_port)
        writer.write(("CONNECT %s:%d HTTP/1.1\r\n\r\n" % (host, self.port)).encode())
        self.assertIn(b" 200 ", await reader.readuntil(b"\r\n\r\n"))
        writer.write(b"GET / HTTP/1.1\r\nX-Echo: 1\r\n\r\nA")
        self.assertEqual(await asyncio.wait_for(reader.readexactly(1), 5), b"A")
        return reader, writer

    async def test_connect_refused_and_logged(self):
        self.assertIn(b" 403 ", await self.ask("CONNECT evil.com:443 HTTP/1.1\r\n\r\n"))
        self.assertEqual(self.refused, ["evil.com"])

    async def test_other_ports_refused_when_locked(self):
        self.assertIn(b" 403 ", await self.ask("CONNECT 127.0.0.1:22 HTTP/1.1\r\n\r\n"))

    async def test_allowed_connect_not_logged(self):
        _, writer = await self.tunnel()
        writer.close()
        self.assertEqual(self.refused, [])

    async def test_plain_http_rewrites_host_and_closes(self):
        reply = await self.ask("GET http://127.0.0.1:%d/a?b=1 HTTP/1.1\r\nHost: evil.com\r\n"
                               "Proxy-Connection: keep-alive\r\n\r\n"
                               "GET / HTTP/1.1\r\nHost: evil.com\r\n\r\n" % self.port)
        self.assertTrue(reply.endswith(b"hi"))
        self.assertEqual(len(self.received), 1)
        self.assertTrue(self.received[0].startswith(b"GET /a?b=1 HTTP/1.1\r\n"))
        self.assertNotIn(b"evil.com", self.received[0])
        self.assertNotIn(b"Proxy-Connection", self.received[0])

    async def test_bodies(self):
        url = "http://127.0.0.1:%d/" % self.port
        await self.ask("POST %s HTTP/1.1\r\nContent-Length: 5\r\n\r\nhello" % url)
        self.assertEqual(self.received[1], b"hello")
        await self.ask("POST %s HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n" % url)
        self.assertEqual(self.received[3], b"3\r\nabc\r\n0\r\n\r\n")

    async def test_malformed_requests(self):
        for text in ("GET / HTTP/1.1\r\n\r\n", "CONNECT evil.com HTTP/1.1\r\n\r\n",
                     "GET http://127.0.0.1@evil.com/ HTTP/1.1\r\n\r\n",
                     "GET http://evil.com\\.gstatic.com/ HTTP/1.1\r\n\r\n",
                     "GET https://127.0.0.1/ HTTP/1.1\r\n\r\n",
                     "POST http://127.0.0.1:%d/ HTTP/1.1\r\nContent-Length: 5\r\n"
                     "Transfer-Encoding: chunked\r\n\r\n" % self.port):
            self.assertIn(b" 400 ", await self.ask(text), text)

    async def test_relock_closes_only_forbidden_connections(self):
        self.unlocked = True
        self.allow = Allowlist.parse("localhost")
        kept_r, kept_w = await self.tunnel("localhost")
        cut_r, cut_w = await self.tunnel("127.0.0.1")
        self.proxy.close_forbidden()
        self.assertEqual(len(self.proxy.connections), 2)
        self.unlocked = False
        self.proxy.close_forbidden()
        with self.assertRaises((asyncio.IncompleteReadError, ConnectionError)):
            await asyncio.wait_for(cut_r.readexactly(1), 5)
        kept_w.write(b"B")
        self.assertEqual(await asyncio.wait_for(kept_r.readexactly(1), 5), b"B")
        kept_w.close()
        cut_w.close()
