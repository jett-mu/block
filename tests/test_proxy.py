import asyncio
import os
import socket
import tempfile
import time
import unittest
from unittest import mock

from webfilter.allowlist import ListFile, Rules, SiteList
from webfilter.proxy import Proxy


class AllowlistTests(unittest.TestCase):
    def setUp(self):
        self.a = SiteList.parse("classroom.google.com\n*.gstatic.com # note\n203.0.113.9\n")

    def test_exact_and_wildcard(self):
        for host in ("classroom.google.com", "CLASSROOM.google.com.", "ssl.gstatic.com",
                     "a.b.gstatic.com", "203.0.113.9"):
            self.assertTrue(self.a.matches(host), host)
        for host in ("google.com", "x.classroom.google.com", "gstatic.com", "evilgstatic.com",
                     "gstatic.com.evil.com", "classroom.google.com.evil.com", "203.0.113.90",
                     "", "a..gstatic.com", "evil.com/.gstatic.com", "evil.com@a.gstatic.com"):
            self.assertFalse(self.a.matches(host), host)

    def test_bad_entries_are_reported_and_ignored(self):
        a = SiteList.parse("*\n*.com\nfoo.*.com\nhttps://x.com/\ngood.org")
        self.assertEqual(len(a.errors), 4)
        self.assertEqual(a.exact, {"good.org"})
        self.assertFalse(a.matches("x.com"))

    def test_shipped_file(self):
        path = os.path.join(os.path.dirname(__file__), "..", "allowlist.txt")
        a = ListFile(path).get()
        self.assertEqual(a.errors, [])
        self.assertEqual(a.exact, {"classroom.google.com", "accounts.google.com",
                                   "accounts.youtube.com", "spotify.com", "scdn.co", "spotifycdn.com"})
        self.assertEqual(a.wildcards, {"gstatic.com", "spotify.com", "scdn.co", "spotifycdn.com"})

    def test_reload_and_missing_file_allows_nothing(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "a.txt")
            with open(path, "w") as f:
                f.write("one.org\n")
            source = ListFile(path)
            self.assertTrue(source.get().matches("one.org"))
            with open(path, "w") as f:
                f.write("two.example.org\n")
            self.assertFalse(source.get().matches("one.org"))
            self.assertTrue(source.get().matches("two.example.org"))
            os.unlink(path)
            self.assertFalse(source.get().matches("two.example.org"))


class BlocklistTests(unittest.TestCase):
    def rules(self, mode="blocklist", allow="allowlist.txt", block="blocklist.txt"):
        root = os.path.join(os.path.dirname(__file__), "..")
        return Rules(mode, ListFile(os.path.join(root, allow)), ListFile(os.path.join(root, block)))

    def test_shipped_blocklist(self):
        rules = self.rules()
        self.assertEqual(rules.blocklist.get().errors, [])
        for host in ("roblox.com", "www.roblox.com", "WWW.ROBLOX.COM.", "www.instagram.com",
                     "vm.tiktok.com", "old.reddit.com", "x.com", "minecraft.net",
                     "sessionserver.mojang.com", "store.steampowered.com", "poki.com",
                     "www.chess.com", "www.youtube.com", "m.youtube.com", "youtu.be",
                     "rr1---sn-abc.googlevideo.com",
                     "142.250.1.1", "[2607:f8b0::1]", "bad host"):
            self.assertFalse(rules.allows(host), host)
        for host in ("classroom.google.com", "accounts.youtube.com", "open.spotify.com",
                     "docs.google.com", "www.khanacademy.org",
                     "en.wikipedia.org", "www.netflix.com.example.org", "notroblox.com", "fox.com"):
            self.assertTrue(rules.allows(host), host)

    def test_missing_blocklist_blocks_all_but_the_allowlist(self):
        rules = self.rules(block="missing.txt")
        self.assertFalse(rules.allows("en.wikipedia.org"))
        self.assertTrue(rules.allows("classroom.google.com"))

    def test_allowlist_wins_and_strict_mode(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "allow")
            with open(path, "w") as f:
                f.write("education.minecraft.net\n203.0.113.9\n")
            rules = self.rules(allow=path)
            self.assertTrue(rules.allows("education.minecraft.net"))
            self.assertTrue(rules.allows("203.0.113.9"))
            self.assertFalse(rules.allows("www.minecraft.net"))
        strict = self.rules("allowlist")
        self.assertTrue(strict.allows("classroom.google.com"))
        self.assertFalse(strict.allows("en.wikipedia.org"))

    def test_leading_dot_covers_site_and_subdomains(self):
        sites = SiteList.parse(".a.org\n.com\n.1.2.3.4")
        self.assertEqual(len(sites.errors), 2)
        self.assertTrue(sites.matches("a.org") and sites.matches("b.a.org"))
        self.assertFalse(sites.matches("ba.org"))


class ProxyTests(unittest.IsolatedAsyncioTestCase):
    def allows(self, host):  # stands in for Rules
        return self.allow.matches(host)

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
        self.allow = SiteList.parse("127.0.0.1")
        self.proxy = Proxy(self, lambda: self.unlocked, self.refused.append)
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

    async def test_stuck_lookups_do_not_hold_up_other_sites(self):
        self.unlocked = True
        real = socket.getaddrinfo

        def lookup(host, *args, **kwargs):
            if str(host).startswith("stuck"):
                time.sleep(1.5)
                raise socket.gaierror(8, "not found")
            return real(host, *args, **kwargs)
        with mock.patch("socket.getaddrinfo", lookup):
            stuck = [asyncio.ensure_future(self.ask("CONNECT stuck%d.org:443 HTTP/1.1\r\n\r\n" % i))
                     for i in range(60)]
            await asyncio.sleep(0.3)
            started = time.monotonic()
            _, writer = await self.tunnel("localhost")
            self.assertLess(time.monotonic() - started, 0.8)
            writer.close()
            await asyncio.gather(*stuck)

    async def test_site_overrides(self):
        answer = {"a.org": True, "b.org": False}
        self.proxy.site_override = answer.get
        self.assertTrue(self.proxy.permitted("a.org", self.port))
        self.assertFalse(self.proxy.permitted("a.org", 22))
        self.unlocked = True
        self.assertFalse(self.proxy.permitted("b.org", self.port))
        self.assertTrue(self.proxy.permitted("c.org", 22))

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
        self.allow = SiteList.parse("localhost")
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
