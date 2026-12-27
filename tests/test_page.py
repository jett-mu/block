import asyncio
import json
import unittest

from webfilter.page import Page
from webfilter.sites import BUNDLES
from webfilter.unlock import Refused


class FakeUnlocker:
    max_minutes = 240

    def __init__(self):
        self.left, self.calls = 0, []

    def remaining(self):
        return self.left

    def unlock(self, code, minutes=None, until=None):
        self.calls.append((code, minutes, until))
        if code != "123456":
            raise Refused("That code isn't right.")
        self.left = 3600

    def change_sites(self, code, action, sites, minutes=None, until=None):
        self.calls.append((code, action, sites, minutes, until))

    def site_changes(self):
        return {"youtube.com": 60, "ytimg.com": 60}, {"a.org": 5}

    def lock(self):
        self.left = 0


class PageTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.unlocker = FakeUnlocker()
        self.page = Page(self.unlocker, 60, port=0)
        self.server = await self.page.start()
        self.host = "127.0.0.1:%d" % self.page.port

    async def asyncTearDown(self):
        self.server.close()

    async def ask(self, method, path, body=None, host=None, origin=None, kind="application/json"):
        reader, writer = await asyncio.open_connection("127.0.0.1", self.page.port)
        raw = b"" if body is None else json.dumps(body).encode()
        lines = ["%s %s HTTP/1.1" % (method, path), "Host: " + (host or self.host),
                 "Content-Length: %d" % len(raw), "Content-Type: " + kind]
        if method == "POST":
            lines.append("Origin: " + (origin or "http://" + self.host))
        writer.write("\r\n".join(lines).encode() + b"\r\n\r\n" + raw)
        head, _, payload = (await asyncio.wait_for(reader.read(), 5)).partition(b"\r\n\r\n")
        writer.close()
        return int(head.split()[1]), payload

    async def test_page_and_status(self):
        status, body = await self.ask("GET", "/")
        self.assertEqual(status, 200)
        self.assertIn(b"Unlock code", body)
        self.assertEqual(json.loads((await self.ask("GET", "/status"))[1]),
                         {"unblocked": [{"name": "YouTube", "remaining": 60}],
                          "blocked": [{"name": "a.org", "remaining": 5}],
                          "choices": list(BUNDLES), "remaining": 0, "default_minutes": 60, "max_text": "4 hours",
                          "locked_text": "Only allowed sites will load"})

    async def test_unlock_for_and_until(self):
        status, body = await self.ask("POST", "/unlock", {"code": "123456", "minutes": 90, "action": "unlock"})
        self.assertEqual((status, json.loads(body)["remaining"]), (200, 3600))
        await self.ask("POST", "/unlock", {"code": "123456", "until": "20:30", "action": "unlock"})
        self.assertEqual(self.unlocker.calls, [("123456", 90, None), ("123456", None, "20:30")])

    async def test_advanced_and_lock(self):
        for path in ("/advanced", "/style.css", "/page.js"):
            self.assertEqual((await self.ask("GET", path))[0], 200)
        self.assertEqual((await self.ask("GET", "/../page.py"))[0], 404)
        await self.ask("POST", "/unlock", {"code": "1", "action": "block", "sites": ["a.org"], "minutes": 5})
        self.assertEqual(self.unlocker.calls, [("1", "block", ["a.org"], 5, None)])
        self.unlocker.left = 100
        self.assertEqual((await self.ask("POST", "/lock", {}, origin="http://evil.com"))[0], 403)
        self.assertEqual(self.unlocker.left, 100)
        status, body = await self.ask("POST", "/lock", {})
        self.assertEqual((status, json.loads(body)["remaining"]), (200, 0))

    async def test_wrong_code(self):
        status, body = await self.ask("POST", "/unlock", {"code": "000000", "minutes": 5, "action": "unlock"})
        self.assertEqual((status, json.loads(body)), (403, {"error": "That code isn't right."}))

    async def test_other_sites_cannot_use_it(self):
        good = {"code": "123456", "minutes": 5, "action": "unlock"}
        self.assertEqual((await self.ask("GET", "/status", host="evil.com"))[0], 403)
        self.assertEqual((await self.ask("POST", "/unlock", good, origin="http://evil.com"))[0], 403)
        self.assertEqual((await self.ask("POST", "/unlock", good, kind="text/plain"))[0], 403)
        self.assertEqual((await self.ask("POST", "/unlock", [1]))[0], 400)
        self.assertEqual((await self.ask("GET", "/secret"))[0], 404)
        self.assertEqual(self.unlocker.calls, [])
