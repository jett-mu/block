"""Service link, firewall helper and system proxy, using fakes: nothing on this
computer is changed."""
import asyncio
import os
import socket
import tempfile
import threading
import time
import unittest

from webfilter import firewall, sysproxy
from webfilter.service import HelperLink, RefusedLog


class FakePf:
    """Imitates the pfctl commands the helper uses."""

    def __init__(self):
        self.rules, self.enabled, self.token, self.calls = "", False, None, []

    def __call__(self, args, stdin=None):
        args = args[1:]
        self.calls.append(args)
        if args == ["-E"]:
            self.enabled, self.token = True, "77"
            return 0, "pf enabled\nToken : 77\n"
        if args == ["-s", "References"]:
            return 0, "TOKENS:\n1 pfctl %s 0 days\n" % self.token
        if args == ["-s", "info"]:
            return 0, "Status: Enabled" if self.enabled else "Status: Disabled"
        if args == ["-s", "rules"]:
            return 0, 'anchor "com.apple/*" all\n'
        if args[-1] == "-" and stdin:
            self.rules = ("block return out quick on ! lo0 proto tcp all user = 502\n"
                          "block return out quick on ! lo0 proto udp all user = 502\n")
        elif args[-2:] == ["-F", "rules"]:
            self.rules = ""
        elif args[-2:] == ["-s", "rules"]:
            return 0, self.rules
        return 0, ""


class HelperTests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory(dir="/tmp")  # short path for the socket
        self.addCleanup(self.dir.cleanup)
        self.pf = FakePf()
        self.fw = firewall.Firewall(502, self.pf, os.path.join(self.dir.name, "token"))
        self.now = 1000.0
        self.helper = firewall.Helper(self.fw, 14400, lambda: self.now, lambda: self.now)
        self.helper.lock()

    def test_locks_at_start_and_expires(self):
        self.assertTrue(self.fw.is_locked())
        self.assertEqual(self.helper.command(b"open 60"), b"ok\n")
        self.assertFalse(self.fw.is_locked())
        self.now += 59
        self.helper.tick()
        self.assertFalse(self.fw.is_locked())
        self.now += 1
        self.helper.tick()
        self.assertTrue(self.fw.is_locked())
        self.assertIn(["-F", "states"], self.pf.calls)

    def test_rejects_other_commands(self):
        for line in (b"open 0", b"open 14401", b"open -5", b"open 5; id", b"flush", b""):
            self.assertEqual(self.helper.command(line), b"error\n")
        self.assertTrue(self.fw.is_locked())

    def test_check_restores_missing_rule(self):
        self.pf.rules = ""
        self.helper.check()
        self.assertTrue(self.fw.is_locked())
        self.helper.command(b"open 60")
        self.helper.check()
        self.assertFalse(self.fw.is_locked())

    def test_link_opens_locks_and_fails_closed(self):
        path = os.path.join(self.dir.name, "s")
        server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        server.bind(path)
        server.listen(4)
        stop = threading.Event()
        thread = threading.Thread(target=firewall.loop, args=(self.helper, server, stop.is_set))
        thread.start()

        def wait_locked():
            for _ in range(50):
                if self.fw.is_locked():
                    return True
                time.sleep(0.1)
            return False

        async def scenario():
            link = HelperLink(path)
            await link.sync(60, "end-1")
            self.assertFalse(self.fw.is_locked())
            await link.sync(0, None)
            self.assertTrue(self.fw.is_locked())
            await link.sync(60, "end-2")
            self.assertFalse(self.fw.is_locked())
            link.drop()  # what a service crash looks like
            await asyncio.sleep(0)
        try:
            asyncio.run(scenario())
            self.assertTrue(wait_locked())
        finally:
            stop.set()
            thread.join()
            server.close()


class FakeNetwork:
    changes = 0

    def __init__(self):
        plain = {"on": False, "server": "", "port": "0"}
        self.state = {"Wi-Fi": {"webproxy": dict(plain), "securewebproxy": dict(plain),
                                "socksfirewallproxy": dict(plain), "auto": ["", False],
                                "discovery": False, "bypass": ["*.local", "169.254/16"]},
                      "USB LAN": {"webproxy": {"on": True, "server": "old.example", "port": "3128"},
                                  "securewebproxy": dict(plain), "socksfirewallproxy": dict(plain),
                                  "auto": ["http://x/p.pac", True], "discovery": True, "bypass": []}}

    def __call__(self, args):
        command, rest = args[1].lstrip("-"), args[2:]
        if command == "listallnetworkservices":
            return "An asterisk (*) denotes...\nWi-Fi\n*USB LAN\n"
        s = self.state[rest[0]]
        name = command[3:]
        if command.startswith("get"):
            if name in s and isinstance(s[name], dict):
                p = s[name]
                return "Enabled: %s\nServer: %s\nPort: %s\nAuthenticated Proxy Enabled: 0\n" % (
                    "Yes" if p["on"] else "No", p["server"], p["port"])
            if name == "autoproxyurl":
                return "URL: %s\nEnabled: %s\n" % (s["auto"][0] or "(null)", "Yes" if s["auto"][1] else "No")
            if name == "proxyautodiscovery":
                return "Auto Proxy Discovery: %s\n" % ("On" if s["discovery"] else "Off")
            return "\n".join(s["bypass"]) or "There aren't any bypass domains set on X."
        self.changes += 1
        if name == "autoproxystate":
            s["auto"][1] = rest[1] == "on"
        elif name == "autoproxyurl":
            s["auto"] = [rest[1], True]
        elif name == "proxyautodiscovery":
            s["discovery"] = rest[1] == "on"
        elif name == "proxybypassdomains":
            s["bypass"] = [] if rest[1:] == ["Empty"] else rest[1:]
        elif name.endswith("state"):
            s[name[:-5]]["on"] = rest[1] == "on"
        else:
            s[name].update(server=rest[1], port=rest[2], on=True)
        return ""


class SysProxyTests(unittest.TestCase):
    def test_apply_twice_then_restore_original(self):
        import copy
        net = FakeNetwork()
        before = copy.deepcopy(net.state)
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "backup")
            sysproxy.apply(net, path)
            net.changes = 0
            sysproxy.apply(net, path)  # must not save our own settings as the original
            self.assertEqual(net.changes, 0)
            for s in net.state.values():
                self.assertEqual(s["webproxy"], {"on": True, "server": "127.0.0.1", "port": "8080"})
                self.assertEqual(s["securewebproxy"], s["webproxy"])
                self.assertFalse(s["auto"][1] or s["discovery"])
            sysproxy.restore(net, path)
        self.assertEqual(net.state, before)

    def test_one_broken_service_does_not_stop_the_rest(self):
        net = FakeNetwork()

        def flaky(args):
            if args[1].startswith("-get") and args[2] == "Wi-Fi":
                raise OSError("no")
            return net(args)
        with tempfile.TemporaryDirectory() as d:
            self.assertRaises(OSError, sysproxy.apply, flaky, os.path.join(d, "backup"))
        self.assertEqual(net.state["USB LAN"]["webproxy"]["server"], "127.0.0.1")


class StubbornServiceTests(unittest.TestCase):
    def test_service_that_ignores_settings_is_not_rewritten_forever(self):
        net, sets = FakeNetwork(), []

        def stubborn(args):
            if args[1].startswith("-set") and args[2] == "Wi-Fi":
                sets.append(args)
                return ""
            return net(args)
        with tempfile.TemporaryDirectory() as d:
            path, settled = os.path.join(d, "backup"), {}
            sysproxy.apply(stubborn, path, settled)
            first = len(sets)
            sysproxy.apply(stubborn, path, settled)
            self.assertEqual(len(sets), first)
            net.state["Wi-Fi"]["discovery"] = True  # a real change is still acted on
            sysproxy.apply(stubborn, path, settled)
            self.assertGreater(len(sets), first)


class LogTests(unittest.TestCase):
    def test_repeats_are_limited(self):
        with tempfile.TemporaryDirectory() as d:
            now = [0]
            log = RefusedLog(os.path.join(d, "log"), lambda: now[0])
            log("a.com")
            log("a.com")
            now[0] = 61
            log("a.com")
            log.logger.handlers[0].close()
            with open(os.path.join(d, "log")) as f:
                self.assertEqual(f.read().count("a.com"), 2)
