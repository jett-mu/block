"""Root helper. It can only add or remove one pf rule for the filtered account.

Default is locked. It opens only while the service stays connected, only for
the time asked, and never for longer than the admin's limit.
"""
import grp
import os
import re
import select
import signal
import socket
import subprocess
import threading
import time

from . import files, sysproxy
from .service import log

ANCHOR = "com.apple/webfilter"  # /etc/pf.conf already loads com.apple/*
CHECK_SECONDS = 10
PROXY_CHECK_SECONDS = 30


def run(args, stdin=None):
    done = subprocess.run(args, input=stdin, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                          universal_newlines=True, timeout=30)
    return done.returncode, done.stdout


def rule(uid):
    # Leave loopback open so the proxy and page stay reachable. "return" makes
    # apps fail at once. No state is kept, so open connections are cut too.
    return "block return out quick on ! lo0 proto { tcp udp } all user %d\n" % uid


class Firewall:
    def __init__(self, uid, run=run, token_path=files.PF_TOKEN):
        self.uid, self.run, self.token_path = uid, run, token_path

    def _pfctl(self, *args, stdin=None):
        code, output = self.run(["/sbin/pfctl"] + list(args), stdin)
        if code:
            raise OSError("pfctl %s failed: %s" % (" ".join(args), output.strip()[-300:]))
        return output

    def ensure_enabled(self):
        """Hold our own enable reference, so another app can't switch pf off."""
        try:
            with open(self.token_path) as handle:
                token = handle.read().strip()
        except FileNotFoundError:
            token = ""
        if not token or token not in self._pfctl("-s", "References").split():
            match = re.search(r"Token\s*:\s*(\d+)", self._pfctl("-E"))
            if match:
                files.write_atomic(self.token_path, match.group(1))
        if "Status: Enabled" not in self._pfctl("-s", "info"):
            self._pfctl("-e")
        if 'anchor "com.apple/*"' not in self._pfctl("-s", "rules"):
            self._pfctl("-f", "/etc/pf.conf")

    def lock(self):
        self.ensure_enabled()
        self._pfctl("-a", ANCHOR, "-f", "-", stdin=rule(self.uid))

    def cut_connections(self):
        self._pfctl("-F", "states")

    def open(self):
        self._pfctl("-a", ANCHOR, "-F", "rules")

    def is_locked(self):
        shown = self._pfctl("-a", ANCHOR, "-s", "rules")
        return all("proto %s all user = %d" % (p, self.uid) in shown for p in ("tcp", "udp"))


class Helper:
    def __init__(self, firewall, max_seconds, clock=time.time, monotonic=time.monotonic):
        self.firewall, self.max_seconds = firewall, max_seconds
        self.clock, self.monotonic = clock, monotonic
        self.end = None

    def lock(self):
        self.end = None
        self.firewall.lock()
        self.firewall.cut_connections()

    def command(self, line):
        """Handle one line from the service and return the reply."""
        match = re.match(rb"^open ([0-9]{1,6})$", line)
        if match and 0 < int(match.group(1)) <= self.max_seconds:
            seconds = int(match.group(1))
            self.firewall.open()
            self.end = (self.clock() + seconds, self.monotonic() + seconds)
            return b"ok\n"
        if line == b"lock":
            self.lock()
            return b"ok\n"
        return b"error\n"

    def tick(self):
        if self.end and (self.clock() >= self.end[0] or self.monotonic() >= self.end[1]):
            self.lock()

    def check(self):
        """Put the rule back if something else removed it."""
        if self.end is None:
            self.firewall.ensure_enabled()
            if not self.firewall.is_locked():
                log("firewall rule was missing; restored")
                self.lock()


def listen(path):
    try:
        os.unlink(path)
    except FileNotFoundError:
        pass
    server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    old = os.umask(0o177)
    try:
        server.bind(path)
    finally:
        os.umask(old)
    os.chown(path, 0, grp.getgrnam("_webfilter").gr_gid)
    os.chmod(path, 0o660)
    server.listen(4)
    return server


def loop(helper, server, stop):
    client, buffer, next_check = None, b"", 0
    try:
        while not stop():
            ready = select.select([server] + ([client] if client else []), [], [], 1)[0]
            if server in ready:
                newcomer = server.accept()[0]
                if client:  # only the newest link counts, and it starts locked
                    client.close()
                    if helper.end:
                        helper.lock()
                client, buffer = newcomer, b""
                client.settimeout(5)
            elif client in ready:
                try:
                    data = client.recv(256)
                except OSError:
                    data = b""
                buffer += data
                if not data or len(buffer) > 256:
                    client.close()
                    client = None
                    if helper.end:
                        helper.lock()
                while client and b"\n" in buffer:
                    line, buffer = buffer.split(b"\n", 1)
                    reply = helper.command(line)
                    try:
                        client.sendall(reply)
                    except OSError:
                        pass  # the next recv reports the closed link
            helper.tick()
            if time.monotonic() >= next_check:
                next_check = time.monotonic() + CHECK_SECONDS
                helper.check()
    finally:
        if client:
            client.close()
        helper.lock()


def main():
    if os.geteuid() != 0:
        raise SystemExit("the helper must run as root")
    config = files.load_config()
    uid = config["filtered_uid"]
    if type(uid) is not int or uid < 501:
        raise SystemExit("filtered_uid is not set")
    helper = Helper(Firewall(uid), config["max_unlock_minutes"] * 60)
    helper.lock()
    log("firewall locked")
    stopping = []
    signal.signal(signal.SIGTERM, lambda *_: stopping.append(True))

    threading.Thread(target=watch_proxy, daemon=True).start()
    loop(helper, listen(files.SOCKET), lambda: bool(stopping))


def watch_proxy():
    """Keep the system proxy set, including on network adapters added later.
    Runs in its own thread so a slow networksetup can't delay a relock."""
    last, settled = None, {}
    while True:
        problem = None
        try:
            sysproxy.apply(settled=settled)
        except (OSError, ValueError, subprocess.SubprocessError) as error:
            problem = str(error)
            if problem != last:
                log("could not set the system proxy: " + problem)
        last = problem
        time.sleep(PROXY_CHECK_SECONDS)
