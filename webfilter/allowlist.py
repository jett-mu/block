"""Allowlist parsing and exact/wildcard host matching."""
import ipaddress
import os
import re

_LABEL = re.compile(r"^[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?$")


def normalize_host(host):
    """Return a canonical hostname or IP string, or None if it is not valid."""
    host = host.strip().lower()
    if host.startswith("[") and host.endswith("]"):
        host = host[1:-1]
        if ":" not in host:
            return None
    try:
        return str(ipaddress.ip_address(host))
    except ValueError:
        pass
    if host.endswith("."):
        host = host[:-1]
    if not host.isascii():
        try:
            host = host.encode("idna").decode("ascii")
        except UnicodeError:
            return None
    if not host or len(host) > 253:
        return None
    if not all(_LABEL.match(label) for label in host.split(".")):
        return None
    return host


def _is_ip(host):
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


class Allowlist:
    def __init__(self, exact=(), wildcards=(), errors=()):
        self.exact = frozenset(exact)
        self.wildcards = frozenset(wildcards)  # "gstatic.com" means *.gstatic.com
        self.errors = list(errors)

    @classmethod
    def parse(cls, text):
        exact, wildcards, errors = set(), set(), []
        for number, raw in enumerate(text.splitlines(), 1):
            entry = raw.split("#", 1)[0].strip()
            if not entry:
                continue
            wild = entry.startswith("*.")
            host = normalize_host(entry[2:] if wild else entry)
            if host is None or (wild and ("." not in host or _is_ip(host))):
                errors.append("line %d: not a valid entry: %s" % (number, entry))
            elif wild:
                wildcards.add(host)
            else:
                exact.add(host)
        return cls(exact, wildcards, errors)

    def allows(self, host):
        host = normalize_host(host)
        if host is None:
            return False
        if host in self.exact:
            return True
        if _is_ip(host):
            return False
        labels = host.split(".")
        return any(".".join(labels[i:]) in self.wildcards for i in range(1, len(labels)))


class AllowlistFile:
    """Reloads the file when it changes. An unreadable file allows nothing."""

    def __init__(self, path, on_error=lambda message: None):
        self.path = path
        self.on_error = on_error
        self._stamp = None
        self._current = Allowlist()

    def get(self):
        try:
            info = os.stat(self.path)
            stamp = (info.st_mtime_ns, info.st_size, info.st_ino)
            if stamp != self._stamp:
                with open(self.path, encoding="utf-8-sig") as handle:
                    self._current = Allowlist.parse(handle.read())
                self._stamp = stamp
                for error in self._current.errors:
                    self.on_error("allowlist " + error)
        except (OSError, UnicodeError) as error:
            if self._stamp != "failed":
                self.on_error("allowlist unreadable, allowing nothing: " + type(error).__name__)
            self._stamp = "failed"
            self._current = Allowlist()
        return self._current
