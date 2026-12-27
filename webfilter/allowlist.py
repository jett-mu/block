"""Site lists: parsing, exact/wildcard matching, and the locked-mode rules."""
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


class SiteList:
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
            both = entry.startswith(".")  # ".site.org" is site.org and *.site.org
            host = normalize_host(entry[2:] if wild else entry[1:] if both else entry)
            if host is None or ((wild or both) and ("." not in host or _is_ip(host))):
                errors.append("line %d: not a valid entry: %s" % (number, entry))
            elif wild:
                wildcards.add(host)
            elif both:
                exact.add(host)
                wildcards.add(host)
            else:
                exact.add(host)
        return cls(exact, wildcards, errors)

    def matches(self, host):
        host = normalize_host(host)
        if host is None:
            return False
        if host in self.exact:
            return True
        if _is_ip(host):
            return False
        labels = host.split(".")
        return any(".".join(labels[i:]) in self.wildcards for i in range(1, len(labels)))


class ListFile:
    """Reloads the file when it changes. If it can't be read, failed is True."""

    def __init__(self, path, on_error=lambda message: None):
        self.path = path
        self.name = os.path.basename(path)
        self.failed = False
        self.on_error = on_error
        self._stamp = None
        self._current = SiteList()

    def get(self):
        try:
            info = os.stat(self.path)
            stamp = (info.st_mtime_ns, info.st_size, info.st_ino)
            if stamp != self._stamp:
                with open(self.path, encoding="utf-8-sig") as handle:
                    self._current = SiteList.parse(handle.read())
                self._stamp = stamp
                self.failed = False
                for error in self._current.errors:
                    self.on_error(self.name + " " + error)
        except (OSError, UnicodeError) as error:
            if self._stamp != "failed":
                self.on_error("%s unreadable: %s" % (self.name, type(error).__name__))
            self._stamp = "failed"
            self._current = SiteList()
            self.failed = True
        return self._current


class Rules:
    """Which hosts load while locked."""

    def __init__(self, mode, allowlist, blocklist):
        self.mode, self.allowlist, self.blocklist = mode, allowlist, blocklist

    def allows(self, host):
        host = normalize_host(host)
        if host is None:
            return False
        if self.allowlist.get().matches(host):
            return True
        if self.mode != "blocklist":
            return False
        blocked = self.blocklist.get()
        # Without a readable blocklist, block everything. A bare IP address
        # would hide which site it is, so it has to be on the allowlist.
        return not (self.blocklist.failed or _is_ip(host) or blocked.matches(host))
