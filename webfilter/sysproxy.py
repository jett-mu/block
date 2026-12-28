"""Set, enforce and restore the macOS system proxy with networksetup."""
import json
import os
import subprocess

from . import files

HOST, PORT = "127.0.0.1", "8080"
BYPASS = ["localhost", "127.0.0.1"]
TOOL = "/usr/sbin/networksetup"
KINDS = {"web": "webproxy", "secure": "securewebproxy", "socks": "socksfirewallproxy"}


def run(args):
    done = subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                          universal_newlines=True, timeout=30)
    # networksetup reports some failures only in its text.
    if done.returncode or "** Error" in done.stdout:
        raise OSError("%s failed: %s" % (" ".join(args[1:3]), done.stdout.strip()[-300:]))
    return done.stdout


def services(run=run):
    lines = run([TOOL, "-listallnetworkservices"]).splitlines()[1:]
    return [line.lstrip("*") for line in lines if line.strip()]


def _fields(text):
    return dict((k.strip(), v.strip()) for k, _, v in (l.partition(":") for l in text.splitlines()))


def read(service, run=run):
    saved = {}
    for key, name in KINDS.items():
        fields = _fields(run([TOOL, "-get" + name, service]))
        saved[key] = {"on": fields.get("Enabled") == "Yes", "server": fields.get("Server", ""),
                      "port": fields.get("Port", "0"),
                      "auth": fields.get("Authenticated Proxy Enabled") == "1"}
    fields = _fields(run([TOOL, "-getautoproxyurl", service]))
    url = fields.get("URL", "")
    saved["auto"] = {"on": fields.get("Enabled") == "Yes", "url": "" if url == "(null)" else url}
    saved["discovery"] = run([TOOL, "-getproxyautodiscovery", service]).strip().endswith("On")
    text = run([TOOL, "-getproxybypassdomains", service])
    saved["bypass"] = [] if "aren't any" in text else text.split()
    return saved


def set_filter(service, run=run):
    for name in ("webproxy", "securewebproxy"):
        run([TOOL, "-set" + name, service, HOST, PORT, "off"])
        run([TOOL, "-set%sstate" % name, service, "on"])
    run([TOOL, "-setsocksfirewallproxystate", service, "off"])
    run([TOOL, "-setautoproxystate", service, "off"])
    run([TOOL, "-setproxyautodiscovery", service, "off"])
    run([TOOL, "-setproxybypassdomains", service] + BYPASS)


def restore_service(service, saved, run=run):
    for key, name in KINDS.items():
        old = saved[key]
        if old["server"]:
            run([TOOL, "-set" + name, service, old["server"], old["port"]])
        elif key != "socks":
            try:
                run([TOOL, "-set" + name, service, "", "0"])
            except OSError:
                pass  # leaves our address in the box, but switched off below
        run([TOOL, "-set%sstate" % name, service, "on" if old["on"] else "off"])
        if old["auth"]:
            print("%s: re-enter the password for its original proxy by hand." % service)
    if saved["auto"]["url"]:
        run([TOOL, "-setautoproxyurl", service, saved["auto"]["url"]])
    run([TOOL, "-setautoproxystate", service, "on" if saved["auto"]["on"] else "off"])
    run([TOOL, "-setproxyautodiscovery", service, "on" if saved["discovery"] else "off"])
    run([TOOL, "-setproxybypassdomains", service] + (saved["bypass"] or ["Empty"]))


def _load(path):
    try:
        with open(path, encoding="utf-8") as handle:
            return json.load(handle)
    except FileNotFoundError:
        return {}


def is_filtered(settings):
    ours = {"on": True, "server": HOST, "port": PORT}
    return (all(all(settings[k][f] == v for f, v in ours.items()) for k in ("web", "secure"))
            and not (settings["socks"]["on"] or settings["auto"]["on"] or settings["discovery"])
            and settings["bypass"] == BYPASS)


def apply(run=run, path=files.PROXY_BACKUP, settled=None):
    """Point every network service at the filter, saving each one's settings first.
    Services that are already right are left alone; one failure doesn't stop the rest.

    settled, a dict kept between calls, remembers how each service looked after we
    set it. One that won't take a setting is then not rewritten on every call, which
    would keep interrupting the network."""
    backup, errors = _load(path), []
    for service in services(run):
        try:
            current = read(service, run)
            if service not in backup:
                backup[service] = current
                files.write_atomic(path, json.dumps(backup, indent=1))
            if not is_filtered(current) and (settled is None or settled.get(service) != current):
                set_filter(service, run)
                if settled is not None:
                    settled[service] = read(service, run)
        except OSError as error:
            errors.append("%s: %s" % (service, error))
    if errors:
        raise OSError("; ".join(errors))


def restore(run=run, path=files.PROXY_BACKUP):
    backup = _load(path)
    present = services(run)
    for service, saved in backup.items():
        if service in present:
            restore_service(service, saved, run)
    if backup:
        os.unlink(path)
