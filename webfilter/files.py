"""Paths, config loading and atomic writes."""
import json
import os

ROOT = "/Library/WebFilter"
CONFIG = ROOT + "/etc/config.json"
ALLOWLIST = ROOT + "/etc/allowlist.txt"
BLOCKLIST = ROOT + "/etc/blocklist.txt"
SECRET = ROOT + "/secret/secret.json"
STATE = ROOT + "/state/state.json"
REFUSED_LOG = ROOT + "/logs/refused.log"
SOCKET = ROOT + "/run/helper.sock"
PROXY_BACKUP = ROOT + "/backup/proxy.json"
PF_TOKEN = ROOT + "/backup/pf-token"

MODES = ("blocklist", "allowlist")
DEFAULTS = {"mode": "blocklist", "default_unlock_minutes": 60, "max_unlock_minutes": 240,
            "filtered_uid": None}


def load_config(path=CONFIG):
    with open(path, encoding="utf-8") as handle:
        config = dict(DEFAULTS, **json.load(handle))
    if config["mode"] not in MODES:
        raise ValueError('mode must be "blocklist" or "allowlist"')
    for key in ("default_unlock_minutes", "max_unlock_minutes"):
        if type(config[key]) is not int or not 1 <= config[key] <= 1440:
            raise ValueError("%s must be a whole number from 1 to 1440" % key)
    config["default_unlock_minutes"] = min(config["default_unlock_minutes"],
                                           config["max_unlock_minutes"])
    return config


def write_atomic(path, text, mode=0o600, uid=None, gid=None):
    temp = path + ".new"
    try:
        os.unlink(temp)
    except FileNotFoundError:
        pass
    descriptor = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
        handle.write(text)
        handle.flush()
        if uid is not None or gid is not None:
            os.fchown(handle.fileno(), -1 if uid is None else uid, -1 if gid is None else gid)
        os.fchmod(handle.fileno(), mode)
        os.fsync(handle.fileno())
    os.replace(temp, path)
