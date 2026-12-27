"""Admin commands: setup (secret, QR code, recovery code), configure and check."""
import base64
import grp
import json
import os
import secrets
import sys
import time

from . import files, totp
from .allowlist import ListFile


def require_root():
    if os.geteuid() != 0:
        raise SystemExit("Run this with sudo from an admin account.")


def secret_document(secret, recovery):
    salt = secrets.token_bytes(16)
    return json.dumps({"secret": base64.b32encode(secret).decode(), "recovery_salt": salt.hex(),
                       "recovery_hash": totp.hash_recovery_code(recovery, salt)})


def setup(reset=False):
    require_root()
    if not (sys.stdin.isatty() and sys.stdout.isatty()):
        raise SystemExit("Run this directly in a Terminal window; it shows a secret.")
    if os.path.exists(files.SECRET) and not reset:
        raise SystemExit("Already set up. To replace the authenticator and recovery codes, run:\n"
                         "  sudo /Library/WebFilter/bin/webfilter setup --reset")
    import segno  # needed only here
    secret, recovery = totp.new_secret(), totp.new_recovery_code()
    print("The next screen shows a secret, once. Make sure only the parent can see it.")
    input("Press Return to continue. ")
    try:
        print("\nScan this with an authenticator app:\n")
        segno.make(totp.provisioning_uri(secret), error="m", micro=False).terminal(compact=True)
        print("\nCan't scan? Type this key into the app instead: "
              + base64.b32encode(secret).decode())
        print("\nRecovery code (works once, if the phone is lost). Write it down now:\n\n    "
              + recovery + "\n")
        while True:
            code = input("Type the 6-digit code the app shows, to check it worked: ")
            code = "".join(code.split())
            if code.isascii() and totp.matching_step(secret, code, time.time()) is not None:
                break
            print("That doesn't match. Check that the phone and laptop clocks are right.")
        input("Correct. Once the recovery code is written down, press Return to clear the screen. ")
        # Saved only now, so a cancelled setup leaves any earlier one working.
        files.write_atomic(files.SECRET, secret_document(secret, recovery) + "\n", 0o640,
                           0, grp.getgrnam("_webfilter").gr_gid)
    except (KeyboardInterrupt, EOFError):
        clear()
        raise SystemExit("Setup cancelled. Nothing was saved.")
    clear()
    print("Saved. Close this Terminal window too.")


def clear():
    print("\033[H\033[2J\033[3J", end="", flush=True)


def configure(uid):
    require_root()
    try:
        with open(files.CONFIG, encoding="utf-8") as handle:
            config = dict(files.DEFAULTS, **json.load(handle))
    except FileNotFoundError:
        config = dict(files.DEFAULTS)
    config["filtered_uid"] = uid
    files.write_atomic(files.CONFIG, json.dumps(config, indent=2) + "\n", 0o644, 0, 0)


def check():
    errors = []
    allowed = ListFile(files.ALLOWLIST, errors.append).get()
    blocked = ListFile(files.BLOCKLIST, errors.append).get()
    try:
        print("mode: " + files.load_config()["mode"])
    except (OSError, ValueError) as error:
        errors.append("config.json: %s" % error)
    for entry in sorted(allowed.exact) + sorted("*." + w for w in allowed.wildcards):
        print("allowed: " + entry)
    print("blocked sites: %d" % len(blocked.exact | blocked.wildcards))
    for error in errors:
        print("PROBLEM: " + error)
    raise SystemExit(1 if errors else 0)
