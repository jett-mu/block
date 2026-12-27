"""TOTP (RFC 6238, SHA-1, 30-second steps) and the recovery-code hash."""
import base64
import hashlib
import hmac
import secrets
import struct
from urllib.parse import quote

STEP = 30
RECOVERY_ROUNDS = 200000
_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"  # no I, O, 0 or 1


def code_for_step(secret, step, digits=6):
    digest = hmac.new(secret, struct.pack(">Q", step), hashlib.sha1).digest()
    offset = digest[-1] & 15
    number = struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF
    return str(number % 10 ** digits).zfill(digits)


def matching_step(secret, code, now):
    """Return the newest step within one of now that produces code, or None."""
    current = int(now) // STEP
    found = None
    for step in (current - 1, current, current + 1):
        if step >= 0 and hmac.compare_digest(code_for_step(secret, step), code):
            found = step
    return found


def new_secret():
    return secrets.token_bytes(20)


def provisioning_uri(secret, account="Laptop", issuer="Web Filter"):
    return "otpauth://totp/%s?secret=%s&issuer=%s&algorithm=SHA1&digits=6&period=30" % (
        quote("%s:%s" % (issuer, account)), base64.b32encode(secret).decode(), quote(issuer))


def new_recovery_code():
    text = "".join(secrets.choice(_ALPHABET) for _ in range(20))
    return "-".join(text[i:i + 5] for i in range(0, 20, 5))


def clean_recovery_code(text):
    return "".join(c for c in text.upper() if c.isalnum())


def hash_recovery_code(code, salt):
    return hashlib.pbkdf2_hmac("sha256", clean_recovery_code(code).encode(), salt,
                               RECOVERY_ROUNDS).hex()
