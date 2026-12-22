"""Structured event log: one JSON object per line.

The CloudWatch agent ships this file to CloudWatch Logs, and a nightly job
copies it to a write-once S3 bucket so the results can be checked later.

Attacker-controlled text is cut to a fixed length and stripped of control
characters before it is written, so a hostile user agent cannot break the log
format or bloat the bill.
"""
import hashlib
import hmac
import json
import os
import re
from datetime import datetime, timezone

from .wordlists import COMMON_PASSWORDS

_CTRL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]")


def clean(value, limit=512):
    if value is None:
        return None
    s = value if isinstance(value, str) else str(value)
    s = _CTRL.sub("?", s)
    return s if len(s) <= limit else s[:limit] + "…"


def now_iso():
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def pw_key(secret: str) -> bytes:
    """A key used only for hashing passwords, derived from the master secret.

    The SSH honeypot gets this key and nothing else, so even if it were broken
    into it could not regenerate the fake data or the planted secrets.
    """
    return hmac.new(secret.encode(), b"password-hash-key", hashlib.sha256).digest()


def pw_hmac(key: bytes, password: str) -> str:
    return hmac.new(key, b"pw:" + password.encode("utf-8", "replace"), hashlib.sha256).hexdigest()[:20]


def password_fields(secret: str, password: str, planted=False, key: bytes = None) -> dict:
    """How a password a bot tried is stored.

    Credential-stuffing bots replay real people's leaked passwords, so we keep
    the plain text only for passwords that are on the common list or that we
    planted ourselves. Everything else is kept as a keyed hash, which still lets
    us count repeats without holding anyone's real password.
    """
    if password is None:
        return {}
    out = {"pw_hmac": pw_hmac(key or pw_key(secret), password), "pw_len": len(password)}
    if planted or password in COMMON_PASSWORDS:
        out["pw"] = clean(password, 64)
    return out


class EventLog:
    def __init__(self, path):
        self.path = path
        os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)

    def write(self, event: str, **fields):
        rec = {"ts": now_iso(), "event": event}
        rec.update({k: v for k, v in fields.items() if v is not None})
        line = json.dumps(rec, ensure_ascii=False, separators=(",", ":")) + "\n"
        # One write() per line on an O_APPEND file keeps lines whole across workers.
        fd = os.open(self.path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o640)
        try:
            os.write(fd, line.encode("utf-8"))
        finally:
            os.close(fd)
        return rec
