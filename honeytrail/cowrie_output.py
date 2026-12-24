"""Cowrie output plugin: writes SSH honeypot events in Honeytrail's own format.

Installed into the Cowrie package as ``cowrie/output/honeytrail.py`` and turned
on with an ``[output_honeytrail]`` section in cowrie.cfg. Cowrie's own JSON and
text logs are switched off, because they keep every password in plain text.

What this plugin keeps:
  * passwords only as a keyed hash, plus the plain text if the password is on
    the common list (same rule as the web honeypot);
  * commands, cut to a fixed length with control characters removed;
  * download URLs (the server cannot reach them: outbound traffic from the
    honeypot user is dropped by the firewall);
  * the SHA-256 of any file an attacker uploads.

It needs only HT_PW_KEY, a key derived from the master secret that is good for
nothing except hashing passwords.
"""
from __future__ import annotations

import json
import os
import sys

try:  # Cowrie is only installed on the server; tests import convert() without it.
    from cowrie.core.config import CowrieConfig
    from cowrie.core.output import Output as _Base
except ImportError:  # pragma: no cover
    CowrieConfig, _Base = None, object

from honeytrail.attack import classify_ssh_command
from honeytrail.eventlog import clean, now_iso, pw_hmac
from honeytrail.wordlists import COMMON_PASSWORDS


def _key() -> bytes:
    hexkey = os.environ.get("HT_PW_KEY", "")
    if len(hexkey) < 32:
        raise RuntimeError("HT_PW_KEY is not set; refusing to log passwords")
    return bytes.fromhex(hexkey)


def convert(event: dict, key: bytes) -> dict | None:
    """Turn one Cowrie event into a Honeytrail event, or None to drop it."""
    eid = event.get("eventid", "")
    out = {"ts": now_iso(), "src": "ssh", "ip": clean(event.get("src_ip"), 64),
           "session": clean(event.get("session"), 32)}
    if eid == "cowrie.session.connect":
        out.update(event="ssh_connect", proto=clean(event.get("protocol"), 10))
    elif eid in ("cowrie.login.success", "cowrie.login.failed"):
        pw = event.get("password")
        if isinstance(pw, bytes):
            pw = pw.decode("utf-8", "replace")
        user = event.get("username")
        if isinstance(user, bytes):
            user = user.decode("utf-8", "replace")
        out.update(event="ssh_login", username=clean(user, 64), success=eid.endswith("success"),
                   techniques=["T1110"] + (["T1078"] if eid.endswith("success") else []))
        if pw is not None:
            out["pw_hmac"] = pw_hmac(key, pw)
            out["pw_len"] = len(pw)
            if pw in COMMON_PASSWORDS:
                out["pw"] = clean(pw, 64)
    elif eid == "cowrie.client.fingerprint":
        out.update(event="ssh_key_login", fingerprint=clean(event.get("fingerprint"), 64),
                   username=clean(event.get("username"), 64), techniques=["T1110"])
    elif eid == "cowrie.client.version":
        out.update(event="ssh_client", version=clean(event.get("version"), 120))
    elif eid in ("cowrie.command.input", "cowrie.command.failed"):
        cmd = clean(event.get("input"), 512)
        out.update(event="ssh_command", cmd=cmd, known=eid.endswith("input"),
                   techniques=classify_ssh_command(cmd or ""))
    elif eid == "cowrie.session.file_download":
        out.update(event="ssh_download", url=clean(event.get("url"), 300),
                   sha256=clean(event.get("shasum"), 64), techniques=["T1105"])
    elif eid == "cowrie.session.file_download.failed":
        out.update(event="ssh_download", url=clean(event.get("url"), 300), failed=True, techniques=["T1105"])
    elif eid == "cowrie.session.file_upload":
        out.update(event="ssh_upload", sha256=clean(event.get("shasum"), 64),
                   filename=clean(event.get("filename"), 120), techniques=["T1105"])
    elif eid == "cowrie.direct-tcpip.request":
        out.update(event="ssh_tunnel_request", dst=clean(f"{event.get('dst_ip')}:{event.get('dst_port')}", 80))
    elif eid in ("honeytrail.list.opened", "honeytrail.list.delivered"):   # sent by cowrie_bait.py
        out.update(event="ssh_list_" + eid.rsplit(".", 1)[1], dump=clean(event.get("dump"), 32), people=event.get("people"),
                   path=clean(event.get("path"), 200), via=clean(event.get("via"), 10), techniques=["T1213"])
    elif eid == "cowrie.session.closed":
        out.update(event="ssh_closed", duration=event.get("duration"))
    else:
        return None
    return {k: v for k, v in out.items() if v is not None}


class Output(_Base):
    def start(self):
        self.key = _key()
        self.path = CowrieConfig.get("output_honeytrail", "logfile",
                                     fallback="/var/log/honeytrail-ssh/ssh.jsonl")
        os.makedirs(os.path.dirname(self.path), exist_ok=True)
        try:   # the bait is an extra: the fake server must run without it too
            from honeytrail.cowrie_bait import install
            install(CowrieConfig.get("output_honeytrail", "lists", fallback="/var/lib/honeytrail-lists"))
        except Exception as e:
            print(f"honeytrail: customer lists are off: {e}", file=sys.stderr)

    def stop(self):
        pass

    def write(self, event):
        rec = convert(event, self.key)
        if rec is None:
            return
        line = json.dumps(rec, ensure_ascii=False, separators=(",", ":")) + "\n"
        # Reopen each time so logrotate can move the file without a restart.
        fd = os.open(self.path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o640)
        try:
            os.write(fd, line.encode("utf-8"))
        finally:
            os.close(fd)
