"""Small SQLite store of what was handed out, so later hits can be traced back.

dumps    - each download (or reused download) of fake data: who, when, what
markers  - marker email -> dump that contained it
secrets  - planted password/key -> dump that contained it
"""
import os
import secrets as pysecrets
import sqlite3
import time

SCHEMA = """
CREATE TABLE IF NOT EXISTS dumps (
  dump_id TEXT PRIMARY KEY, ts REAL NOT NULL, ip TEXT NOT NULL, kind TEXT NOT NULL, path TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS dumps_ip_kind ON dumps(ip, kind, ts);
CREATE TABLE IF NOT EXISTS markers (email TEXT PRIMARY KEY, dump_id TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS secrets (value TEXT PRIMARY KEY, name TEXT NOT NULL, dump_id TEXT NOT NULL);
"""


class State:
    def __init__(self, path):
        os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
        self.path = path
        with self._conn() as c:
            c.executescript(SCHEMA)

    def _conn(self):
        c = sqlite3.connect(self.path, timeout=10)
        c.execute("PRAGMA journal_mode=WAL")
        return c

    def get_or_create_dump(self, ip, kind, path, reuse_seconds):
        """Return (dump_id, is_new). Reuses a recent dump for the same IP and kind."""
        cutoff = time.time() - reuse_seconds
        with self._conn() as c:
            row = c.execute("SELECT dump_id FROM dumps WHERE ip=? AND kind=? AND ts>=? ORDER BY ts DESC LIMIT 1",
                            (ip, kind, cutoff)).fetchone()
            if row:
                return row[0], False
            dump_id = pysecrets.token_hex(6)
            c.execute("INSERT INTO dumps VALUES (?,?,?,?,?)", (dump_id, time.time(), ip, kind, path))
            return dump_id, True

    def record_markers(self, dump_id, emails):
        with self._conn() as c:
            c.executemany("INSERT OR IGNORE INTO markers VALUES (?,?)", [(e.lower(), dump_id) for e in emails])

    def record_secrets(self, dump_id, mapping):
        with self._conn() as c:
            c.executemany("INSERT OR IGNORE INTO secrets VALUES (?,?,?)",
                          [(v, k, dump_id) for k, v in mapping.items()])

    def dump_for_marker(self, email):
        with self._conn() as c:
            row = c.execute("SELECT dump_id FROM markers WHERE email=?", (email.lower(),)).fetchone()
        return row[0] if row else None

    def dump_for_secret(self, value):
        with self._conn() as c:
            row = c.execute("SELECT dump_id, name FROM secrets WHERE value=?", (value,)).fetchone()
        return row if row else None

    def dump_info(self, dump_id):
        with self._conn() as c:
            row = c.execute("SELECT dump_id, ts, ip, kind, path FROM dumps WHERE dump_id=?", (dump_id,)).fetchone()
        return dict(zip(["dump_id", "ts", "ip", "kind", "path"], row)) if row else None

    def all_secrets(self):
        with self._conn() as c:
            return c.execute("SELECT value, name, dump_id FROM secrets").fetchall()

    def marker_map(self):
        with self._conn() as c:
            return dict(c.execute("SELECT email, dump_id FROM markers").fetchall())

    def all_dumps(self):
        with self._conn() as c:
            rows = c.execute("SELECT dump_id, ts, ip, kind, path FROM dumps").fetchall()
        return {r[0]: dict(zip(["dump_id", "ts", "ip", "kind", "path"], r)) for r in rows}
