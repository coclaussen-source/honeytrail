"""Small SQLite store of what was handed out, so later hits can be traced back.

dumps    - each download (or reused download) of fake data: who, when, what
flood    - hash of every fake email handed out -> dump that contained it
usage    - bytes of fake customer data generated per day, for the daily cap
secrets  - planted password/key -> dump that contained it
"""
import hashlib
import os
import secrets as pysecrets
import sqlite3
import time

SCHEMA = """
CREATE TABLE IF NOT EXISTS dumps (
  dump_id TEXT PRIMARY KEY, ts REAL NOT NULL, ip TEXT NOT NULL, kind TEXT NOT NULL, path TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS dumps_ip_kind ON dumps(ip, kind, ts);
CREATE TABLE IF NOT EXISTS flood (h INTEGER NOT NULL, dump INTEGER NOT NULL, PRIMARY KEY (h, dump)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS usage (day TEXT NOT NULL, ip TEXT NOT NULL, bytes INTEGER NOT NULL, files INTEGER NOT NULL,
  PRIMARY KEY (day, ip));
CREATE TABLE IF NOT EXISTS secrets (value TEXT PRIMARY KEY, name TEXT NOT NULL, dump_id TEXT NOT NULL);
"""


def _h(email):
    return int.from_bytes(hashlib.sha256(email.lower().encode()).digest()[:6], "big")


def _today():
    return time.strftime("%Y-%m-%d", time.gmtime())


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

    def add_dump(self, dump_id, ts, ip, kind, path):
        """Note a list that was made ahead of time and has now been taken."""
        with self._conn() as c:
            c.execute("INSERT OR IGNORE INTO dumps VALUES (?,?,?,?,?)", (dump_id, ts, ip, kind, path))

    def record_people(self, dump_id, emails):
        """Remember who was in a download, as short hashes to keep the file small."""
        with self._conn() as c:
            n = c.execute("SELECT rowid FROM dumps WHERE dump_id=?", (dump_id,)).fetchone()[0]
            c.executemany("INSERT OR IGNORE INTO flood VALUES (?,?)", sorted((_h(e), n) for e in emails))

    def usage_today(self, ip):
        """(bytes generated today for everyone, files this IP took today)"""
        with self._conn() as c:
            total = c.execute("SELECT COALESCE(SUM(bytes),0) FROM usage WHERE day=?", (_today(),)).fetchone()[0]
            row = c.execute("SELECT files FROM usage WHERE day=? AND ip=?", (_today(), ip)).fetchone()
        return total, row[0] if row else 0

    def add_usage(self, ip, size):
        with self._conn() as c:
            c.execute("INSERT INTO usage VALUES (?,?,?,1) ON CONFLICT(day, ip) DO UPDATE SET "
                      "bytes = bytes + excluded.bytes, files = files + 1", (_today(), ip, size))

    def record_secrets(self, dump_id, mapping):
        with self._conn() as c:
            c.executemany("INSERT OR IGNORE INTO secrets VALUES (?,?,?)",
                          [(v, k, dump_id) for k, v in mapping.items()])

    def dump_for_marker(self, email):
        with self._conn() as c:
            rows = c.execute("SELECT d.dump_id FROM flood f JOIN dumps d ON d.rowid=f.dump WHERE f.h=? LIMIT 2",
                             (_h(email),)).fetchall()
        return rows[0][0] if len(rows) == 1 else None   # in two downloads = can't say which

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

    def people_released(self, ignore=lambda ip: ip in ("127.0.0.1", "::1")):
        """How many fake addresses have been handed out, leaving out our own tests."""
        with self._conn() as c:
            rows = c.execute("SELECT d.ip, COUNT(*) FROM flood f JOIN dumps d ON d.rowid=f.dump GROUP BY d.ip").fetchall()
        return sum(n for ip, n in rows if not ignore(ip))

    def all_dumps(self):
        with self._conn() as c:
            rows = c.execute("SELECT dump_id, ts, ip, kind, path FROM dumps").fetchall()
        return {r[0]: dict(zip(["dump_id", "ts", "ip", "kind", "path"], r)) for r in rows}
