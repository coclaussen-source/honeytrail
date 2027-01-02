"""Optional AbuseIPDB lookups: were the IPs that attacked us already known?

Only runs when HT_ABUSEIPDB_KEY is set. Results are cached in SQLite for a week
and lookups are capped well under the free plan's 1,000 a day, most active IPs
first. Only totals are published, never an IP address.
"""
import json
import sqlite3
import time
import urllib.parse
import urllib.request
from collections import Counter

API = "https://api.abuseipdb.com/api/v2/check"
TTL = 7 * 86400


def open_db(path):
    """One private SQLite file: cached lookups, calls made today, and the reports we filed."""
    db = sqlite3.connect(path, timeout=300)   # the other job can hold the file while it waits on the network
    db.execute("CREATE TABLE IF NOT EXISTS rep (ip TEXT PRIMARY KEY, ts REAL, data TEXT)")
    db.execute("CREATE TABLE IF NOT EXISTS calls (ts REAL)")
    db.execute("CREATE TABLE IF NOT EXISTS reports (ip TEXT, event_ts REAL, sent_at REAL, was_new INTEGER)")
    return db


def report_totals(db):
    """How many IPs we reported, and how many nobody had reported in the year before. None until the first one."""
    ips, new, last = db.execute("SELECT COUNT(DISTINCT ip), COUNT(DISTINCT CASE WHEN was_new THEN ip END), MAX(sent_at) "
                                "FROM reports").fetchone()
    return {"ips": ips, "new_ips": new, "last_day": time.strftime("%Y-%m-%d", time.gmtime(last))} if ips else None


class Reputation:
    def __init__(self, cache_path, api_key, max_new_per_run=40, daily_cap=900, fetch=None):
        self.key = api_key
        self.max_new = max_new_per_run
        self.daily_cap = daily_cap
        self.fetch = fetch or self._fetch
        self.db = open_db(cache_path)

    def _fetch(self, ip):
        q = urllib.parse.urlencode({"ipAddress": ip, "maxAgeInDays": 90})
        req = urllib.request.Request(f"{API}?{q}", headers={"Key": self.key, "Accept": "application/json"})
        with urllib.request.urlopen(req, timeout=10) as r:
            return json.load(r)["data"]

    def _calls_today(self):
        return self.db.execute("SELECT COUNT(*) FROM calls WHERE ts > ?", (time.time() - 86400,)).fetchone()[0]

    def lookup_many(self, ips_by_activity):
        """ips_by_activity: IPs, most active first. Returns {ip: data} for every IP we know about."""
        now = time.time()
        known = {}
        new = 0
        budget = max(0, min(self.max_new, self.daily_cap - self._calls_today()))
        for ip in ips_by_activity:
            row = self.db.execute("SELECT ts, data FROM rep WHERE ip=?", (ip,)).fetchone()
            if row and now - row[0] < TTL:
                known[ip] = json.loads(row[1])
                continue
            if new >= budget:
                if row:
                    known[ip] = json.loads(row[1])
                continue
            try:
                d = self.fetch(ip)
            except Exception:
                break  # network or rate-limit trouble: try again next run
            new += 1
            self.db.execute("INSERT INTO calls VALUES (?)", (now,))
            keep = {k: d.get(k) for k in ("abuseConfidenceScore", "totalReports", "usageType", "isTor")}
            self.db.execute("INSERT OR REPLACE INTO rep VALUES (?,?,?)", (ip, now, json.dumps(keep)))
            known[ip] = keep
        self.db.execute("DELETE FROM calls WHERE ts < ?", (now - 2 * 86400,))
        self.db.commit()
        return known


def summarize(known):
    if not known:
        return {"checked": 0}
    vals = list(known.values())
    total = len(vals)
    reported = sum(1 for v in vals if (v.get("totalReports") or 0) > 0)
    high = sum(1 for v in vals if (v.get("abuseConfidenceScore") or 0) >= 75)
    usage = Counter((v.get("usageType") or "Unknown") for v in vals)
    return {
        "checked": total,
        "pct_already_reported": round(100 * reported / total, 1),
        "pct_unknown": round(100 * (total - reported) / total, 1),
        "pct_high_confidence_abuser": round(100 * high / total, 1),
        "tor_exits": sum(1 for v in vals if v.get("isTor")),
        "usage_types": [{"label": k[:60], "n": n} for k, n in usage.most_common(6)],
    }
