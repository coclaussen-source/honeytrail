#!/usr/bin/env python3
"""Write dashboard/demo-stats.json: SIMULATED numbers for previewing the layout.

The file sets "demo": true, and the dashboard shows a "Demo data" banner
whenever it loads it. It is never used once the real stats.json exists.
"""
import json
import math
import os
import random
from datetime import datetime, timedelta, timezone

r = random.Random(7)
now = datetime.now(timezone.utc).replace(minute=0, second=0, microsecond=0)
hours = []
for i in range(167, -1, -1):
    t = now - timedelta(hours=i)
    base = 260 + 120 * math.sin(i / 24 * 2 * math.pi) + r.gauss(0, 40)
    spike = 1400 if i in (52, 53) else 0
    hours.append({"t": t.strftime("%Y-%m-%dT%H:00Z"), "n": max(0, int(base + spike))})
places = [("Ashburn", "United States", 39.0, -77.5, 9100), ("Amsterdam", "Netherlands", 52.4, 4.9, 6200),
          ("Frankfurt am Main", "Germany", 50.1, 8.7, 5400), ("Singapore", "Singapore", 1.3, 103.8, 4300),
          ("Beijing", "China", 39.9, 116.4, 3900), ("Moscow", "Russia", 55.8, 37.6, 3100),
          ("Sao Paulo", "Brazil", -23.5, -46.6, 2200), ("Hanoi", "Vietnam", 21.0, 105.9, 1900),
          ("Mumbai", "India", 19.1, 72.9, 1700), ("Seoul", "South Korea", 37.6, 127.0, 1300),
          ("London", "United Kingdom", 51.5, -0.1, 1200), ("Santa Clara", "United States", 37.4, -122.0, 1100),
          ("Paris", "France", 48.9, 2.4, 900), ("Jakarta", "Indonesia", -6.2, 106.8, 800),
          ("Johannesburg", "South Africa", -26.2, 28.0, 400), ("Sydney", "Australia", -33.9, 151.2, 350),
          ("Toronto", "Canada", 43.7, -79.4, 600), ("Istanbul", "Turkey", 41.0, 29.0, 500),
          ("Kyiv", "Ukraine", 50.5, 30.5, 450), ("Hong Kong", "Hong Kong", 22.3, 114.2, 1500)]
stats = {
    "demo": True,
    "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z"),
    "launch_at": (now - timedelta(days=7)).isoformat().replace("+00:00", "Z"),
    "shop_name": "Copperwick Candle Co.",
    "totals": {"requests": sum(h["n"] for h in hours), "unique_ips": 4213, "countries": 71, "login_attempts": 18342,
               "fake_logins_succeeded": 37, "downloads": 64, "fake_records_taken": 1280000, "upload_attempts": 22,
               "pingback_attempts": 140, "tracker_hits": 9, "tracker_hits_high": 6, "minutes_to_first_request": 11.5},
    "hourly": hours,
    "daily": [],
    "top_paths": [{"label": p, "n": n, "ips": n // 12} for p, n in [
        ("/wp-login.php", 15120), ("/xmlrpc.php", 9800), ("/.env", 4100), ("/wp-content/plugins/revslider/readme.txt", 1900),
        ("/wp-config.php.bak", 1300), ("/wp-json/wp/v2/users", 1250), ("/vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php", 980),
        ("/.git/config", 870), ("/backup.sql", 410), ("/wp-content/uploads/", 260)]],
    "top_usernames": [{"label": u, "n": n, "ips": n // 9} for u, n in [
        ("admin", 9800), ("copperwick", 3100), ("administrator", 1400), ("shopmanager", 900), ("test", 420), ("user", 300)]],
    "top_passwords": [{"label": p, "n": n, "ips": n // 9} for p, n in [
        ("123456", 2100), ("admin", 1700), ("password", 1500), ("admin123", 1200), ("12345678", 900),
        ("qwerty", 700), ("Password1", 520), ("wordpress", 400)]],
    "techniques": [{"id": t, "name": name, "n": n, "ips": n // 10} for t, name, n in [
        ("T1110", "Brute Force", 18342), ("T1595.002", "Active Scanning: Vulnerability Scanning", 12100),
        ("T1552.001", "Unsecured Credentials: Credentials In Files", 6800), ("T1589", "Gather Victim Identity Information (user enumeration)", 1700),
        ("T1190", "Exploit Public-Facing Application", 1450), ("T1213", "Data from Information Repositories", 64),
        ("T1078", "Valid Accounts", 37), ("T1505.003", "Server Software Component: Web Shell", 22)]],
    "countries": [{"code": "XX", "name": n, "c": 0, "n": c} for n, c in [
        ("United States", 11400), ("Netherlands", 6200), ("Germany", 5400), ("Singapore", 4300), ("China", 3900),
        ("Russia", 3100), ("Brazil", 2200), ("Vietnam", 1900), ("India", 1700), ("Hong Kong", 1500)]],
    "networks": [{"asn": a, "org": o, "n": n} for a, o, n in [
        (14061, "DIGITALOCEAN-ASN", 7200), (16509, "AMAZON-02", 5100), (24940, "Hetzner Online GmbH", 3800),
        (4134, "Chinanet", 2600), (45102, "Alibaba US Technology Co., Ltd.", 1900), (63949, "Akamai Connected Cloud", 1500)]],
    "map": [{"lat": la, "lon": lo, "n": n, "ips": n // 20, "city": c, "country": k} for c, k, la, lo, n in places],
    "loot_by_kind": {"secrets": 4100, "sql": 410, "csv": 37},
    "trackers": {"by_type": {}, "recent": [
        {"ts": (now - timedelta(hours=3)).isoformat().replace("+00:00", "Z"), "tracker": "planted_secret_reused", "confidence": "high",
         "issued_from": "Netherlands", "seen_from": "Russia", "hours_after_theft": 18.5, "source": "wp-login"},
        {"ts": (now - timedelta(hours=9)).isoformat().replace("+00:00", "Z"), "tracker": "aws_canary_key_used", "confidence": "high",
         "source": "canarytokens"},
        {"ts": (now - timedelta(hours=30)).isoformat().replace("+00:00", "Z"), "tracker": "email_to_marker_address", "confidence": "high",
         "issued_from": "Germany", "hours_after_theft": 61.0, "source": "email"},
        {"ts": (now - timedelta(hours=40)).isoformat().replace("+00:00", "Z"), "tracker": "customer_account_used", "confidence": "medium",
         "seen_from": "Vietnam", "source": "xmlrpc:wp.getUsersBlogs"},
    ]},
    "mail": {"received": 212, "by_kind": {"stable": 140, "marker": 3, "control": 6, "other_ours": 63},
             "addresses_hit": {"stable": 118, "control": 4, "marker": 3},
             "rate_per_address": {"published": 0.0059, "control": 0.002, "lift": 2.95}},
    "method": {"min_ips_to_publish_path": 3, "min_ips_to_publish_credential": 5, "customers": 20000,
               "control_addresses": 2000, "markers_per_download": 25},
}
out = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "dashboard", "demo-stats.json")
json.dump(stats, open(out, "w"), separators=(",", ":"))
print("wrote", out)
