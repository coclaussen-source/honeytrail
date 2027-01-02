#!/usr/bin/env python3
"""Turn raw honeypot logs into the public stats.json the dashboard reads.

Runs every 10 minutes on the server (systemd timer). What it publishes is
deliberately limited:
  * no IP addresses, only country / city / network owner
  * a path, username or password only if at least N different IPs sent it
  * a password only if it is on the common list or one we planted
  * every string cut short and stripped of control characters

Usage:
  python3 stats/build_stats.py --events var/events.jsonl --state var/state.sqlite3 \
      --mail-dir var/mail-events --geoip-city GeoLite2-City.mmdb --geoip-asn GeoLite2-ASN.mmdb \
      --out var/stats.json [--s3-out s3://bucket/stats/stats.json] [--mail-s3 s3://bucket/mail-events/]
"""
import argparse
import glob
import gzip
import ipaddress
import json
import os
import re
import sys
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from honeytrail.attack import TECHNIQUES  # noqa: E402
from honeytrail.eventlog import pw_hmac, pw_key  # noqa: E402
from honeytrail.config import load as load_config  # noqa: E402
from honeytrail.datagen import Store  # noqa: E402
from honeytrail.state import State  # noqa: E402
from honeytrail import ssh_lists  # noqa: E402
from stats.intent import Intent, ssh_goals, wanted  # noqa: E402
from stats import story  # noqa: E402
from stats.reputation import Reputation, report_totals, summarize  # noqa: E402

_CTRL = re.compile(r"[\x00-\x1f\x7f]")
MIN_IPS_PATH = 3
MIN_IPS_CRED = 5
MIN_IPS_COMMAND = 3
MIN_IPS_CAMPAIGN = 3
MIN_IPS_CLIENT = 3

_RANDOM = [(re.compile(r"\b[0-9a-fA-F]{8,}\b"), "<hex>"), (re.compile(r"\d{4,}"), "<n>")]


def normalize(s):
    """Collapse random-looking parts so the same script from different bots matches."""
    for rx, rep in _RANDOM:
        s = rx.sub(rep, s)
    return " ".join(s.split())[:120]


class Campaigns:
    """Group IPs that behave the same way: same first few web paths, or same first SSH commands.

    Many IPs running one script usually means one botnet or one operator.
    """

    def __init__(self):
        self.web = {}     # ip -> ordered distinct paths
        self.ssh = {}     # ip -> first commands
        self.first, self.last = {}, {}
        self.bot_groups = 0

    def see(self, ip, ts):
        if ts:
            self.first[ip] = min(self.first.get(ip, ts), ts)
            self.last[ip] = max(self.last.get(ip, ts), ts)

    def web_path(self, ip, path):
        seq = self.web.setdefault(ip, [])
        p = normalize(path)
        if len(seq) < 5 and p not in seq:
            seq.append(p)

    def ssh_cmd(self, ip, cmd):
        seq = self.ssh.setdefault(ip, [])
        if len(seq) < 3:
            seq.append(normalize(cmd))

    def result(self, geo, n=10):
        groups = {}
        for ip, seq in self.web.items():
            if len(seq) >= 2:
                groups.setdefault(("web requests", tuple(seq)), set()).add(ip)
        for ip, seq in self.ssh.items():
            if seq:
                groups.setdefault(("SSH commands", tuple(seq)), set()).add(ip)
        out = []
        for (kind, seq), ips in groups.items():
            if len(ips) < MIN_IPS_CAMPAIGN:
                continue
            looks = [geo.lookup(ip) for ip in ips]
            countries = Counter(g["country_name"] for g in looks if g["country"] != "??")
            firsts = [self.first[i] for i in ips if i in self.first]
            lasts = [self.last[i] for i in ips if i in self.last]
            out.append({
                "kind": kind,
                "label": defang(safe(" → ".join(seq), 240)),
                "steps": len(seq),
                "ips": len(ips),
                "countries": len(countries),
                "networks": len({g["asn"] for g in looks if g["asn"]}),
                "top_country": safe(countries.most_common(1)[0][0], 60) if countries else None,
                "first_seen": min(firsts).strftime("%Y-%m-%d") if firsts else None,
                "last_seen": max(lasts).strftime("%Y-%m-%d") if lasts else None,
            })
        out.sort(key=lambda c: (-c["ips"], -c["steps"]))
        # Groups that only looked at the shop may be ordinary browsers, so they aren't called bots.
        self.bot_groups = sum(1 for (kind, seq), ips in groups.items() if len(ips) >= MIN_IPS_CAMPAIGN
                              and (kind != "web requests" or any(wanted(p, None) != "Looking at the shop" for p in seq)))
        return out[:n]

# Changes to how things are counted, drawn as a line on the requests chart.
CHANGES = [{"t": "2026-12-25T02:52:00Z", "id": "logins"}]

_URL = re.compile(r"(?i)\b(?:http|ftp|tftp)(s?)://([^/\s:'\"]+)")
# Lookarounds, not \b: scanners write things like "MGLNDD_192.0.2.1_22", and "_" is a word character.
_IPV4 = re.compile(r"(?<![\d.])(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?!\d|\.\d)")


def defang(s):
    """Make attacker URLs and IPs unclickable before they go on a public page."""
    s = _URL.sub(lambda m: "hxxp" + m.group(1) + "://" + m.group(2).replace(".", "[.]"), s)
    return _IPV4.sub(r"\1.\2.\3[.]\4", s)


def client_name(v):
    """An SSH program's name for itself. Anyone can put anything in it, so any IP is taken out whole."""
    return defang(safe(_IPV4.sub("<ip>", v), 60))


def defang_host(h):
    d = defang(h)
    return d if "[.]" in d else d.replace(".", "[.]", 1)


class SSHStats:
    """Everything the fake SSH server saw."""

    def __init__(self):
        self.connections = 0
        self.ips = set()
        self.logins = self.logins_ok = 0
        self.sessions_with_commands = set()
        self.commands = 0
        self.cmd, self.cmd_ips = Counter(), defaultdict(set)
        self.users, self.user_ips = Counter(), defaultdict(set)
        self.pws, self.pw_ips, self.pw_plain = Counter(), defaultdict(set), {}
        self.downloads = self.uploads = self.tunnels = 0
        self.dl_hosts, self.dl_host_ips = Counter(), defaultdict(set)
        self.clients, self.client_ips = Counter(), defaultdict(set)
        self.countries = Counter()
        self.country_names = {}
        self.login_rows = []   # (ts, ip, pw_hmac) for tracker matching
        self.typed = defaultdict(list)   # ip -> commands in order

    def add(self, e, ip, ts, geo):
        ev = e.get("event")
        if ev == "ssh_connect":
            self.connections += 1
            self.ips.add(ip)
            g = geo.lookup(ip)
            self.countries[g["country"]] += 1
            self.country_names[g["country"]] = g["country_name"]
        elif ev == "ssh_client":
            v = client_name(e.get("version") or "")
            if v:
                self.clients[v] += 1
                self.client_ips[v].add(ip)
        elif ev == "ssh_login":
            self.logins += 1
            self.logins_ok += 1 if e.get("success") else 0
            u = (e.get("username") or "").strip()
            if u:
                self.users[u] += 1
                self.user_ips[u].add(ip)
            h = e.get("pw_hmac")
            if h:
                self.pws[h] += 1
                self.pw_ips[h].add(ip)
                if e.get("pw"):
                    self.pw_plain[h] = e["pw"]
                self.login_rows.append((e.get("ts"), ip, h))
        elif ev == "ssh_command":
            self.commands += 1
            self.sessions_with_commands.add(e.get("session"))
            n = normalize(e.get("cmd") or "")
            if n and len(self.typed[ip]) < 60 and self.typed[ip][-1:] != [n]:
                self.typed[ip].append(n)
            c = " ".join((e.get("cmd") or "").split())[:100]
            if c:
                self.cmd[c] += 1
                self.cmd_ips[c].add(ip)
        elif ev == "ssh_download":
            self.downloads += 1
            m = re.match(r"(?i)[a-z]+://([^/:]+)", e.get("url") or "")
            if m:
                self.dl_hosts[m.group(1).lower()] += 1
                self.dl_host_ips[m.group(1).lower()].add(ip)
        elif ev == "ssh_upload":
            self.uploads += 1
        elif ev == "ssh_tunnel_request":
            self.tunnels += 1

    def summary(self):
        return {
            "connections": self.connections, "unique_ips": len(self.ips),
            "login_attempts": self.logins, "fake_logins_succeeded": self.logins_ok,
            "sessions_with_commands": len(self.sessions_with_commands), "commands": self.commands,
            "download_attempts": self.downloads, "file_uploads": self.uploads, "tunnel_requests": self.tunnels,
            "top_usernames": top(self.users, self.user_ips, MIN_IPS_CRED),
            "top_passwords": [r for r in top(self.pws, self.pw_ips, MIN_IPS_CRED, n=50,
                                             label_fn=lambda h: self.pw_plain.get(h, "")) if r["label"]][:10],
            "top_commands": top(self.cmd, self.cmd_ips, MIN_IPS_COMMAND, label_fn=lambda c: defang(safe(c, 100))),
            "download_hosts": top(self.dl_hosts, self.dl_host_ips, MIN_IPS_COMMAND,
                                  label_fn=lambda h: defang_host(safe(h, 60))),
            "clients": top(self.clients, self.client_ips, MIN_IPS_CLIENT, n=8),
            "countries": [{"code": c, "name": safe(self.country_names.get(c, c), 60), "n": n}
                          for c, n in self.countries.most_common(12)],
        }


def ssh_tracker_rows(ssh, cfg, state_path, dumps_state, geo, uses=None):
    """Did anyone log in over SSH with a password they could only have got from us?

    * a secret planted in one particular download (high confidence: those are random);
    * the password of a canary customer account (low: they are weak by design, a
      wordlist could hit one by chance);
    * the fake shop admin's password (medium).
    """
    if not ssh.login_rows:
        return []
    key = pw_key(cfg.secret)
    planted = {}
    if state_path and os.path.exists(state_path):
        for value, name, dump_id in State(state_path).all_secrets():
            planted[pw_hmac(key, value)] = (name, dump_id)
    canary = {pw_hmac(key, c.canary_password) for c in Store(cfg).canaries}
    admin = {pw_hmac(key, p) for p in cfg.weak_passwords}
    rows = []
    for ts, ip, h in ssh.login_rows:
        if h in planted:
            name, dump_id = planted[h]
            row = {"ts": ts, "tracker": "planted_secret_reused_ssh", "confidence": "high", "source": "ssh"}
            d = dumps_state.get(dump_id)
            if d:
                issued = datetime.fromtimestamp(d["ts"], timezone.utc)
                row["issued_from"] = geo.lookup(d["ip"])["country_name"]
                row["issued_path"] = safe(d["path"], 60)
                if ts:
                    row["hours_after_theft"] = round((parse_ts(ts) - issued).total_seconds() / 3600, 1)
        elif h in admin:
            row = {"ts": ts, "tracker": "shop_admin_password_on_ssh", "confidence": "medium", "source": "ssh"}
        elif h in canary:
            row = {"ts": ts, "tracker": "canary_password_on_ssh", "confidence": "low", "source": "ssh"}
        else:
            continue
        row["seen_from"] = geo.lookup(ip)["country_name"]
        rows.append(row)
        if uses is not None and ts and row["confidence"] == "high":   # a guessed weak password proves nothing
            uses.append({"ts": parse_ts(ts).timestamp(), "ip": ip, "tracker": row["tracker"],
                         "dump_id": planted[h][1] if h in planted else None})
    return rows


def safe(s, limit=120):
    s = _CTRL.sub("", str(s or ""))
    return s if len(s) <= limit else s[:limit] + "…"


def parse_ts(s):
    return datetime.fromisoformat(s.replace("Z", "+00:00"))


def read_events(patterns):
    for pattern in patterns:
        for path in sorted(glob.glob(pattern)):
            opener = gzip.open if path.endswith(".gz") else open
            with opener(path, "rt", encoding="utf-8", errors="replace") as f:
                for line in f:
                    try:
                        yield json.loads(line)
                    except ValueError:
                        continue


class Geo:
    def __init__(self, city_path, asn_path):
        self.city = self.asn = None
        try:
            import maxminddb
            if city_path and os.path.exists(city_path):
                self.city = maxminddb.open_database(city_path)
            if asn_path and os.path.exists(asn_path):
                self.asn = maxminddb.open_database(asn_path)
        except ImportError:
            pass
        self.cache = {}

    def lookup(self, ip):
        if ip in self.cache:
            return self.cache[ip]
        out = {"country": "??", "country_name": "Unknown", "city": "", "lat": None, "lon": None,
               "asn": None, "org": "Unknown"}
        try:
            if self.city:
                r = self.city.get(ip) or {}
                c = r.get("country") or r.get("registered_country") or {}
                out["country"] = c.get("iso_code", "??")
                out["country_name"] = (c.get("names") or {}).get("en", "Unknown")
                out["city"] = ((r.get("city") or {}).get("names") or {}).get("en", "")
                loc = r.get("location") or {}
                if "latitude" in loc:
                    # Round to ~10 km so a dot never points at a building.
                    out["lat"], out["lon"] = round(loc["latitude"], 1), round(loc["longitude"], 1)
            if self.asn:
                r = self.asn.get(ip) or {}
                out["asn"] = r.get("autonomous_system_number")
                out["org"] = r.get("autonomous_system_organization", "Unknown")
        except ValueError:
            pass
        self.cache[ip] = out
        return out


def sync_mail_from_s3(uri, local_dir):
    """Copy new mail-event JSON files written by the SES Lambda into local_dir."""
    import boto3
    bucket, _, prefix = uri.removeprefix("s3://").partition("/")
    s3 = boto3.client("s3")
    os.makedirs(local_dir, exist_ok=True)
    have = set(os.listdir(local_dir))
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix=prefix):
        for obj in page.get("Contents", []):
            name = obj["Key"].rsplit("/", 1)[-1]
            if name and name not in have:
                s3.download_file(bucket, obj["Key"], os.path.join(local_dir, name))


def top(counter, ips_by_key, min_ips, n=10, label_fn=safe):
    rows = []
    for key, count in counter.most_common():
        if len(ips_by_key[key]) < min_ips:
            continue
        rows.append({"label": label_fn(key), "n": count, "ips": len(ips_by_key[key])})
        if len(rows) == n:
            break
    return rows


PEOPLE_KINDS = ("sql", "csv", "newsletter", "orders", "api")


# nginx counts bytes handed to the network, and up to this much can still be in
# the server's send buffer when a visitor hangs up (sndbuf in deploy/nginx.conf).
SEND_BUFFER = 256 * 1024


def people_in(e):
    """Fake people one logged download delivered, whole or cut off."""
    people = int(e.get("people") or 0)
    if e.get("done") == "OK":
        return people
    start, _, end = (e.get("span") or "").partition("-")
    if not end:
        return 0   # an unfinished zip: can't tell what was readable
    start, end = int(start), int(end)
    got = int(e.get("bytes") or 0) - SEND_BUFFER
    return int(people * min(max((got - start) / max(end - start, 1), 0), 1))


def released(patterns, launch, mine):
    """Fake people who really left the server, from the nginx log.

    The app knows which file it handed over; only nginx knows how much of it was
    sent. Each download counts once, by its best attempt. A cut-off one counts
    only the people in the part that was sent.
    """
    dumps, finished, last = {}, set(), None
    for e in read_events(patterns):
        if not e.get("dump") or e.get("status") != 200:
            continue
        ts = parse_ts(e["ts"]) if e.get("ts") else None
        if (launch and ts and ts < launch) or is_ignored(e.get("ip") or "", mine):
            continue
        try:
            n = people_in(e)
        except ValueError:
            continue
        if not n:
            continue
        dumps[e["dump"]] = max(n, dumps.get(e["dump"], 0))
        if e.get("done") == "OK":
            finished.add(e["dump"])
        last = max(last, ts) if last and ts else ts or last
    return {"people": sum(dumps.values()), "files": len(finished), "partial": len(dumps) - len(finished),
            "last_at": last.isoformat(timespec="seconds").replace("+00:00", "Z") if last else None}


def key_use_rows(uses, dumps_state, geo, intent):
    """One row per address that used the decoy AWS key, however many calls it made.

    Every config file holds the same key, so a use can be tied to a theft only
    when the same address did both.
    """
    rows = []
    for ip, (first, n) in uses.items():
        row = {"ts": first.isoformat(timespec="seconds").replace("+00:00", "Z"), "tracker": "aws_canary_key_used",
               "confidence": "high", "source": "aws", "uses": n, "seen_from": geo.lookup(ip)["country_name"]}
        goals = intent.goals_for(ip)
        if goals:
            row["goals"] = goals
        took = [d for d in dumps_state.values() if d["ip"] == ip and d["kind"] == "secrets"
                and d["ts"] <= first.timestamp()]
        if took:
            d = max(took, key=lambda x: x["ts"])
            row.update(issued_from=geo.lookup(ip)["country_name"], issued_path=safe(d["path"], 60),
                       hours_after_theft=round((first.timestamp() - d["ts"]) / 3600, 3))
        rows.append(row)
    return rows


def tracker_countries(rows):
    """Where stolen data was used from: tries and hits per country."""
    out = {}
    for r in rows:
        if r.get("seen_from"):
            c = out.setdefault(safe(r["seen_from"], 60), {"n": 0, "hits": 0})
            c["n"] += r.get("uses", 1)
            c["hits"] += 1
    return [{"label": k, **v} for k, v in sorted(out.items(), key=lambda kv: (-kv[1]["n"], kv[0]))]


def ignored_networks(text):
    """HT_IGNORE_IPS: the owner's own addresses (comma-separated IPs or CIDRs)."""
    return [ipaddress.ip_network(x.strip(), strict=False) for x in (text or "").split(",") if x.strip()]


def is_ignored(ip, nets):
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return addr.is_loopback or any(addr in n for n in nets)


def alert_new_hits(stats, seen_path, publish):
    """Email once per new high-confidence hit seen over SSH or by email.

    Web hits already raise a CloudWatch alarm; these two are only worked out here.
    """
    hits = [r for r in stats["trackers"]["recent"]
            if r.get("confidence") == "high" and r.get("source") in ("ssh", "email")]
    try:
        seen = set(json.load(open(seen_path, encoding="utf-8")))
    except (OSError, ValueError):
        seen = set()
    new = [r for r in hits if f"{r.get('ts')}|{r['tracker']}" not in seen]
    if not new:
        return 0
    lines = [f"- {r['tracker']} at {r.get('ts')}, taken from {r.get('issued_from', 'unknown')}" for r in new[:20]]
    publish(f"{len(new)} new high-confidence tracker hit(s): stolen fake data was used.\n\n" + "\n".join(lines))
    with open(seen_path, "w", encoding="utf-8") as f:
        json.dump(sorted(seen | {f"{r.get('ts')}|{r['tracker']}" for r in new}), f)
    return len(new)


def build(args, cfg):
    now = datetime.now(timezone.utc)
    launch = parse_ts(args.launch_at) if args.launch_at else None
    mine = ignored_networks(os.environ.get("HT_IGNORE_IPS"))
    geo = Geo(args.geoip_city, args.geoip_asn)

    requests = 0
    ips = set()
    first_seen = None
    hourly = Counter()
    daily = Counter()
    paths, path_ips = Counter(), defaultdict(set)
    users, user_ips = Counter(), defaultdict(set)
    pws, pw_ips, pw_plain = Counter(), defaultdict(set), {}
    tech, tech_ips = Counter(), defaultdict(set)
    countries, country_names = Counter(), {}
    asns, asn_names = Counter(), {}
    places = defaultdict(lambda: {"n": 0, "ips": set()})
    loot_new, loot_kind = Counter(), Counter()
    logins, login_ok = 0, 0
    uploads, pingbacks = 0, 0
    tracker_rows = []
    story_uses = []
    key_uses = {}
    ssh = SSHStats()
    camps = Campaigns()
    intent = Intent()
    activity = Counter()
    aims, aim_ips = Counter(), defaultdict(set)
    ssh_opened, ssh_people = {}, {}
    dumps_state = {}
    if args.state and os.path.exists(args.state):
        dumps_state = State(args.state).all_dumps()

    for e in read_events(args.events):
        ev, ip = e.get("event"), e.get("ip")
        ts = parse_ts(e["ts"]) if e.get("ts") else None
        if ev == "ssh_list_opened" and ts and ip and e.get("dump") not in dumps_state:
            ssh_opened.setdefault(str(e.get("dump")), (ts.timestamp(), ip, safe(e.get("path"), 100)))
        # Our own visits (before launch, from the server itself, or from the owner) are not attacks.
        if (launch and ts and ts < launch) or (ip and is_ignored(ip, mine)):
            continue
        if ev and ev.startswith("ssh_") and ip:
            ssh.add(e, ip, ts, geo)
            if ev in ("ssh_list_opened", "ssh_list_delivered"):
                n = min(int(e.get("people") or 0), cfg.flood_per_dump) if ev == "ssh_list_delivered" else 0
                old = ssh_people.get(e.get("dump"), (0, None))
                ssh_people[e.get("dump")] = max(old, (n, ts), key=lambda x: x[0])
            intent.ssh_event(ip, e)
            camps.see(ip, ts)
            activity[ip] += 1
            if ev == "ssh_command" and e.get("cmd"):
                camps.ssh_cmd(ip, e["cmd"])
            for t in e.get("techniques") or []:
                tech[t] += 1
                tech_ips[t].add(ip)
            continue
        if ev == "http_request" and ip:
            requests += 1
            ips.add(ip)
            camps.see(ip, ts)
            camps.web_path(ip, e.get("path") or "/")
            activity[ip] += 1
            if ts:
                first_seen = ts if first_seen is None or ts < first_seen else first_seen
                if now - ts <= timedelta(days=7):
                    hourly[ts.strftime("%Y-%m-%dT%H:00Z")] += 1
                daily[ts.strftime("%Y-%m-%d")] += 1
            p = e.get("path") or "/"
            paths[p] += 1
            aim = wanted(p, e.get("techniques"))
            aims[aim] += 1
            aim_ips[aim].add(ip)
            path_ips[p].add(ip)
            for t in e.get("techniques") or []:
                tech[t] += 1
                tech_ips[t].add(ip)
            g = geo.lookup(ip)
            countries[g["country"]] += 1
            country_names[g["country"]] = g["country_name"]
            if g["asn"]:
                asns[g["asn"]] += 1
                asn_names[g["asn"]] = g["org"]
            if g["lat"] is not None:
                k = (g["lat"], g["lon"])
                places[k]["n"] += 1
                places[k]["ips"].add(ip)
                places[k]["city"] = g["city"]
                places[k]["country"] = g["country_name"]
        elif ev == "login_attempt":
            logins += 1
            login_ok += 1 if e.get("success") else 0
            u = (e.get("username") or "").strip()
            if u:
                users[u] += 1
                user_ips[u].add(ip)
            h = e.get("pw_hmac")
            if h:
                pws[h] += 1
                pw_ips[h].add(ip)
                if e.get("pw"):
                    pw_plain[h] = e["pw"]
        elif ev == "loot_issued":
            loot_kind[e.get("kind")] += 1
            if e.get("new_dump"):
                loot_new["people" if e.get("kind") in PEOPLE_KINDS else "config"] += 1
        elif ev == "upload_attempt":
            uploads += 1
        elif ev == "pingback_attempt":
            pingbacks += 1
        elif ev == "tracker_hit" and e.get("tracker") == "aws_canary_key_used":
            src = e.get("canary_src_ip")
            if src and ts and not is_ignored(src, mine):
                first, n = key_uses.get(src, (ts, 0))
                key_uses[src] = (min(first, ts), n + int(e.get("uses") or 1))
                intent.key_use(src, e)
        elif ev == "tracker_hit":
            row = {"ts": e.get("ts"), "tracker": e.get("tracker"), "confidence": e.get("confidence"),
                   "source": safe(e.get("source"), 40)}
            if ip:
                row["seen_from"] = geo.lookup(ip)["country_name"]
            d = dumps_state.get(e.get("dump_id"))
            if d:
                issued = datetime.fromtimestamp(d["ts"], timezone.utc)
                row["issued_from"] = geo.lookup(d["ip"])["country_name"]
                row["issued_path"] = safe(d["path"], 60)
                if ts:
                    row["hours_after_theft"] = round((ts - issued).total_seconds() / 3600, 1)
            tracker_rows.append(row)
            if ip and ts and row["confidence"] == "high":
                story_uses.append({"ts": ts.timestamp(), "ip": ip, "tracker": row["tracker"], "dump_id": e.get("dump_id")})

    flood = released(getattr(args, "access_log", None) or [], launch, mine)
    # Lists taken from the fake SSH server count the same way: once each.
    for n, _ in ssh_people.values():
        loot_new["people"] += 1
        loot_kind["csv"] += 1
        flood["people"] += n
        flood["files"] += n == cfg.flood_per_dump
        flood["partial"] += 0 < n < cfg.flood_per_dump
    if ssh_opened and args.state:
        ssh_lists.record(State(args.state), Store(cfg), dumps_state, ssh_opened)
    mail = build_mail(args, cfg, dumps_state, geo)
    tracker_rows.extend(mail.pop("_tracker_rows"))
    tracker_rows.extend(ssh_tracker_rows(ssh, cfg, args.state, dumps_state, geo, story_uses))
    tracker_rows.extend(key_use_rows(key_uses, dumps_state, geo, intent))
    tracker_rows.sort(key=lambda r: r.get("ts") or "", reverse=True)

    story_uses += [{"ts": first.timestamp(), "ip": ip, "tracker": "aws_canary_key_used", "n": n, "goals": intent.goals_for(ip)}
                   for ip, (first, n) in key_uses.items()]
    dumps_public = {k: d for k, d in dumps_state.items()
                    if not is_ignored(d["ip"], mine) and not (launch and d["ts"] < launch.timestamp())}
    chains = story.first_uses(story_uses, dumps_public)
    known = {}
    reputation, reports = {"checked": 0}, None
    key = os.environ.get("HT_ABUSEIPDB_KEY")
    cache = getattr(args, "abuseipdb_cache", None)
    if key and cache:
        rep = Reputation(cache, key)
        known = rep.lookup_many([ip for ip, _ in activity.most_common()])
        reputation = summarize(known)
        reports = report_totals(rep.db)

    start = launch or first_seen
    first_attack_min = None
    if launch and first_seen:
        first_attack_min = round((first_seen - launch).total_seconds() / 60, 1)

    hours = []
    if hourly:
        end = now.replace(minute=0, second=0, microsecond=0)
        for i in range(167, -1, -1):
            k = (end - timedelta(hours=i)).strftime("%Y-%m-%dT%H:00Z")
            hours.append({"t": k, "n": hourly.get(k, 0)})

    campaigns = camps.result(geo)
    return {
        "generated_at": now.isoformat(timespec="seconds").replace("+00:00", "Z"),
        "launch_at": start.isoformat(timespec="seconds").replace("+00:00", "Z") if start else None,
        "shop_name": cfg.shop_name,
        "totals": {
            "requests": requests, "unique_ips": len(ips), "countries": len([c for c in countries if c != "??"]),
            "login_attempts": logins, "fake_logins_succeeded": login_ok, "downloads": sum(loot_new.values()),
            "fake_people_released": flood["people"], "people_files_completed": flood["files"],
            "people_files_partial": flood["partial"],
            "people_files_started": loot_new["people"], "config_files_taken": loot_new["config"], "upload_attempts": uploads, "pingback_attempts": pingbacks,
            "tracker_hits": len(tracker_rows), "decoy_key_uses": sum(n for _, n in key_uses.values()),
            "decoy_key_users": len(key_uses),
            "tracker_hits_high": len([r for r in tracker_rows if r.get("confidence") == "high"]),
            "minutes_to_first_request": first_attack_min,
        },
        "hourly": hours,
        "daily": [{"d": d, "n": daily[d]} for d in sorted(daily)],
        "top_paths": top(paths, path_ips, MIN_IPS_PATH),
        "top_usernames": top(users, user_ips, MIN_IPS_CRED),
        "top_passwords": [r for r in top(pws, pw_ips, MIN_IPS_CRED, n=50, label_fn=lambda h: pw_plain.get(h, ""))
                          if r["label"]][:10],
        "techniques": [{"id": t, "name": TECHNIQUES.get(t, t), "n": n, "ips": len(tech_ips[t])}
                       for t, n in tech.most_common()],
        "countries": [{"code": c, "name": safe(country_names.get(c, c), 60), "n": n} for c, n in countries.most_common(12)],
        "networks": [{"asn": a, "org": safe(asn_names.get(a), 60), "n": n} for a, n in asns.most_common(10)],
        "map": sorted([{"lat": k[0], "lon": k[1], "n": v["n"], "ips": len(v["ips"]), "city": safe(v.get("city"), 60),
                        "country": safe(v.get("country"), 60)} for k, v in places.items()],
                      key=lambda r: -r["n"])[:400],
        "loot_by_kind": dict(loot_kind),
        "trackers": {
            "by_type": dict(Counter(r["tracker"] for r in tracker_rows)),
            "recent": tracker_rows[:50],
            "by_country": tracker_countries(tracker_rows),
            "fastest_hours": min((r["hours_after_theft"] for r in tracker_rows if "hours_after_theft" in r), default=None),
        },
        "wanted": [{"label": a, "n": n, "ips": len(aim_ips[a])} for a, n in aims.most_common()],
        "intent": intent.result(),
        "mail": mail,
        "ssh": {**ssh.summary(), "replay": story.replay(ssh.typed, MIN_IPS_COMMAND, lambda c: defang(safe(c, 120)), ssh_goals)},
        "campaigns": campaigns,
        "bot_groups": camps.bot_groups,
        "loop": story.loop(aim_ips, dumps_public, story_uses, mail.get("addresses_hit", {}).get("marker", 0), chains),
        "incident": story.incident(chains, geo, lambda ip: (known.get(ip) or {}).get("usageType"),
                                   lambda t: datetime.fromtimestamp(t, timezone.utc).strftime("%Y-%m-%d")),
        "changes": CHANGES,
        "reputation": reputation,
        "reports": reports,
        "method": {
            "min_ips_to_publish_path": MIN_IPS_PATH,
            "min_ips_to_publish_credential": MIN_IPS_CRED,
            "min_ips_to_publish_command": MIN_IPS_COMMAND,
            "min_ips_for_campaign": MIN_IPS_CAMPAIGN,
            "customers": cfg.customers, "control_addresses": cfg.control_addresses,
            "people_per_download": cfg.flood_per_dump,
        },
    }


def build_mail(args, cfg, dumps_state, geo):
    """Classify every email that reached a trap domain, against the control group."""
    out = {"received": 0, "by_kind": Counter(), "_tracker_rows": []}
    if not args.mail_dir or not os.path.isdir(args.mail_dir):
        out["by_kind"] = {}
        out["rate_per_address"] = None
        return out
    store = Store(cfg)
    state = State(args.state) if args.state and os.path.exists(args.state) else None
    mine = ignored_networks(os.environ.get("HT_IGNORE_IPS"))
    published = state.people_released(lambda ip: is_ignored(ip, mine)) if state else 0
    hit_addresses = defaultdict(set)
    for name in sorted(os.listdir(args.mail_dir)):
        try:
            m = json.load(open(os.path.join(args.mail_dir, name), encoding="utf-8"))
        except (ValueError, OSError):
            continue
        out["received"] += 1
        for rcpt in m.get("recipients", []):
            kind, detail = store.classify_email(rcpt, state.dump_for_marker if state else None)
            if kind == "foreign":
                continue
            out["by_kind"][kind] += 1
            hit_addresses[kind].add(rcpt.lower())
            if kind in ("stable", "marker"):
                row = {"ts": m.get("received_at"), "tracker": f"email_to_{kind}_address",
                       "confidence": "high" if kind == "marker" else "medium", "source": "email"}
                d = dumps_state.get(detail) if kind == "marker" else None
                if d:
                    issued = datetime.fromtimestamp(d["ts"], timezone.utc)
                    row["issued_from"] = geo.lookup(d["ip"])["country_name"]
                    row["issued_path"] = safe(d["path"], 60)
                    if m.get("received_at"):
                        row["hours_after_theft"] = round(
                            (parse_ts(m["received_at"]) - issued).total_seconds() / 3600, 1)
                out["_tracker_rows"].append(row)
    stable_rate = len(hit_addresses["marker"]) / published if published else 0
    control_rate = len(hit_addresses["control"]) / max(cfg.control_addresses, 1)
    out["by_kind"] = dict(out["by_kind"])
    out["addresses_hit"] = {k: len(v) for k, v in hit_addresses.items()}
    out["published_addresses"] = published
    out["rate_per_address"] = {
        "published": round(stable_rate, 5), "control": round(control_rate, 5),
        # How many times more often a published address gets mail than one never published.
        "lift": round(stable_rate / control_rate, 2) if control_rate else None,
    }
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--events", nargs="+", default=["var/events.jsonl"],
                    help="event files or globs; include the SSH log (ssh.jsonl*) too")
    ap.add_argument("--access-log", nargs="*", default=[], help="nginx JSON logs, to count downloads that really left")
    ap.add_argument("--state", default="var/state.sqlite3")
    ap.add_argument("--mail-dir", default="var/mail-events")
    ap.add_argument("--mail-s3", default=None)
    ap.add_argument("--geoip-city", default=None)
    ap.add_argument("--geoip-asn", default=None)
    ap.add_argument("--launch-at", default=os.environ.get("HT_LAUNCH_AT"))
    ap.add_argument("--abuseipdb-cache", default=None,
                    help="SQLite cache file; lookups run only if HT_ABUSEIPDB_KEY is set")
    ap.add_argument("--ssh-lists", default=None, help="folder of customer lists for the fake SSH server to keep filled")
    ap.add_argument("--out", default="var/stats.json")
    ap.add_argument("--s3-out", default=None)
    args = ap.parse_args()
    cfg = load_config()
    if args.ssh_lists:
        try:
            ssh_lists.top_up(Store(cfg), args.ssh_lists)
        except Exception as e:  # the bait must never stop the dashboard
            print(f"ssh lists: {e}", file=sys.stderr)
    if args.mail_s3:
        sync_mail_from_s3(args.mail_s3, args.mail_dir)
    stats = build(args, cfg)
    os.makedirs(os.path.dirname(os.path.abspath(args.out)), exist_ok=True)
    tmp = args.out + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(stats, f, ensure_ascii=False, separators=(",", ":"))
    os.replace(tmp, args.out)
    if args.s3_out:
        import boto3
        bucket, _, key = args.s3_out.removeprefix("s3://").partition("/")
        boto3.client("s3").upload_file(args.out, bucket, key, ExtraArgs={"ContentType": "application/json"})
    topic = os.environ.get("HT_ALERT_TOPIC")
    if topic:
        import boto3
        try:
            alert_new_hits(stats, os.path.join(os.path.dirname(os.path.abspath(args.out)), "alerted.json"),
                           lambda msg: boto3.client("sns").publish(
                               TopicArn=topic, Subject="Honeytrail: stolen data was used", Message=msg))
        except Exception as e:  # an email problem must not stop the dashboard
            print(f"alert failed: {e}", file=sys.stderr)
    print(f"wrote {args.out}: {stats['totals']}")


if __name__ == "__main__":
    main()
