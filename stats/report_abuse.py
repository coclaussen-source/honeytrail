"""Report the clearest attackers to AbuseIPDB, at most once a day per IP.

    python stats/report_abuse.py --events ... --state ... --cache ... --mode practice
    python stats/report_abuse.py --cache ... --retract 192.0.2.1      # take our own reports back

Practice mode sends nothing to AbuseIPDB except lookups. It emails the owner the
list it would report, once per version of the rules. Send mode files the reports.

Fixed rules, no guessing. An IP is reported only if it did one of these:
  * used a password or key that exists only in our stolen files;
  * took a settings file or customer list AND hunted for MIN_PROBES or more secret
    files and security holes (the dashboard explains the bait, so a curious reader
    opening one file must never count);
  * guessed its way into the fake SSH server and typed a command with a clear goal.
Never reported: the owner, known research scanners and search engines, IPs on
AbuseIPDB's whitelist, and Tor exits, phone networks and big VPNs, which many people share.
A home connection that only used a stolen key is left alone too: thieves route that step
through hijacked home internet, so the owner is probably another victim.

Reports are public, so a comment holds only our own fixed words and counts. It
never names the shop, the server or the bait, and never copies attacker text.
"""
import argparse
import ipaddress
import json
import os
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import defaultdict
from datetime import datetime, timezone

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from honeytrail.config import load as load_config  # noqa: E402
from stats.build_stats import (Geo, SSHStats, ignored_networks, is_ignored, parse_ts, read_events,  # noqa: E402
                               ssh_tracker_rows)
from stats.intent import ssh_goals, wanted  # noqa: E402
from stats.reputation import open_db  # noqa: E402

API = "https://api.abuseipdb.com/api/v2/"
RULES = "2"            # raise this when the rules change, to get a new practice email
MIN_PROBES = 5
DAY = 86400
MAX_AGE = 55 * DAY     # AbuseIPDB refuses anything older than two months
CHECKS_PER_DAY = 980   # the free plan allows 1,000, shared with the dashboard's lookups
REPORTS_PER_DAY = 500  # the free plan allows 1,000
HUNTING = ("Passwords and secret files", "Known security holes")
SHARED_BY_MANY = ("Mobile ISP", "Search Engine Spider")
RESEARCH = ("censys", "shodan", "shadowserver", "rapid7", "binaryedge", "paloaltonetworks", "internet-measurement",
            "driftnet", "stretchoid", "onyphe", "leakix", "netcraft", "criminalip", "greynoise", "internet-census",
            "bitsight", "securitytrails", "caida", "zgrab", "internettl", "alphastrike", "google", "bing", "microsoft",
            "apple", "yandex", "baidu", "duckduckgo", "linkedin", "facebook", "archive.org", "letsencrypt",
            "thinkst", "canarytokens", "github")
# One address here is many ordinary customers at once.
SHARED_NETWORKS = ("cloudflare", "mullvad", "surfshark", "nordvpn", "protonvpn", "proton ag", "expressvpn", "starlink",
                   "spacex", "private relay")
# Companies that also rent servers to anyone: their name alone doesn't make an IP harmless.
RENTS_SERVERS = ("googleusercontent.com", "cloudapp", "google cloud", "azure")


class Seen:
    def __init__(self):
        self.probes, self.stole = set(), None
        self.used = None
        self.failed = self.ran = 0
        self.got_in, self.goals, self.ssh_at = False, set(), None


def collect(events, state_path, cfg, launch, mine):
    """Read the logs once and keep only what the rules need, per IP."""
    seen, ssh = defaultdict(Seen), SSHStats()
    later = lambda a, b: b if a is None else max(a, b)  # noqa: E731
    for e in read_events(events):
        ev, ip = e.get("event"), e.get("ip")
        if ev == "tracker_hit" and e.get("tracker") == "aws_canary_key_used":
            ip = e.get("canary_src_ip")
        if not ip or not e.get("ts"):
            continue
        when = parse_ts(e["ts"])
        if (launch and when < launch) or is_ignored(ip, mine):
            continue
        ts, s = when.timestamp(), None
        if ev == "http_request":
            if wanted(e.get("path") or "/", e.get("techniques")) in HUNTING:
                seen[ip].probes.add(e.get("path"))
        elif ev == "loot_issued":
            seen[ip].stole = later(seen[ip].stole, ts)
        elif ev == "tracker_hit" and e.get("confidence") == "high":
            seen[ip].used = later(seen[ip].used, ts)
        elif ev == "ssh_login":
            s = seen[ip]
            s.got_in = s.got_in or bool(e.get("success"))
            s.failed += not e.get("success")
            if e.get("pw_hmac"):
                ssh.login_rows.append((e["ts"], ip, e["pw_hmac"]))
        elif ev == "ssh_command":
            goals = ssh_goals(e.get("cmd") or "")
            s = seen[ip]
            s.ran += 1
            if goals:
                s.goals |= set(goals)
                s.ssh_at = later(s.ssh_at, ts)
    uses = []
    ssh_tracker_rows(ssh, cfg, state_path, {}, Geo(None, None), uses)
    for u in uses:
        seen[u["ip"]].used = later(seen[u["ip"]].used, u["ts"])
    return seen


def judge(s):
    """What one IP did, as (time, categories, comment), or None if it isn't clear enough."""
    what, cats, times = [], set(), []
    if s.used:
        what.append("Tried to use stolen login details.")
        cats |= {15}
        times.append(s.used)
    if s.stole and len(s.probes) >= MIN_PROBES:
        what.append(f"Web (TCP 80/443): requested {len(s.probes)} different secret files or known security holes, "
                    "and downloaded private files.")
        cats |= {15, 21}
        times.append(s.stole)
    if s.got_in and s.goals:
        tries = f" after {s.failed} failed {'try' if s.failed == 1 else 'tries'}" if s.failed else ""
        what.append(f"SSH (TCP 22): logged in with a guessed password{tries} and ran {s.ran} "
                    f"command{'s' if s.ran != 1 else ''}. Likely goals: {'; '.join(sorted(s.goals)).lower()}.")
        cats |= {15, 18, 22}
        times.append(s.ssh_at)
    if not what:
        return None
    ts = max(times)
    at = datetime.fromtimestamp(ts, timezone.utc)
    return ts, sorted(cats), f"Honeypot, {at:%Y-%m-%d %H:%M} UTC. " + " ".join(what)


def call(method, endpoint, key, **params):
    data = urllib.parse.urlencode(params)
    url = API + endpoint + ("" if method == "POST" else "?" + data)
    req = urllib.request.Request(url, data=data.encode() if method == "POST" else None, method=method,
                                 headers={"Key": key, "Accept": "application/json"})
    with urllib.request.urlopen(req, timeout=15) as r:
        return json.load(r)["data"]


def leave_alone(check, only_used=False):
    """Why an IP must not be reported, or None."""
    if check.get("isWhitelisted"):
        return "on AbuseIPDB's whitelist"
    if check.get("isTor"):
        return "Tor exit, shared by many people"
    if check.get("usageType") in SHARED_BY_MANY:
        return "phone network or search engine, shared by many people"
    names = " ".join([check.get("domain") or "", check.get("isp") or "", *(check.get("hostnames") or [])]).lower()
    if any(r in names for r in RESEARCH) and not any(r in names for r in RENTS_SERVERS):
        return "known scanner or big company"
    if any(r in names for r in SHARED_NETWORKS):
        return "VPN or satellite network, shared by many people"
    if only_used and check.get("usageType") != "Data Center/Web Hosting/Transit":
        return "home connection that only used a stolen key, probably hijacked"
    return None


def due(db, seen, now):
    """IPs with something new to report, newest first: one report per IP per day."""
    out = []
    for ip, s in seen.items():
        found = judge(s)
        try:
            public = ipaddress.ip_address(ip).is_global
        except ValueError:
            continue
        if not found or not public or now - found[0] > MAX_AGE:
            continue
        last = db.execute("SELECT MAX(event_ts), MAX(sent_at) FROM reports WHERE ip=?", (ip,)).fetchone()
        if last[0] is not None and (found[0] <= last[0] or now - last[1] < DAY):
            continue
        out.append((ip, *found))
    return sorted(out, key=lambda r: -r[1])


def run(db, seen, key, send, api=call, now=None):
    """Check each IP, then report it if send is on. Returns (rows, skipped, waiting)."""
    now = now or time.time()
    used = db.execute("SELECT COUNT(*) FROM calls WHERE ts > ?", (now - DAY,)).fetchone()[0]
    sent = db.execute("SELECT COUNT(*) FROM reports WHERE sent_at > ?", (now - DAY,)).fetchone()[0]
    rows, skipped, todo = [], [], due(db, seen, now)
    for i, (ip, ts, cats, comment) in enumerate(todo):
        if used >= CHECKS_PER_DAY or sent >= REPORTS_PER_DAY:
            return rows, skipped, len(todo) - i
        try:
            check = api("GET", "check", key, ipAddress=ip, maxAgeInDays=365)
        except Exception as e:  # never report an IP we couldn't check; try again tomorrow
            print(f"lookup stopped: {type(e).__name__}", file=sys.stderr)
            return rows, skipped, len(todo) - i
        used += 1
        db.execute("INSERT INTO calls VALUES (?)", (now,))
        db.commit()
        why = leave_alone(check, cats == [15])
        if why:
            skipped.append((ip, why))
            continue
        new = not check.get("totalReports")
        if send:
            try:
                api("POST", "report", key, ip=ip, categories=",".join(map(str, cats)), comment=comment,
                    timestamp=datetime.fromtimestamp(ts, timezone.utc).isoformat(timespec="seconds"))
            except urllib.error.HTTPError as e:
                print(f"report refused: HTTP {e.code}", file=sys.stderr)
                if e.code == 422:   # this one report is not accepted; the others may be
                    continue
                return rows, skipped, len(todo) - i
            except Exception as e:
                print(f"reporting stopped: {type(e).__name__}", file=sys.stderr)
                return rows, skipped, len(todo) - i
            sent += 1
            db.execute("INSERT INTO reports VALUES (?,?,?,?)", (ip, ts, time.time(), int(new)))
            db.commit()
        rows.append({"ip": ip, "new": new, "categories": cats, "comment": comment,
                     "network": check.get("usageType") or "Unknown", "isp": check.get("isp") or "",
                     "others": check.get("totalReports") or 0})
    return rows, skipped, 0


def practice_email(rows, skipped, waiting):
    new = sum(r["new"] for r in rows)
    lines = ["PRACTICE LIST. Nothing was reported to AbuseIPDB.", "",
             f"Would report: {len(rows)} IPs, {new} of them not reported by anyone in the past year.",
             f"Left alone: {len(skipped)}.  Not checked yet (daily limit): {waiting}.", "", "WOULD REPORT"]
    for r in rows:
        lines += [f"{r['ip']}  [{r['isp'][:40]}, {r['network']}]  {'NEW' if r['new'] else str(r['others']) + ' earlier reports'}",
                  f"   {r['comment']}"]
    lines += ["", "LEFT ALONE"] + [f"{ip}  {why}" for ip, why in skipped]
    # SNS refuses messages over 256 KB.
    return "\n".join(lines).encode("utf-8")[:240_000].decode("utf-8", "ignore")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--events", nargs="+", default=["var/events.jsonl"])
    ap.add_argument("--state", default="var/state.sqlite3")
    ap.add_argument("--cache", required=True, help="the SQLite file reputation.py uses")
    ap.add_argument("--mode", choices=("practice", "send"), default="practice")
    ap.add_argument("--launch-at", default=os.environ.get("HT_LAUNCH_AT"))
    ap.add_argument("--retract", metavar="IP", help="delete every report we made about this IP")
    a = ap.parse_args()
    key = os.environ.get("HT_ABUSEIPDB_KEY")
    if not key:
        print("no AbuseIPDB key, nothing to do")
        return
    db = open_db(a.cache)
    if a.retract:
        call("DELETE", "clear-address", key, ipAddress=a.retract)
        db.execute("DELETE FROM reports WHERE ip=?", (a.retract,))
        db.commit()
        print("our reports about that IP are deleted")
        return
    marker = a.cache + f".practice-{RULES}"
    if a.mode == "practice" and os.path.exists(marker):
        print("practice list already sent for these rules")
        return
    seen = collect(a.events, a.state, load_config(), parse_ts(a.launch_at) if a.launch_at else None,
                   ignored_networks(os.environ.get("HT_IGNORE_IPS")))
    rows, skipped, waiting = run(db, seen, key, a.mode == "send")
    print(f"{a.mode}: {len(rows)} IPs, {len(skipped)} left alone, {waiting} waiting")
    topic = os.environ.get("HT_ALERT_TOPIC")
    if a.mode == "practice" and topic:
        import boto3
        boto3.client("sns").publish(TopicArn=topic, Subject="Honeytrail: practice report list",
                                    Message=practice_email(rows, skipped, waiting))
        open(marker, "w").close()


if __name__ == "__main__":
    main()
