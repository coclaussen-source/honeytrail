"""Weekly plain-text summary, emailed through the honeytrail-alerts SNS topic.

Reads the stats.json the stats job already built, so it holds nothing the
public dashboard doesn't (no IP addresses, no rare passwords).

    python stats/weekly_report.py --stats /var/lib/honeytrail-stats/stats.json --topic-arn arn:...
    python stats/weekly_report.py --stats var/stats.json --print     # just show it
"""
import argparse
import json
import os
from datetime import datetime, timedelta, timezone

DASHBOARD = os.environ.get("HT_DASHBOARD_URL", "https://coclaussen-source.github.io/honeytrail/")
TRACKER_TEXT = {
    "planted_secret_reused": "planted password from a stolen config file tried at the login page",
    "planted_secret_reused_ssh": "planted password from a stolen config file tried on SSH",
    "cracked_canary_password": "planted customer password cracked and used",
    "canary_password_only": "planted customer password tried with another username",
    "canary_password_on_ssh": "planted customer password tried on SSH",
    "shop_admin_password_on_ssh": "fake shop admin password tried on SSH",
    "marker_account_used": "account unique to one stolen download used to log in",
    "customer_account_used": "fake customer account used to log in",
    "aws_canary_key_used": "fake AWS key from a stolen .env used",
    "email_to_marker_address": "email to an address unique to one stolen download",
    "email_to_stable_address": "email to a fake customer address",
}


def n(x):
    return f"{x or 0:,}"


def build_report(s, now=None):
    now = now or datetime.now(timezone.utc)
    week_ago = now - timedelta(days=7)
    t, ssh = s.get("totals", {}), s.get("ssh") or {}
    last7 = sum(d["n"] for d in s.get("daily", []) if d["d"] >= week_ago.strftime("%Y-%m-%d"))
    hits = [r for r in (s.get("trackers") or {}).get("recent", []) if (r.get("ts") or "") >= week_ago.isoformat()[:19]]
    lines = [
        f"Honeytrail weekly report, {now:%b %d, %Y}",
        "",
        f"Web requests this week: {n(last7)}  (all time: {n(t.get('requests'))} from {n(t.get('unique_ips'))} IPs, "
        f"{n(t.get('countries'))} countries)",
        f"Login attempts on the fake shop: {n(t.get('login_attempts'))}, "
        f"{n(t.get('fake_logins_succeeded'))} got into the fake admin",
        f"Fake people released: {n(t.get('fake_people_released'))} in {n(t.get('people_files_completed'))} finished "
        f"and {n(t.get('people_files_partial'))} partial downloads ({n(t.get('people_files_started'))} started)",
        f"Fake config files taken: {n(t.get('config_files_taken'))}",
        f"SSH: {n(ssh.get('connections'))} connections, {n(ssh.get('login_attempts'))} logins tried, "
        f"{n(ssh.get('commands'))} commands typed, {n(ssh.get('download_attempts'))} download attempts (all blocked)",
        "",
        f"Tracker hits this week: {len(hits)}  (all time: {n(t.get('tracker_hits'))}, "
        f"{n(t.get('tracker_hits_high'))} high confidence)",
    ]
    for r in hits[:10]:
        where = []
        if r.get("issued_from"):
            where.append(f"taken from {r['issued_from']}")
        if r.get("seen_from"):
            where.append(f"used from {r['seen_from']}")
        if r.get("hours_after_theft") is not None:
            where.append(f"{r['hours_after_theft']} h after theft")
        lines.append(f"  - [{r.get('confidence')}] {TRACKER_TEXT.get(r.get('tracker'), r.get('tracker'))}"
                     + (f" ({', '.join(where)})" if where else ""))
    camps = (s.get("campaigns") or [])[:3]
    if camps:
        lines += ["", "Biggest campaigns (IPs running the same script):"]
        for c in camps:
            lines.append(f"  - {c['ips']} IPs, {c['kind']}: {c['label'][:90]}")
    rep = s.get("reputation") or {}
    if rep.get("checked"):
        lines += ["", f"AbuseIPDB: {rep['checked']} visiting IPs checked, {rep['pct_already_reported']}% already "
                      f"reported, {rep['pct_unknown']}% unknown to AbuseIPDB."]
    sent = s.get("reports")
    if sent:
        lines.append(f"Reported by us to AbuseIPDB: {n(sent['ips'])} attacking IPs, {n(sent['new_ips'])} not reported by "
                     "anyone in the year before.")
    tech = s.get("techniques") or []
    if tech:
        lines += ["", "Top attack techniques (MITRE ATT&CK):"]
        lines += [f"  - {x['id']} {x['name']}: {n(x['n'])}" for x in tech[:5]]
    paths = s.get("top_paths") or []
    if paths:
        lines += ["", "Most requested paths:"] + [f"  - {p['label']}  ({n(p['n'])})" for p in paths[:5]]
    lines += ["", f"Dashboard: {DASHBOARD}", "",
              "You get this because you subscribed to honeytrail-alerts. All data on the honeypot is fake."]
    return "\n".join(lines)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--stats", required=True)
    ap.add_argument("--topic-arn", default=os.environ.get("HT_ALERT_TOPIC"))
    ap.add_argument("--print", action="store_true")
    a = ap.parse_args()
    s = json.load(open(a.stats, encoding="utf-8"))
    body = build_report(s)
    if a.print or not a.topic_arn:
        print(body)
        return
    import boto3
    boto3.client("sns").publish(TopicArn=a.topic_arn, Subject="Honeytrail weekly report", Message=body)
    print("sent weekly report")


if __name__ == "__main__":
    main()
