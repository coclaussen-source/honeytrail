"""Following one theft to its first use, without giving away who did it."""
import json
import re
from collections import defaultdict

from stats import build_stats, story
from stats.intent import ssh_goals
from tests.test_honeytrail import env  # noqa: F401

T0 = 1_800_000_000


def dump(ip, ts, kind="secrets"):
    return {"ip": ip, "ts": ts, "kind": kind, "path": "/.env"}


class Places:
    def lookup(self, ip):
        return {"country_name": "Here" if ip.startswith("203.") else "There"}


def test_uses_are_tied_to_the_right_theft():
    dumps = {"d1": dump("203.0.113.1", T0), "d2": dump("203.0.113.1", T0 + 600), "d3": dump("203.0.113.9", T0)}
    uses = [{"ts": T0 + 720, "ip": "203.0.113.1", "tracker": "aws_canary_key_used", "n": 3, "goals": ["Send email or texts"]},
            {"ts": T0 + 60, "ip": "198.51.100.5", "tracker": "planted_secret_reused_ssh", "dump_id": "d3"},
            {"ts": T0 + 90, "ip": "198.51.100.6", "tracker": "aws_canary_key_used"}]
    chains = story.first_uses(uses, dumps)
    assert chains["203.0.113.1"]["uses"][0]["minutes"] == 2, "measured from that IP's latest theft"
    assert chains["203.0.113.9"]["uses"][0]["minutes"] == 1, "a planted password names the exact file"
    assert set(chains) == {"203.0.113.1", "203.0.113.9"}, "a key used by someone who stole nothing is not guessed at"
    out = story.loop({"Passwords and secret files": {"a", "b"}, "Customer files and backups": {"b", "c"}}, dumps, uses, 0, chains)
    assert out == {"looked_ips": 3, "took_ips": 2, "used_ips": 3, "spam_addresses": 0,
                   "first_use": {"median_minutes": 1.5, "matched": 2}}


def test_incident_shows_no_ip_and_no_exact_time():
    dumps = {"d1": dump("203.0.113.1", T0), "d2": dump("203.0.113.2", T0 + 5000)}
    uses = [{"ts": T0 + 30, "ip": "198.51.100.5", "tracker": "planted_secret_reused_ssh", "dump_id": "d1"},
            {"ts": T0 + 200, "ip": "203.0.113.1", "tracker": "aws_canary_key_used", "n": 4, "goals": ["Send email or texts"]},
            {"ts": T0 + 5100, "ip": "203.0.113.2", "tracker": "aws_canary_key_used"}]
    i = story.incident(story.first_uses(uses, dumps), Places(), lambda ip: "Data Center/Web Hosting/Transit", lambda t: "2027-01-15")
    assert [s["what"] for s in i["steps"]] == ["planted_secret_reused_ssh", "aws_canary_key_used"], "the fuller case wins"
    assert i["network"] == "server" and i["steps"][0]["from"] == "There" and not i["steps"][0]["same_ip"]
    text = json.dumps(i)
    assert not re.search(r"\d+\.\d+\.\d+\.\d+", text) and str(T0) not in text and "/.env" not in text
    assert story.incident({}, None, None, None) is None


def test_replay_needs_enough_ips_typing_the_same_run():
    typed = defaultdict(list)
    for ip in "abc":
        typed[ip] = ["uname -a", "ps | grep '[Mm]iner'", f"echo secret-{ip}"]
    typed["d"] = ["uname -a", "cat /root/only-me"]
    r = story.replay(typed, 3, lambda c: c, ssh_goals)
    assert r["ips"] == 3 and [c["cmd"] for c in r["commands"]] == ["uname -a", "ps | grep '[Mm]iner'"]
    assert r["commands"][1]["goals"] == ["Look for or run crypto miners"]
    assert story.replay({"a": ["x"], "b": ["x"]}, 3, lambda c: c, ssh_goals) is None


def test_new_fields_reach_public_stats(env):  # noqa: F811
    client, _, cfg, events = env
    cfg.canary_webhook_token = "hook"
    client.get("/.env", environ_base={"REMOTE_ADDR": "203.0.113.7"})
    for ip in ("203.0.113.7", "198.51.100.3"):
        client.post("/wp-json/cw-hooks/v1/hook", json={"memo": "x", "src_ip": ip}, environ_base={"REMOTE_ADDR": "192.0.2.1"})
    for ip in ("203.0.113.20", "203.0.113.21", "203.0.113.22"):
        for path in ("/", "/shop/"):
            client.get(path, environ_base={"REMOTE_ADDR": ip})
    for ip in ("203.0.113.30", "203.0.113.31", "203.0.113.32"):
        for path in ("/wp-login.php", "/xmlrpc.php"):
            client.get(path, environ_base={"REMOTE_ADDR": ip})
    args = type("A", (), {"events": [cfg.event_log], "state": cfg.state_db, "mail_dir": None, "geoip_city": None,
                          "geoip_asn": None, "launch_at": None})
    s = build_stats.build(args, cfg)
    assert s["loop"]["took_ips"] == 1 and s["loop"]["used_ips"] == 2 and s["loop"]["first_use"]["matched"] == 1
    assert s["incident"]["steps"][0]["what"] == "aws_canary_key_used"
    assert len(s["campaigns"]) == 2 and s["bot_groups"] == 1, "people looking at the shop are not called bots"
    assert s["ssh"]["replay"] is None and s["changes"][0]["id"] == "logins"
    assert "203.0.113." not in json.dumps(s) and "198.51.100." not in json.dumps(s)


def test_demo_has_every_field_the_live_page_gets(env):  # noqa: F811
    _, _, cfg, _ = env
    args = type("A", (), {"events": [cfg.event_log], "state": cfg.state_db, "mail_dir": None, "geoip_city": None,
                          "geoip_asn": None, "launch_at": None})
    live = build_stats.build(args, cfg)
    demo = json.load(open("dashboard/demo-stats.json", encoding="utf-8"))
    assert not set(live) - set(demo), set(live) - set(demo)
    assert not set(live["ssh"]) - set(demo["ssh"])
