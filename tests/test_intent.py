"""The "What they tried to do" section: right labels, and no attacker text."""
import json

from stats import build_stats
from stats.intent import Intent, canary_actions, recorded_actions
from tests.test_honeytrail import env  # noqa: F401


def info(action, ua="aws-cli/2.41.1"):
    log = {"eventName": [action], "accountId": ["000000000000"]}
    return {"geo_info": {"ip": "198.51.100.3"}, "useragent": ua,
            "additional_info": {"aws_key_log_data": log}, "aws_key_log_data": log}


def test_actions_survive_a_long_user_agent_and_old_records():
    assert canary_actions(info("GetAccount", "x" * 5000)) == ["GetAccount"]
    for junk in (None, "text", [], {}, {"additional_info": "x"}, {"aws_key_log_data": {"eventName": ["<b>", 5]}}):
        assert canary_actions(junk) == []
    fake = info("GetAccount", "'eventName': ['RunInstances']")
    assert recorded_actions({"canary_info": str(fake)}) == ["GetAccount"]
    assert recorded_actions({"src": "copied from Canarytokens alerts"}) == []


def test_aws_action_names_with_an_api_date():
    i = Intent()
    for ip, action in (("a", "ListFunctions20150331"), ("b", "ListFunctions"), ("c", "MadeUp20150331v2")):
        i.key_use(ip, {"canary_actions": [action]})
    assert i.result()["aws_key"] == [
        {"label": "Look for stored data or secrets", "n": 2, "uses": 2, "actions": ["ListFunctions"]},
        {"label": "Something else", "n": 1, "uses": 1, "actions": []}]
    assert i.goals_for("a") == ["Look for stored data or secrets"]


def test_ssh_goals():
    i = Intent()
    for ip, cmd in (("a", "ps | grep '[Mm]iner'"), ("a", "ls -la ~/.local/share/TelegramDesktop/tdata /dev/ttyGSM*"),
                    ("b", "scp -t /bin/abc"), ("b", "LC_ALL=C rm -f /bin/abc"), ("c", "echo hello")):
        i.ssh_event(ip, {"event": "ssh_command", "cmd": cmd})
    i.ssh_event("b", {"event": "ssh_upload", "sha256": "00"})
    r = i.result()
    assert r["ssh_ips"] == 3
    assert {g["label"]: g["n"] for g in r["ssh"]} == {
        "Install a program": 1, "Look for Telegram accounts": 1, "Look for a modem or SMS gateway": 1,
        "Look for or run crypto miners": 1, "Delete files or stop programs": 1}


def test_webhook_to_public_stats(env, monkeypatch):  # noqa: F811
    client, _, cfg, events = env
    cfg.canary_webhook_token = "hook"
    monkeypatch.setenv("HT_IGNORE_IPS", "192.0.2.50")
    for ip, action in (("198.51.100.3", "GetAccount"), ("198.51.100.4", "AttackerMadeThisUp"), ("192.0.2.50", "RunInstances")):
        client.post("/wp-json/cw-hooks/v1/hook", json={"memo": "x", "src_ip": ip, "additional_data": info(action)},
                    environ_base={"REMOTE_ADDR": "192.0.2.1"})
    client.post("/wp-json/cw-hooks/v1/hook", json={"memo": "x", "src_ip": "198.51.100.5"},
                environ_base={"REMOTE_ADDR": "192.0.2.1"})
    args = type("A", (), {"events": [cfg.event_log], "state": cfg.state_db, "mail_dir": None, "geoip_city": None,
                          "geoip_asn": None, "launch_at": None})
    s = build_stats.build(args, cfg)
    assert s["intent"]["aws_key"] == [
        {"label": "Send email or texts", "n": 1, "uses": 1, "actions": ["GetAccount"]},
        {"label": "Something else", "n": 1, "uses": 1, "actions": []}]
    assert (s["intent"]["aws_key_ips"], s["intent"]["aws_key_ips_unrecorded"]) == (2, 1)
    assert ["Send email or texts"] in [r.get("goals") for r in s["trackers"]["recent"]]
    text = json.dumps(s)
    assert "AttackerMadeThisUp" not in text and "198.51.100." not in text and "RunInstances" not in text
