"""Tests that back up the claims in DESIGN.md.

If an interviewer asks "how do you know?", the answer is one of these tests.
"""
import gzip
import io
import json
import os
import re
import subprocess
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from honeytrail import attack  # noqa: E402
from honeytrail.app import create_app  # noqa: E402
from honeytrail.config import Config  # noqa: E402
from honeytrail.datagen import Store, phpass_hash, planted_secrets  # noqa: E402
from honeytrail.eventlog import password_fields  # noqa: E402

DOMAIN = "lakeshoremail.test"


def make_cfg(tmp_path, **over):
    cfg = Config()
    cfg.secret = "test-secret"
    cfg.trap_domains = [DOMAIN]
    cfg.customers = 2000
    cfg.control_addresses = 300
    cfg.canary_accounts = 20
    cfg.event_log = str(tmp_path / "events.jsonl")
    cfg.state_db = str(tmp_path / "state.sqlite3")
    for k, v in over.items():
        setattr(cfg, k, v)
    return cfg


@pytest.fixture
def env(tmp_path):
    cfg = make_cfg(tmp_path)
    app = create_app(cfg)
    ext = app.extensions["honeytrail"]

    def events(kind=None):
        rows = [json.loads(line) for line in open(cfg.event_log)]
        return [r for r in rows if kind is None or r["event"] == kind]
    return app.test_client(), ext, cfg, events


# ---------------------------------------------------------------- fake data safety
def test_no_real_person_data(tmp_path):
    store = Store(make_cfg(tmp_path))
    for c in store.customers:
        assert c.email.endswith("@" + DOMAIN), "every email must be on a domain we own"
        assert re.fullmatch(r"\(\d{3}\) 555-01\d\d", c.phone), "phones must be in the fictional 555-01XX block"
    assert len({c.email for c in store.customers}) == len(store.customers), "emails are unique"


def test_dump_contains_no_ssn_or_card_numbers(env):
    client, *_ = env
    body = client.get("/backup.sql").data.decode()
    assert not re.search(r"\b\d{3}-\d{2}-\d{4}\b", body), "no SSN-shaped values"
    assert not re.search(r"\b(?:\d[ -]?){13,16}\b", body), "no card-number-shaped values"


def test_data_is_deterministic_and_secret_keyed(tmp_path):
    a = Store(make_cfg(tmp_path))
    b = Store(make_cfg(tmp_path))
    c = Store(make_cfg(tmp_path, secret="other-secret"))
    assert [x.email for x in a.customers] == [x.email for x in b.customers]
    assert [x.email for x in a.customers] != [x.email for x in c.customers], \
        "someone reading the public code can't predict the data without the secret"


def test_controls_never_appear_in_any_download(tmp_path):
    store = Store(make_cfg(tmp_path))
    controls = set(store.controls)
    for dump in ("a1", "b2", "c3"):
        assert not controls & {c.email for c in store.rows_for(dump)}


def test_markers_unique_per_download(tmp_path):
    store = Store(make_cfg(tmp_path))
    m1 = {c.email for c in store.markers_for("dumpone")}
    m2 = {c.email for c in store.markers_for("dumptwo")}
    assert len(m1) == store.cfg.markers_per_dump
    assert not m1 & m2
    assert {c.email for c in store.markers_for("dumpone")} == m1, "same dump id rebuilds the same markers"
    rows = store.rows_for("dumpone")
    assert len(rows) == len(store.customers), "markers replace rows; the count stays realistic"


def test_canary_hashes_are_real_wordpress_hashes(tmp_path):
    from passlib.hash import phpass
    store = Store(make_cfg(tmp_path))
    c = store.canaries[0]
    assert c.pass_hash.startswith("$P$B")
    assert phpass.verify(c.canary_password, c.pass_hash), "crackable canary hash must be valid phpass"
    assert phpass_hash("x", "abcdefgh") == phpass.using(salt="abcdefgh", rounds=13).hash("x")


# ---------------------------------------------------------------- attacker input handling
def test_reflected_input_is_escaped(env):
    client, *_ = env
    r = client.post("/wp-login.php", data={"log": "<script>alert(1)</script>", "pwd": "x"})
    assert b"<script>alert(1)</script>" not in r.data
    assert b"&lt;script&gt;" in r.data


def test_xml_entity_attacks_rejected(env):
    client, *_ = env
    bomb = ('<?xml version="1.0"?><!DOCTYPE x [<!ENTITY a "aaaaaaaaaa"><!ENTITY b "&a;&a;&a;&a;&a;">]>'
            '<methodCall><methodName>&b;</methodName></methodCall>')
    assert b"parse error" in client.post("/xmlrpc.php", data=bomb, content_type="text/xml").data
    xxe = ('<?xml version="1.0"?><!DOCTYPE x [<!ENTITY e SYSTEM "file:///etc/passwd">]>'
           '<methodCall><methodName>&e;</methodName></methodCall>')
    r = client.post("/xmlrpc.php", data=xxe, content_type="text/xml")
    assert b"root:" not in r.data


def test_uploads_are_hashed_not_saved(env, tmp_path):
    client, ext, cfg, events = env
    client.post("/wp-login.php", data={"log": "admin", "pwd": "admin123"})
    client.post("/wp-admin/update.php?action=upload-plugin",
                data={"pluginzip": (io.BytesIO(b"<?php system($_GET['c']);"), "shell.php")},
                content_type="multipart/form-data")
    for root, _, files in os.walk(tmp_path):
        for name in files:
            assert b"system($_GET" not in open(os.path.join(root, name), "rb").read(), "upload content never saved"
    up = events("upload_attempt")[-1]
    assert up["filename"] == "shell.php" and len(up["sha256"]) == 64


def test_pingback_is_never_fetched(env, monkeypatch):
    client, ext, cfg, events = env
    import socket
    def boom(*a, **k):
        raise AssertionError("the honeypot must never open outbound connections")
    monkeypatch.setattr(socket, "create_connection", boom)
    monkeypatch.setattr(socket.socket, "connect", boom)
    xml = ("<?xml version='1.0'?><methodCall><methodName>pingback.ping</methodName><params>"
           "<param><value><string>http://victim.example/</string></value></param>"
           "<param><value><string>http://127.0.0.1/?p=1</string></value></param></params></methodCall>")
    client.post("/xmlrpc.php", data=xml, content_type="text/xml")
    assert events("pingback_attempt")[-1]["source_url"] == "http://victim.example/"


def test_no_open_redirect(env):
    client, *_ = env
    r = client.post("/wp-login.php", data={"log": "admin", "pwd": "admin123", "redirect_to": "https://evil.example/"})
    assert r.headers["Location"].endswith("/wp-admin/")


def test_log_lines_survive_hostile_input(env):
    client, ext, cfg, events = env
    client.get("/x", environ_base={"HTTP_USER_AGENT": "bad\x1b[31mline\x00" + "A" * 5000})
    rows = events("http_request")
    assert len(rows[-1]["ua"]) < 600 and "\x1b" not in rows[-1]["ua"] and "\x00" not in rows[-1]["ua"]


# ---------------------------------------------------------------- privacy of what bots send
def test_uncommon_passwords_are_never_stored_in_plain_text():
    f = password_fields("k", "my-real-bank-password-77")
    assert "pw" not in f and len(f["pw_hmac"]) == 20
    assert password_fields("k", "123456")["pw"] == "123456"
    assert password_fields("k", "planted!", planted=True)["pw"] == "planted!"


def test_login_log_keeps_rare_passwords_hashed(env):
    client, ext, cfg, events = env
    client.post("/wp-login.php", data={"log": "jane@example.com", "pwd": "Correct-Horse-91"})
    row = events("login_attempt")[-1]
    assert "pw" not in row and "Correct-Horse-91" not in json.dumps(events())


# ---------------------------------------------------------------- trackers fire
def test_planted_secret_reuse_traces_back_to_download(env):
    client, ext, cfg, events = env
    env_file = client.get("/.env", environ_base={"REMOTE_ADDR": "203.0.113.7"}).data.decode()
    pw = re.search(r"^DB_PASSWORD=(.+)$", env_file, re.M).group(1)
    client.post("/wp-login.php", data={"log": "admin", "pwd": pw}, environ_base={"REMOTE_ADDR": "198.51.100.9"})
    hit = [h for h in events("tracker_hit") if h["tracker"] == "planted_secret_reused"][-1]
    assert hit["issued_to_ip"] == "203.0.113.7" and hit["confidence"] == "high"


def test_each_downloader_gets_different_secrets(env):
    client, *_ = env
    a = client.get("/.env", environ_base={"REMOTE_ADDR": "203.0.113.1"}).data
    b = client.get("/.env", environ_base={"REMOTE_ADDR": "203.0.113.2"}).data
    again = client.get("/.env", environ_base={"REMOTE_ADDR": "203.0.113.1"}).data
    assert a != b and a == again


def test_marker_account_login_traces_to_download(env):
    client, ext, cfg, events = env
    client.get("/backup.sql", environ_base={"REMOTE_ADDR": "203.0.113.50"})
    marker = next(iter(ext["state"].marker_map()))
    client.post("/wp-login.php", data={"log": marker, "pwd": "anything"})
    hit = [h for h in events("tracker_hit") if h["tracker"] == "marker_account_used"][-1]
    assert hit["issued_to_ip"] == "203.0.113.50"


def test_cracked_canary_detected(env):
    client, ext, cfg, events = env
    c = ext["store"].canaries[0]
    client.post("/xmlrpc.php", content_type="text/xml", data=(
        "<?xml version='1.0'?><methodCall><methodName>wp.getUsersBlogs</methodName><params>"
        f"<param><value><string>{c.login}</string></value></param>"
        f"<param><value><string>{c.canary_password}</string></value></param></params></methodCall>"))
    assert any(h["tracker"] == "cracked_canary_password" for h in events("tracker_hit"))


def test_email_classifier(tmp_path):
    store = Store(make_cfg(tmp_path))
    marker = store.markers_for("zz")[0].email
    assert store.classify_email(store.customers[0].email)[0] == "stable"
    assert store.classify_email(store.controls[0])[0] == "control"
    assert store.classify_email(marker, {marker: "zz"}) == ("marker", "zz")
    assert store.classify_email(f"info@{DOMAIN}")[0] == "other_ours"
    assert store.classify_email("someone@gmail.com")[0] == "foreign"


# ---------------------------------------------------------------- realism
def test_looks_like_wordpress(env):
    client, *_ = env
    home = client.get("/")
    assert b'name="generator" content="WordPress' in home.data
    assert home.headers["X-Powered-By"].startswith("PHP/")
    assert client.get("/xmlrpc.php").data == b"XML-RPC server accepts POST requests only."
    assert client.get("/wp-json/wp/v2/users").json[0]["slug"] == "copperwick"
    assert client.get("/wp-config.php").data == b""
    gz = client.get("/wp-content/uploads/backups/copperwick-db-2025-11-02.sql.gz").data
    assert gzip.decompress(gz).startswith(b"-- MySQL dump")


def test_attack_tagging():
    assert "T1190" in attack.classify("/index.php", "id=1'%20UNION%20SELECT%201,2--", "Mozilla/5.0")
    assert "T1552.001" in attack.classify("/.env", "", "Mozilla/5.0")
    assert "T1595.002" in attack.classify("/", "", "WPScan v3.8.25")
    assert "T1505.003" in attack.classify("/wp-content/uploads/wso.php", "", "x")
    assert attack.classify("/shop/", "", "Mozilla/5.0 (Windows NT 10.0)") == []


# ---------------------------------------------------------------- public stats
def test_public_stats_hide_ips_and_rare_credentials(env, tmp_path):
    client, ext, cfg, events = env
    for i in range(6):
        client.post("/wp-login.php", data={"log": "admin", "pwd": "123456"}, environ_base={"REMOTE_ADDR": f"203.0.113.{i}"})
    client.post("/wp-login.php", data={"log": "rareuser", "pwd": "password"}, environ_base={"REMOTE_ADDR": "203.0.113.99"})
    sys.argv = ["x"]
    from stats import build_stats
    args = type("A", (), {"events": [cfg.event_log], "state": cfg.state_db, "mail_dir": None, "geoip_city": None,
                          "geoip_asn": None, "launch_at": None})
    stats = build_stats.build(args, cfg)
    text = json.dumps(stats)
    assert "203.0.113." not in text, "no IP addresses in public stats"
    assert [r["label"] for r in stats["top_passwords"]] == ["123456"]
    assert "rareuser" not in text, "a username tried by one IP is not published"


# ---------------------------------------------------------------- dashboard safety
def test_dashboard_never_uses_html_sinks():
    js = open(os.path.join(ROOT, "dashboard", "app.js")).read()
    code = "\n".join(line for line in js.splitlines() if not line.strip().startswith("//"))
    for sink in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(", "new Function"):
        assert sink not in code, f"{sink} would let attacker text run as code"
    html = open(os.path.join(ROOT, "dashboard", "index.html")).read()
    assert "Content-Security-Policy" in html and "script-src 'self'" in html
    assert "<script>" not in html, "no inline script"


def test_cloudformation_template_lints():
    r = subprocess.run(["cfn-lint", os.path.join(ROOT, "infra", "honeytrail.yaml")], capture_output=True, text=True)
    assert r.returncode == 0, r.stdout + r.stderr


def test_planted_secrets_differ_per_dump():
    assert planted_secrets("s", "a")["DB_PASSWORD"] != planted_secrets("s", "b")["DB_PASSWORD"]


def test_stats_ignore_prelaunch_and_local(env):
    client, ext, cfg, events = env
    client.get("/", environ_base={"REMOTE_ADDR": "127.0.0.1"})
    client.get("/", environ_base={"REMOTE_ADDR": "203.0.113.200"})
    from stats import build_stats
    args = type("A", (), {"events": [cfg.event_log], "state": cfg.state_db, "mail_dir": None, "geoip_city": None,
                          "geoip_asn": None, "launch_at": None})
    assert build_stats.build(args, cfg)["totals"]["requests"] == 1
    args.launch_at = "2999-01-01T00:00:00Z"
    assert build_stats.build(args, cfg)["totals"]["requests"] == 0
