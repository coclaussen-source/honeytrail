#!/usr/bin/env python3
"""Ask Canarytokens.org for a new decoy AWS key that reports uses to our server.

Run on the server as root. The key goes straight from Canarytokens into a
root-only file; it is never printed. Keys made on the website without a webhook
only send email, so their uses never reach the dashboard.

    sudo python3 /opt/honeytrail/deploy/new_canary.py you@example.com
"""
import json
import os
import sys
import urllib.request

API = "https://canarytokens.org/d3aece8093b71007b5ccfedad91ebb11/generate"
OUT = "/etc/honeytrail/canary.env"

env = dict(line.rstrip("\n").split("=", 1) for line in open("/etc/honeytrail/env") if "=" in line)
hook = env.get("HT_CANARY_WEBHOOK_TOKEN")
if not hook or not env["HT_SITE_URL"].startswith("https://"):
    sys.exit("need canary_webhook_token in SSM and a shop domain with HTTPS first")
req = {"token_type": "aws_keys", "memo": "Honeytrail decoy AWS key (reports to dashboard)",
       "email": sys.argv[1], "webhook_url": f"{env['HT_SITE_URL']}/wp-json/cw-hooks/v1/{hook}"}
r = urllib.request.Request(API, json.dumps(req).encode(), {"Content-Type": "application/json"})
try:
    with urllib.request.urlopen(r, timeout=60) as resp:
        d = json.load(resp)
except urllib.error.HTTPError as e:
    sys.exit(f"Canarytokens refused: HTTP {e.code} {e.read()[:200]!r}")
if not d.get("aws_access_key_id") or not d.get("aws_secret_access_key"):
    sys.exit(f"no key returned: {d.get('error_message') or sorted(d)}")
os.umask(0o077)
with open(OUT + ".tmp", "w") as f:
    f.write(f"CANARY_ID={d['aws_access_key_id']}\nCANARY_SECRET={d['aws_secret_access_key']}\n"
            f"CANARY_MANAGE=https://canarytokens.org/nest/manage/{d['auth_token']}/{d['token']}\n")
os.replace(OUT + ".tmp", OUT)
print(f"new decoy key saved (ends in {d['aws_access_key_id'][-4:]}, region {d.get('region')})")
