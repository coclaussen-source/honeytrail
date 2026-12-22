#!/bin/bash
# Write /etc/honeytrail/env from SSM Parameter Store (/honeytrail/*).
# The file is root-only; systemd reads it before dropping to the app user.
set -euo pipefail
source /etc/honeytrail/infra
get() {
  aws ssm get-parameter --region "$HT_REGION" --name "/honeytrail/$1" --with-decryption \
    --query Parameter.Value --output text 2>/dev/null || true
}
TOKEN=$(curl -s -X PUT http://169.254.169.254/latest/api/token -H "X-aws-ec2-metadata-token-ttl-seconds: 60")
PUBLIC_IP=$(curl -s -H "X-aws-ec2-metadata-token: $TOKEN" http://169.254.169.254/latest/meta-data/public-ipv4 || true)

SECRET=$(get secret)
if [ -z "$SECRET" ]; then
  echo "ERROR: /honeytrail/secret is not set in SSM. Refusing to start with a default secret." >&2
  exit 1
fi
SITE_URL=$(get site_url); SITE_URL=${SITE_URL:-http://$PUBLIC_IP}
# Once the shop's domain has a real certificate, the shop calls itself by that name.
SHOP_DOMAIN=$(get shop_domain)
if [ -n "$SHOP_DOMAIN" ] && [ -f /etc/letsencrypt/live/shop/fullchain.pem ]; then
  SITE_URL=https://$SHOP_DOMAIN
fi
CANARY_ID=$(get canary_aws_key_id); CANARY_SECRET=$(get canary_aws_secret)
# A key made by deploy/new_canary.py replaces the one in SSM.
if [ -f /etc/honeytrail/canary.env ]; then
  CANARY_ID=$(sed -n 's/^CANARY_ID=//p' /etc/honeytrail/canary.env)
  CANARY_SECRET=$(sed -n 's/^CANARY_SECRET=//p' /etc/honeytrail/canary.env)
fi
umask 077
cat > /etc/honeytrail/env <<EOT
HT_SECRET=$SECRET
HT_SITE_URL=$SITE_URL
HT_TRAP_DOMAINS=$(get trap_domains)
HT_LAUNCH_AT=$(get launch_at)
HT_CANARY_AWS_KEY_ID=$CANARY_ID
HT_CANARY_AWS_SECRET=$CANARY_SECRET
HT_CANARY_WEBHOOK_TOKEN=$(get canary_webhook_token)
HT_EVENT_LOG=/var/log/honeytrail/events.jsonl
HT_STATE_DB=/var/lib/honeytrail/state.sqlite3
HT_TRUST_PROXY=1
HT_ALERT_TOPIC=$(get alert_topic_arn)
HT_IGNORE_IPS=$(get ignore_ips),$PUBLIC_IP
EOT
HT_ABUSEIPDB_KEY=$(get abuseipdb_key)
if [ -n "$HT_ABUSEIPDB_KEY" ]; then echo "HT_ABUSEIPDB_KEY=$HT_ABUSEIPDB_KEY" >> /etc/honeytrail/env; fi

# The fake SSH server gets only a key derived for hashing passwords.
PW_KEY=$(printf '%s' "$SECRET" | /opt/honeytrail/.venv/bin/python -c \
  "import sys; sys.path.insert(0, '/opt/honeytrail'); from honeytrail.eventlog import pw_key; print(pw_key(sys.stdin.read()).hex())")
echo "HT_PW_KEY=$PW_KEY" > /etc/honeytrail/cowrie.env
echo "wrote /etc/honeytrail/env (site: $SITE_URL)"
