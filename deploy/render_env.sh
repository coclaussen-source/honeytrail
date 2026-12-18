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
umask 077
cat > /etc/honeytrail/env <<EOT
HT_SECRET=$SECRET
HT_SITE_URL=$SITE_URL
HT_TRAP_DOMAINS=$(get trap_domains)
HT_LAUNCH_AT=$(get launch_at)
HT_CANARY_AWS_KEY_ID=$(get canary_aws_key_id)
HT_CANARY_AWS_SECRET=$(get canary_aws_secret)
HT_CANARY_WEBHOOK_TOKEN=$(get canary_webhook_token)
HT_EVENT_LOG=/var/log/honeytrail/events.jsonl
HT_STATE_DB=/var/lib/honeytrail/state.sqlite3
HT_TRUST_PROXY=1
EOT
echo "wrote /etc/honeytrail/env (site: $SITE_URL)"
