#!/bin/bash
# Download the free MaxMind GeoLite2 City and ASN databases (needs a free MaxMind account).
set -euo pipefail
source /etc/honeytrail/infra
get() { aws ssm get-parameter --region "$HT_REGION" --name "/honeytrail/$1" --with-decryption --query Parameter.Value --output text 2>/dev/null || true; }
ACCOUNT=$(get maxmind_account_id); KEY=$(get maxmind_license_key)
[ -n "$ACCOUNT" ] && [ -n "$KEY" ] || { echo "no MaxMind credentials in SSM"; exit 1; }
tmp=$(mktemp -d)
for db in GeoLite2-City GeoLite2-ASN; do
  curl -sSfL -u "$ACCOUNT:$KEY" -o "$tmp/$db.tar.gz" \
    "https://download.maxmind.com/geoip/databases/$db/download?suffix=tar.gz"
  tar -xzf "$tmp/$db.tar.gz" -C "$tmp"
  install -m 644 "$tmp"/${db}_*/${db}.mmdb /var/lib/honeytrail-geo/$db.mmdb
done
rm -rf "$tmp"
