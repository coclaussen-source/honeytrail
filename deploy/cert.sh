#!/bin/bash
# Get and renew a Let's Encrypt certificate for the shop's domain.
# Does nothing until /honeytrail/shop_domain exists in SSM. The domain is kept
# there, not in this public repo. Runs daily; certbot only renews when due.
set -euo pipefail
source /etc/honeytrail/infra
DOMAIN=$(aws ssm get-parameter --region "$HT_REGION" --name /honeytrail/shop_domain \
  --query Parameter.Value --output text 2>/dev/null || true)
[ -n "$DOMAIN" ] || { echo "no shop domain set; keeping the self-signed certificate"; exit 0; }
[[ "$DOMAIN" =~ ^[a-z0-9-]+(\.[a-z0-9-]+)+$ ]] || { echo "bad domain in SSM" >&2; exit 1; }

if [ ! -x /opt/certbot/bin/certbot ]; then
  python3.11 -m venv /opt/certbot
  /opt/certbot/bin/pip install -q "certbot>=4,<6"
fi
install -d -m 755 /var/lib/honeytrail-acme
/opt/certbot/bin/certbot certonly --non-interactive --agree-tos --register-unsafely-without-email \
  --webroot -w /var/lib/honeytrail-acme --cert-name shop --keep-until-expiring \
  -d "$DOMAIN" -d "www.$DOMAIN"

LIVE=/etc/letsencrypt/live/shop
if ! cmp -s $LIVE/fullchain.pem /etc/nginx/honeytrail.crt; then
  install -m 644 $LIVE/fullchain.pem /etc/nginx/honeytrail.crt
  install -m 600 $LIVE/privkey.pem /etc/nginx/honeytrail.key
  nginx -t && systemctl reload nginx
  # First certificate: remember when the name became public, then switch the shop to it.
  if [ ! -f /var/lib/honeytrail-stats/domain-live-at ]; then
    date -u +%Y-%m-%dT%H:%M:%SZ > /var/lib/honeytrail-stats/domain-live-at
    bash /opt/honeytrail/deploy/render_env.sh
    systemctl restart honeytrail
  fi
  echo "certificate installed"
fi
