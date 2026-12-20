#!/bin/bash
# Pull the latest code and restart. GitHub Actions runs this through SSM.
set -euxo pipefail
APP=/opt/honeytrail
git -C $APP fetch --depth 1 origin main
git -C $APP reset --hard origin/main
$APP/.venv/bin/pip install -q -r $APP/requirements.txt
install -m 644 $APP/deploy/nftables.conf /etc/sysconfig/nftables.conf
install -m 644 $APP/deploy/nginx.conf /etc/nginx/conf.d/honeytrail.conf
for unit in honeytrail.service honeytrail-stats.service honeytrail-stats.timer \
            honeytrail-archive.service honeytrail-archive.timer \
            honeytrail-geoip.service honeytrail-geoip.timer; do
  install -m 644 $APP/deploy/systemd/$unit /etc/systemd/system/$unit
done
bash $APP/deploy/render_env.sh
systemctl daemon-reload
systemctl restart nftables honeytrail
nginx -t && systemctl reload nginx
echo "updated to $(git -C $APP rev-parse --short HEAD)"
