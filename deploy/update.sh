#!/bin/bash
# Pull the latest code and restart. GitHub Actions runs this through SSM.
#
# Bash keeps reading the old copy of a script after git replaces it, so the
# first pass only pulls, then hands over to the freshly pulled copy.
set -euxo pipefail
APP=/opt/honeytrail
if [ "${1:-}" != "--pulled" ]; then
  git -C $APP fetch --depth 1 origin main
  git -C $APP reset --hard origin/main
  exec bash $APP/deploy/update.sh --pulled
fi

$APP/.venv/bin/pip install -q -r $APP/requirements.txt
bash $APP/deploy/install_cowrie.sh

# Check the new firewall rules before loading them, so a bad file can never
# leave the server with no firewall.
nft -c -f $APP/deploy/nftables.conf
install -m 644 $APP/deploy/nftables.conf /etc/sysconfig/nftables.conf
install -m 644 $APP/deploy/nginx.conf /etc/nginx/conf.d/honeytrail.conf
install -m 644 $APP/deploy/logrotate.conf /etc/logrotate.d/honeytrail
for unit in honeytrail.service honeytrail-stats.service honeytrail-stats.timer \
            honeytrail-archive.service honeytrail-archive.timer \
            honeytrail-geoip.service honeytrail-geoip.timer \
            honeytrail-report.service honeytrail-report.timer \
            honeytrail-abuse.service honeytrail-abuse.timer \
            honeytrail-cert.service honeytrail-cert.timer; do
  install -m 644 $APP/deploy/systemd/$unit /etc/systemd/system/$unit
done
bash $APP/deploy/render_env.sh
systemctl daemon-reload
systemctl restart nftables honeytrail
systemctl enable honeytrail-cowrie honeytrail-report.timer
# Cowrie needs its customer lists ready when it starts; the stats job makes them.
systemctl start honeytrail-stats || echo "stats run failed; the timer will try again"
systemctl restart honeytrail-cowrie
systemctl start honeytrail-report.timer
systemctl enable --now honeytrail-abuse.timer
# Safe to run on every update: an attack already reported is never reported twice.
systemctl start --no-block honeytrail-abuse.service
nginx -t && systemctl reload nginx
systemctl enable --now honeytrail-cert.timer
CWA=/opt/aws/amazon-cloudwatch-agent
if ! cmp -s $APP/deploy/cwagent.json $CWA/etc/honeytrail-source.json; then
  $CWA/bin/amazon-cloudwatch-agent-ctl -a fetch-config -m ec2 -s -c file:$APP/deploy/cwagent.json
  cp $APP/deploy/cwagent.json $CWA/etc/honeytrail-source.json
fi
bash $APP/deploy/cert.sh || echo "certificate step failed; still serving the current one"
echo "updated to $(git -C $APP rev-parse --short HEAD)"
