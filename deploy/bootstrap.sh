#!/bin/bash
# First-boot setup for the honeypot server (Amazon Linux 2023, arm64).
# Called from EC2 user data with HT_REGION, HT_DATA_BUCKET, HT_ARCHIVE_BUCKET set.
set -euxo pipefail
APP=/opt/honeytrail

dnf install -y python3.11 python3.11-pip nginx nftables amazon-cloudwatch-agent logrotate openssl

# Users: the web app runs as 'honeytrail', which may not open any network socket.
id honeytrail &>/dev/null || useradd --system --no-create-home --shell /sbin/nologin honeytrail
install -d -o honeytrail -g honeytrail -m 750 /var/log/honeytrail /var/lib/honeytrail
install -d -m 755 /var/lib/honeytrail-geo /var/lib/honeytrail-stats
install -d -m 700 /etc/honeytrail
# Let the stats job (root) read the app's files, and nginx reach the socket.
usermod -a -G honeytrail nginx

python3.11 -m venv $APP/.venv
$APP/.venv/bin/pip install --upgrade pip
$APP/.venv/bin/pip install -r $APP/requirements.txt

cat > /etc/honeytrail/infra <<EOT
HT_REGION=$HT_REGION
HT_DATA_BUCKET=$HT_DATA_BUCKET
HT_ARCHIVE_BUCKET=$HT_ARCHIVE_BUCKET
EOT
chmod 600 /etc/honeytrail/infra

# Self-signed certificate for port 443 (bots scan 443 by IP; there is no domain for the shop).
if [ ! -f /etc/nginx/honeytrail.key ]; then
  openssl req -x509 -newkey rsa:2048 -nodes -days 825 -subj "/CN=localhost" \
    -keyout /etc/nginx/honeytrail.key -out /etc/nginx/honeytrail.crt
  chmod 600 /etc/nginx/honeytrail.key
fi

install -m 644 $APP/deploy/nftables.conf /etc/sysconfig/nftables.conf
install -m 644 $APP/deploy/nginx.conf /etc/nginx/conf.d/honeytrail.conf
rm -f /etc/nginx/conf.d/default.conf
install -m 644 $APP/deploy/logrotate.conf /etc/logrotate.d/honeytrail
install -m 644 $APP/deploy/cwagent.json /opt/aws/amazon-cloudwatch-agent/etc/amazon-cloudwatch-agent.json
for unit in honeytrail.service honeytrail-stats.service honeytrail-stats.timer \
            honeytrail-archive.service honeytrail-archive.timer \
            honeytrail-geoip.service honeytrail-geoip.timer \
            honeytrail-report.service honeytrail-report.timer \
            honeytrail-abuse.service honeytrail-abuse.timer \
            honeytrail-cert.service honeytrail-cert.timer; do
  install -m 644 $APP/deploy/systemd/$unit /etc/systemd/system/$unit
done

bash $APP/deploy/install_cowrie.sh
bash $APP/deploy/render_env.sh
bash $APP/deploy/geoip.sh || echo "GeoIP download skipped"

systemctl daemon-reload
systemctl enable --now nftables
systemctl enable --now honeytrail honeytrail-cowrie
systemctl enable --now nginx
systemctl enable --now honeytrail-stats.timer honeytrail-archive.timer honeytrail-geoip.timer honeytrail-report.timer honeytrail-cert.timer honeytrail-abuse.timer
bash $APP/deploy/cert.sh || echo "certificate step skipped"
/opt/aws/amazon-cloudwatch-agent/bin/amazon-cloudwatch-agent-ctl -a fetch-config -m ec2 -s \
  -c file:/opt/aws/amazon-cloudwatch-agent/etc/amazon-cloudwatch-agent.json
echo "honeytrail bootstrap done"
