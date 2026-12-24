#!/bin/bash
# Install or update the fake SSH server. Safe to run again (update.sh calls it).
set -euxo pipefail
APP=/opt/honeytrail
COWRIE_VERSION=3.1.13

id cowrie &>/dev/null || useradd --system --no-create-home --shell /sbin/nologin cowrie
install -d -o cowrie -g cowrie -m 750 /var/lib/cowrie /var/lib/cowrie/downloads /var/lib/cowrie/tty /var/lib/cowrie/log
# The stats job (root) and logrotate read this; the web app user cannot write here.
install -d -o cowrie -g honeytrail -m 750 /var/log/honeytrail-ssh
install -d -o root -g cowrie -m 750 /etc/cowrie
# Customer lists: the stats job fills ready/, and Cowrie moves each one to given/.
install -d -o cowrie -g cowrie -m 750 /var/lib/honeytrail-lists /var/lib/honeytrail-lists/ready /var/lib/honeytrail-lists/given

if [ ! -x /opt/cowrie/venv/bin/twistd ] || ! /opt/cowrie/venv/bin/pip show cowrie 2>/dev/null | grep -qx "Version: $COWRIE_VERSION"; then
  python3.11 -m venv /opt/cowrie/venv
  /opt/cowrie/venv/bin/pip install -q --upgrade pip
  /opt/cowrie/venv/bin/pip install -q "cowrie==$COWRIE_VERSION"
fi
SITE=$(/opt/cowrie/venv/bin/python -c "import cowrie, os; print(os.path.dirname(os.path.dirname(cowrie.__file__)))")
# Our output plugin, and access to the small stdlib-only honeytrail modules it uses.
install -m 644 $APP/honeytrail/cowrie_output.py "$SITE/cowrie/output/honeytrail.py"
echo "$APP" > "$SITE/honeytrail.pth"

install -m 640 -g cowrie $APP/deploy/cowrie/cowrie.cfg /etc/cowrie/cowrie.cfg
install -m 640 -g cowrie $APP/deploy/cowrie/userdb.txt /etc/cowrie/userdb.txt
install -m 644 $APP/deploy/cowrie/tmpfiles.conf /etc/tmpfiles.d/honeytrail-cowrie.conf
install -m 644 $APP/deploy/systemd/honeytrail-cowrie.service /etc/systemd/system/honeytrail-cowrie.service

# The real SSH daemon is not needed: admin access is through AWS Systems Manager.
systemctl disable --now sshd 2>/dev/null || true
