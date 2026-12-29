#!/bin/bash
# sudo ./deploy/uninstall-witness.sh: ends the check and closes the account's door. What was received stays in /var/lib/sudo-witness.
set -euo pipefail
[ ! -f /etc/systemd/system/sudo-witness.timer ] || systemctl disable --quiet --now sudo-witness.timer
rm -rf /etc/systemd/system/sudo-witness.{service,timer,service.d} /etc/credstore.encrypted/sudo-witness.notify-token \
    /usr/local/lib/sudo-witness /var/lib/sudo-witness/.ssh/authorized_keys
systemctl daemon-reload
