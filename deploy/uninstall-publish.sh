#!/bin/bash
# Ends the daily publication. What was published stays, here and in the public log; the keys stay with the sudo log.
set -euo pipefail
[ ! -f /etc/systemd/system/better-sudo-publish.timer ] || systemctl disable --quiet --now better-sudo-publish.timer
rm -f /etc/systemd/system/better-sudo-publish.{service,timer} /usr/local/sbin/better-sudo-publish /usr/local/lib/better-sudo/sigsum-policy
systemctl daemon-reload
