#!/bin/bash
# sudo ./deploy/rollback-approve.sh   (or run it in the emergency root shell if sudo is broken)
# Undoes deploy/install-approve.sh: restores the most recent better-sudo-confirm backup and removes
# the approval service. It does NOT re-enable a legacy console that install-approve.sh disabled;
# bring one back by hand if wanted, e.g.:  systemctl enable --now pigeon-console.service
set -Eeuo pipefail

CUR=/usr/local/libexec/better-sudo-confirm
UNIT=/etc/systemd/system/better-sudo-approve.service

[ "$(id -u)" = 0 ] || { echo "must run as root" >&2; exit 1; }

BAK="$(ls -1t "$CUR".bak-oas-* 2>/dev/null | head -1)"
[ -n "$BAK" ] || { echo "no backup found ($CUR.bak-oas-*)" >&2; exit 1; }

cat "$BAK" > "$CUR"
chown root:root "$CUR"; chmod 0750 "$CUR"
echo "restored $CUR from $BAK (sha: $(sha256sum "$CUR" | cut -d' ' -f1))"

if [ -e "$UNIT" ]; then
    systemctl disable --now better-sudo-approve.service 2>/dev/null || true
    rm -f "$UNIT"
    systemctl daemon-reload
    echo "removed better-sudo-approve.service"
fi
echo "DONE. Test:  sudo true"
