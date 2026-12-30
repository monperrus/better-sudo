#!/bin/bash
# sudo ./deploy/install-approve.sh
# Installs the approval-screen service (better-sudo-approve.service), which reuses the trusted
# sudo display over a unix socket so other local daemons can ask for a touch-approval too.
#
# It (1) swaps in the freshly built better-sudo-confirm (the sudo path is unchanged; the binary
# only GAINS --approve), (2) installs + starts better-sudo-approve.service, and (3) disables the
# per-site continuous console if one is named below.
#
# The sudo helper is fail-closed: if the new binary misbehaves, sudo stops working. So the swap is
# an atomic rename (a concurrent sudo sees the old or the new inode, never a half-written file),
# the old binary is backed up first, and every failure path restores it. After this runs, TEST a
# fresh `sudo true`; if it is broken, run:  deploy/rollback-approve.sh
# Keep a root shell open until `sudo true` works in another terminal.
#
# SITE-SPECIFIC: edit the --approve list in deploy/better-sudo-approve.service for the daemons
# allowed to ask, and set LEGACY_CONSOLE below to a per-tty console unit to retire (empty = none).
set -Eeuo pipefail

[ "$(id -u)" = 0 ] || { sed -n 2,2p "$0" >&2; exit 2; }
cd "$(dirname "$0")/.."

# A continuous per-tty console this service replaces; disabled in step 3. Empty = skip step 3.
LEGACY_CONSOLE="${LEGACY_CONSOLE-pigeon-console.service}"

NEW=target/release/better-sudo-confirm
CUR=/usr/local/libexec/better-sudo-confirm
SRC_UNIT=deploy/better-sudo-approve.service
UNIT=/etc/systemd/system/better-sudo-approve.service
TS="$(date +%Y%m%d-%H%M%S)"
BAK="$CUR.bak-oas-$TS"

test -f "$NEW" || { echo "built binary missing: $NEW (cargo build --release?)" >&2; exit 1; }
file -b "$NEW" | grep -q 'ELF 64-bit' || { echo "built binary is not ELF64: $NEW" >&2; exit 1; }
test -f "$CUR" || { echo "current helper missing: $CUR (run deploy/install.sh first)" >&2; exit 1; }
test -f "$SRC_UNIT" || { echo "service unit missing: $SRC_UNIT" >&2; exit 1; }

# 1. back up, then swap atomically (install the new file beside, then rename over the old inode)
cp -a "$CUR" "$BAK"
echo "backup: $BAK  (rollback: cat '$BAK' > '$CUR')"
install -m 0750 -o root -g root "$NEW" "$CUR.new-oas"
mv -f "$CUR.new-oas" "$CUR"
cmp -s "$NEW" "$CUR" || { echo "swap mismatch, restoring" >&2; cat "$BAK" > "$CUR"; exit 1; }
[ "$(stat -c '%u:%g %a' "$CUR")" = "0:0 750" ] || { echo "bad owner/mode, restoring" >&2; cat "$BAK" > "$CUR"; exit 1; }
echo "swapped helper, sha: $(sha256sum "$CUR" | cut -d' ' -f1)"

# 2. the approval service
install -m 0644 "$SRC_UNIT" "$UNIT"
systemctl daemon-reload
systemctl enable --now better-sudo-approve.service
sleep 1
if ! systemctl is-active --quiet better-sudo-approve.service || [ ! -S /run/better-sudo-approve.sock ]; then
    echo "approve service did not come up:" >&2
    systemctl status --no-pager --full better-sudo-approve.service || true
    echo "restoring helper and removing the unit" >&2
    cat "$BAK" > "$CUR"
    systemctl disable --now better-sudo-approve.service 2>/dev/null || true
    rm -f "$UNIT"; systemctl daemon-reload
    exit 1
fi
echo "approve service active, socket present (/run/better-sudo-approve.sock)"

# 3. retire the legacy per-tty console, if one is named (the operator now opens the screen on demand)
if [ -n "$LEGACY_CONSOLE" ]; then
    systemctl disable --now "$LEGACY_CONSOLE" 2>/dev/null || true
    echo "$LEGACY_CONSOLE disabled"
fi

echo
echo "DONE. TEST NOW in a fresh prompt:  sudo true   (expect the trusted screen + a touch)."
echo "If sudo is broken, in the emergency root shell run:  deploy/rollback-approve.sh"
