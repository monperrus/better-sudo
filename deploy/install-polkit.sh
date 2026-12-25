#!/bin/bash
# sudo ./deploy/install-polkit.sh
# Closes the routes to root through polkit (pkexec, run0, systemd-run, unit files): sudo and its screen are the way.
# Other administrator dialogs take a touch of the key instead of a password. Run install.sh first. Undo: uninstall.sh.
set -euo pipefail
trap 'echo "install-polkit.sh: failed at line $LINENO, the installation is not complete" >&2' ERR
[ $# = 0 ] && [ "$(id -u)" = 0 ] || { sed -n 2,4p "$0" >&2; exit 2; }
cd "$(dirname "$0")"
[ -f /etc/pam.d/better-sudo-touch ] || { echo "run install.sh first" >&2; exit 1; }
if [ -e /etc/pam.d/polkit-1 ] && ! grep -q better-sudo-touch /etc/pam.d/polkit-1; then
    echo "/etc/pam.d/polkit-1 exists: merge it by hand" >&2; exit 1
fi
for name in pkexec run0 systemd-run; do
    [ ! -e "/usr/local/bin/$name" ] || grep -q better-sudo "/usr/local/bin/$name" || { echo "/usr/local/bin/$name exists" >&2; exit 1; }
done
[ "$(grep -cx '@include common-auth' /usr/lib/pam.d/polkit-1)" = 1 ] || { echo "/usr/lib/pam.d/polkit-1: expected one common-auth line" >&2; exit 1; }

sed 's/^@include common-auth$/@include better-sudo-touch/' /usr/lib/pam.d/polkit-1 > /etc/pam.d/polkit-1
chmod 644 /etc/pam.d/polkit-1
install -d -m 755 /etc/systemd/system/polkit-agent-helper@.service.d
install -m 644 polkit-u2f.conf /etc/systemd/system/polkit-agent-helper@.service.d/better-sudo.conf
systemctl daemon-reload
for name in pkexec run0 systemd-run; do install -m 755 use-sudo-shim.sh "/usr/local/bin/$name"; done
# polkitd reads new rules by itself
install -m 644 00-better-sudo.rules /etc/polkit-1/rules.d/00-better-sudo.rules
