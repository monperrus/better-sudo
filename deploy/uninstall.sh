#!/bin/bash
# Puts the previous PAM files back, then removes what install.sh and install-polkit.sh added. Works from `su -` too.
set -euo pipefail
for f in sudo sudo-i; do
    [ ! -f "/usr/local/lib/better-sudo/backup/$f" ] || cp -p "/usr/local/lib/better-sudo/backup/$f" "/etc/pam.d/$f"
done
if grep -l better-sudo-confirm /etc/pam.d/sudo /etc/pam.d/sudo-i; then echo "still in use, nothing removed" >&2; exit 1; fi
rm -f /etc/sudoers.d/better-sudo
"$(dirname "$0")/uninstall-publish.sh"
if [ -f /etc/polkit-1/rules.d/00-better-sudo.rules ]; then
    rm -f /etc/polkit-1/rules.d/00-better-sudo.rules /etc/pam.d/polkit-1
    rm -f /etc/systemd/system/polkit-agent-helper@.service.d/better-sudo.conf
    rm -f /usr/local/bin/pkexec /usr/local/bin/run0 /usr/local/bin/systemd-run
    systemctl daemon-reload
fi
# The records stay; it says where.
[ ! -x /usr/local/sbin/better-sudo-log ] || /usr/local/sbin/better-sudo-log end
rm -rf /usr/local/lib/better-sudo /etc/better-sudo
rm -f /etc/pam.d/better-sudo-touch /usr/local/libexec/better-sudo-confirm /usr/local/sbin/better-sudo-log
