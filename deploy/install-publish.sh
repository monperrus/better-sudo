#!/bin/bash
# sudo ./deploy/install-publish.sh DOMAIN
# After install.sh: publishes the state of the signed sudo log every day in the public Sigsum log, as hashes.
# DOMAIN: one of yours. The log limits entries per domain, so its DNS needs the TXT record that this prints.
# The reference is published apart, with a key in the YubiKey: see README. Undo: deploy/uninstall-publish.sh.
set -euo pipefail
[ $# = 1 ] && [[ "$1" =~ ^[a-z0-9-]+(\.[a-z0-9-]+)+$ ]] && [ "$(id -u)" = 0 ] || { sed -n 2,6p "$0" >&2; exit 2; }
cd "$(dirname "$0")"
domain=$1 keys=/var/lib/better-sudo/publish lib=/usr/local/lib/better-sudo
[ -f /var/lib/better-sudo/reference.json ] && [ -d "$lib" ] || { echo "run install.sh first, nothing installed" >&2; exit 1; }
[ -x /usr/bin/sigsum-submit ] || apt-get install -y sigsum-go
sigsum-token record --help > /dev/null 2>&1 || { echo "sigsum-go is too old, nothing installed" >&2; exit 1; }
install -d -m 700 "$keys"
# Two keys: the token's hash is in the DNS, and must not lead to the entries. Kept if they exist.
for k in state token; do [ -f "$keys/$k" ] || (umask 077; sigsum-key generate -o "$keys/$k"); done
install -d -m 755 /var/lib/better-sudo-published
install -m 644 sigsum-policy "$lib/sigsum-policy"
install -m 755 better-sudo-publish /usr/local/sbin/better-sudo-publish
sed "s/@DOMAIN@/$domain/" better-sudo-publish.service > /etc/systemd/system/better-sudo-publish.service
chmod 644 /etc/systemd/system/better-sudo-publish.service
install -m 644 better-sudo-publish.timer /etc/systemd/system/better-sudo-publish.timer
systemctl daemon-reload
systemctl enable --quiet --now better-sudo-publish.timer
echo "DNS record for $domain:"
sigsum-token record -k "$keys/token.pub"
echo "public key of the daily states:"
cat "$keys/state.pub"
