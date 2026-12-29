#!/bin/bash
# sudo ./deploy/install-witness.sh DIR [NOTIFY_URL]
# On another host than the one with sudo: checks every day what that one published, where its root cannot reach.
# DIR holds sender.pub (the ssh key that may add files), state.pub, one or more reference-*.pub, and the program sigsum-verify (0.14 or later).
# NOTIFY_URL gets a JSON POST if something is wrong, with a bearer token made here: its SHA-256 is printed, for
# the receiver, and nobody sees the token. Without NOTIFY_URL only the journal has it.
# Again: replaces programs and keys, keeps what was received. Undo: deploy/uninstall-witness.sh.
set -euo pipefail
if [ $# -lt 1 ] || [ $# -gt 2 ] || [ ! -d "$1" ] || [ "$(id -u)" != 0 ]; then sed -n 2,8p "$0" >&2; exit 2; fi
from=$(realpath "$1") url=${2:-} lib=/usr/local/lib/sudo-witness home=/var/lib/sudo-witness user=sudo-witness
cd "$(dirname "$0")"
for f in "$from"/sender.pub "$from"/state.pub "$from"/reference-*.pub; do
    if [ "$(grep -c . "$f")" != 1 ] || ! ssh-keygen -lf "$f" > /dev/null; then echo "$f: not one public key, nothing installed" >&2; exit 1; fi
done
"$from/sigsum-verify" --help > /dev/null 2>&1 || { echo "$from/sigsum-verify: does not run, nothing installed" >&2; exit 1; }
for f in /usr/bin/rrsync /usr/bin/openssl /usr/bin/python3; do [ -x "$f" ] || { echo "$f: missing, nothing installed" >&2; exit 1; }; done
[[ "$url" =~ ^(https://[^[:space:]]+)?$ ]] || { echo "NOTIFY_URL: https only, nothing installed" >&2; exit 1; }

getent passwd "$user" > /dev/null || useradd --system --home-dir "$home" --no-create-home --shell /bin/sh "$user"
getent passwd "$user-check" > /dev/null || useradd --system --home-dir / --no-create-home --shell /usr/sbin/nologin "$user-check"
usermod -p '*' "$user" # no password; "!" would also refuse its key where sshd has "UsePAM no"
# Its home and its keys are root's: the sender cannot give itself more rights.
install -d -m 755 "$lib" "$home" "$home/.ssh"
install -d -m 755 -o "$user" -g "$user" "$home/published"
read -r kind blob _ < "$from/sender.pub"
echo "restrict,command=\"/usr/bin/rrsync -wo -no-overwrite -no-del -munge $home/published\" $kind $blob sender" > "$home/.ssh/authorized_keys.new"
mv "$home/.ssh/authorized_keys.new" "$home/.ssh/authorized_keys"
rm -f "$lib"/reference-*.pub
install -m 644 sigsum-policy "$from/state.pub" "$from"/reference-*.pub "$lib"
install -m 755 better-sudo-publish sudo-witness "$from/sigsum-verify" "$lib"
install -m 644 sudo-witness.service sudo-witness.timer /etc/systemd/system
if [ -n "$url" ]; then
    # Encrypted for this machine: its TPM if it has one, and a key that only root reads.
    install -d -m 700 /etc/credstore.encrypted
    credential=/etc/credstore.encrypted/sudo-witness.notify-token
    [ -s "$credential" ] || head -c 32 /dev/urandom | od -An -vtx1 | tr -d ' \n' | systemd-creds encrypt --name=notify-token - "$credential"
    echo "SHA-256 of the token for $url:"
    systemd-creds decrypt --name=notify-token "$credential" - | sha256sum | cut -d' ' -f1
    echo "$url" > "$lib/notify-url"
    install -d -m 755 /etc/systemd/system/sudo-witness.service.d
    printf '[Service]\nLoadCredentialEncrypted=notify-token:/etc/credstore.encrypted/sudo-witness.notify-token\n' \
        > /etc/systemd/system/sudo-witness.service.d/notify.conf
fi
systemctl daemon-reload
systemctl enable --quiet --now sudo-witness.timer
echo "compare with the other host:"
for f in "$from/sender.pub" "$lib"/*.pub; do ssh-keygen -lf "$f"; done
sha256sum "$lib/sigsum-verify" "$lib/better-sudo-publish"
