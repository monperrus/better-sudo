#!/bin/bash
# ./deploy/publish-reference.sh DOMAIN [KEY.pub]
# As the user, not root: publishes /var/lib/better-sudo/reference.json in the public Sigsum log, signed by the Ed25519 key in the
# YubiKey's OpenPGP authentication slot. Asks for its PIN and a touch, besides sudo's own. After install-publish.sh, and again when
# the reference changes. Writes the public key to KEY.pub, if given: the host that checks needs it.
set -euo pipefail
usage() { sed -n 2,5p "$0" >&2; exit 2; }
[ "$(id -u)" != 0 ] || usage
if [ "${1-}" != --in-agent ]; then
    [ $# = 1 ] || [ $# = 2 ] || usage
    [[ "$1" =~ ^[a-z0-9-]+(\.[a-z0-9-]+)+$ ]] || usage
    # Its own agent: the user's may offer no ssh keys, or others. The settings say how to reach the reader and ask the PIN.
    home=$(mktemp -d)
    trap 'gpgconf --homedir "$home" --kill all; rm -rf "$home"' EXIT
    for f in scdaemon.conf gpg-agent.conf; do
        [ ! -f "${GNUPGHOME:-$HOME/.gnupg}/$f" ] || cp "${GNUPGHOME:-$HOME/.gnupg}/$f" "$home/"
    done
    gpgconf --kill scdaemon
    GPG_TTY=$(tty || true) gpg-agent --quiet --homedir "$home" --enable-ssh-support --daemon "$0" --in-agent "$home" "$@"
    exit
fi
home=$2 domain=$3
gpg-connect-agent --homedir "$home" 'scd serialno openpgp' 'scd learn --force' /bye > /dev/null
ssh-add -L | awk '$1 == "ssh-ed25519" {print $1, $2; n++} END {exit !n}' > "$home/key.pub" || { echo "no Ed25519 authentication key in the YubiKey" >&2; exit 1; }
[ "$(wc -l < "$home/key.pub")" = 1 ] || { echo "more than one key" >&2; exit 1; }
[ $# = 3 ] || cp "$home/key.pub" "$4"
echo "Signing with $(cat "$home/key.pub")" >&2
sudo env SSH_AUTH_SOCK="$SSH_AUTH_SOCK" /usr/local/sbin/better-sudo-publish reference /var/lib/better-sudo/reference.json \
    --key "$home/key.pub" --token-key /var/lib/better-sudo/publish/token --domain "$domain"
