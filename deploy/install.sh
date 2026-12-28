#!/bin/bash
# sudo ./deploy/install.sh [COMPLETIONS_DIR]
# Installs the trusted sudo screen; the PAM files and the sudo rule change last. Undo: deploy/uninstall.sh.
# Keep a root shell open until `sudo true` works in another terminal.
# COMPLETIONS_DIR: for the LLM review, a directory with ../packages/smorgasbot; without it there is no new review.
set -euo pipefail
[ $# -le 1 ] && [[ "${1:-}" != -* ]] && [ "$(id -u)" = 0 ] || { sed -n 2,5p "$0" >&2; exit 2; }
cd "$(dirname "$0")/.."
src=${1:-} lib=/usr/local/lib/better-sudo
line='auth required pam_exec.so seteuid quiet /usr/local/libexec/better-sudo-confirm'
for f in target/release/better-sudo-confirm target/release/better-sudo-log deploy/_inference_db.py deploy/review.py deploy/sudoers; do
    [ -f "$f" ] || { echo "$f: not found (cargo build --release?), nothing installed" >&2; exit 1; }
done
# What the review takes from there; nothing changes if one is missing.
package=$src/../packages/smorgasbot/smorgasbot modules="inference/_messages.py inference/commands/anthropic_completions.py"
if [ -n "$src" ]; then
    for m in $modules; do [ -f "$package/$m" ] || { echo "$package/$m: not found, nothing installed" >&2; exit 1; }; done
fi
old='^(auth .*pam_u2f\.so .*|@include common-auth)$'

if [ ! -f /etc/pam.d/better-sudo-touch ]; then
    # The touch stays what it was: the pam_u2f line that sudo uses now, without its terminal prompt.
    touch_line=$(grep -E '^auth .*pam_u2f\.so ' /etc/pam.d/sudo | sed -E 's/ cue\b//') || {
        echo "/etc/pam.d/sudo has no pam_u2f line: set up pam_u2f for sudo first" >&2; exit 1; }
    printf '# Used while the better-sudo screen is up.\n%s\n' "$touch_line" > /etc/pam.d/better-sudo-touch
    chmod 644 /etc/pam.d/better-sudo-touch
fi
install -d -m 755 "$lib" "$lib/completions" "$lib/backup" /usr/local/libexec /usr/local/sbin
[ -x /usr/bin/fido2-assert ] && [ -x /usr/bin/tpm2_nvcertify ] && [ -x /usr/bin/openssl ] || apt-get install -y fido2-tools tpm2-tools openssl
if [ -n "$src" ]; then
    python3 -I -c 'import httpx, h2' 2>/dev/null || apt-get install -y python3-httpx python3-h2
    rm -rf "$lib/completions"
    copy=$lib/completions/smorgasbot
    install -d -m 755 "$lib/completions" "$copy" "$copy/inference" "$copy/inference/commands"
    for d in "$copy" "$copy/inference" "$copy/inference/commands"; do install -m 644 /dev/null "$d/__init__.py"; done
    for m in $modules; do install -m 644 "$package/$m" "$copy/$m"; done
    install -m 644 deploy/_inference_db.py "$copy/inference/"
    install -m 644 deploy/review.py "$lib/completions/"
fi
rm -rf /etc/better-sudo # an earlier version kept a phrase there
install -m 755 target/release/better-sudo-log /usr/local/sbin/better-sudo-log
# The signed log. It stops here if no enrolled key can sign, before sudo changes.
/usr/local/sbin/better-sudo-log init
install -m 750 target/release/better-sudo-confirm /usr/local/libexec/better-sudo-confirm

for f in sudo sudo-i; do
    grep -qxF "$line" "/etc/pam.d/$f" && continue
    [ "$(grep -cE "$old" "/etc/pam.d/$f")" = 1 ] || { echo "/etc/pam.d/$f: expected exactly one auth line" >&2; exit 1; }
    cp -p "/etc/pam.d/$f" "$lib/backup/$f"
    sed -E "s~$old~$line~" "$lib/backup/$f" > "/etc/pam.d/.$f.new"
    chmod 644 "/etc/pam.d/.$f.new"
    mv "/etc/pam.d/.$f.new" "/etc/pam.d/$f"
done

# A sudo rule that does not parse can lock everybody out. sudo skips names with a dot in this directory.
install -m 440 deploy/sudoers /etc/sudoers.d/.better-sudo.new
visudo -c -q -f /etc/sudoers.d/.better-sudo.new
mv /etc/sudoers.d/.better-sudo.new /etc/sudoers.d/better-sudo
