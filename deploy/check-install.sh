#!/bin/bash
# sudo ./deploy/check-install.sh [COMPLETIONS_DIR]: silent if installed as intended, else one line per problem.
bad=0
say() { echo "$*"; bad=1; }
line='auth required pam_exec.so seteuid quiet /usr/local/libexec/better-sudo-confirm'
for f in sudo sudo-i; do
    [ "$(grep -E '^(auth|@include common-auth)' "/etc/pam.d/$f")" = "$line" ] || say "/etc/pam.d/$f: other auth lines"
done
while read -r mode path; do
    [ "$(stat -c '%u:%g %a' "$path" 2>&1)" = "0:0 $mode" ] || say "$path: not root's with mode $mode"
done <<'L'
750 /usr/local/libexec/better-sudo-confirm
755 /usr/local/libexec
755 /usr/local/sbin/better-sudo-log
700 /var/lib/better-sudo
600 /var/lib/better-sudo/reference.json
600 /var/lib/better-sudo/tpm-auth
600 /var/lib/better-sudo/tpm-key.priv
644 /etc/pam.d/better-sudo-touch
755 /usr/local/lib/better-sudo
755 /usr/local/lib/better-sudo/completions
440 /etc/sudoers.d/better-sudo
L
[ "$(id -u)" = 0 ] && ! grep -q '"tpm":null' /var/lib/better-sudo/reference.json || say "the signed log works without the TPM: a cut end cannot be seen, run better-sudo-log init"
here=$(dirname "$0")
cmp -s "$here/sudoers" /etc/sudoers.d/better-sudo || say "/etc/sudoers.d/better-sudo: differs, sudo -n may be refused without the screen"
if [ -e /etc/polkit-1/rules.d/00-better-sudo.rules ]; then
    cmp -s "$here/00-better-sudo.rules" /etc/polkit-1/rules.d/00-better-sudo.rules || say "00-better-sudo.rules: differs"
    [ "$(grep -E '^(auth|@include .*-(auth|touch))' /etc/pam.d/polkit-1)" = '@include better-sudo-touch' ] || say "/etc/pam.d/polkit-1: other auth lines"
    for name in pkexec run0 systemd-run; do
        cmp -s "$here/use-sudo-shim.sh" "/usr/local/bin/$name" || say "/usr/local/bin/$name: differs"
    done
else
    say "polkit: install-polkit.sh has not been run, pkexec and run0 give root without the screen"
fi
if [ -e /etc/systemd/system/better-sudo-publish.timer ]; then
    cmp -s "$here/better-sudo-publish" /usr/local/sbin/better-sudo-publish || say "better-sudo-publish: differs"
    cmp -s "$here/sigsum-policy" /usr/local/lib/better-sudo/sigsum-policy || say "sigsum-policy: differs, another log or other witnesses may count"
    [ -z "$(find /var/lib/better-sudo/publish ! -user root -o -perm /077 ! -name '*.pub')" ] || say "/var/lib/better-sudo/publish: not root's alone"
    systemctl is-active --quiet better-sudo-publish.timer || say "better-sudo-publish.timer: not active, nothing is published"
fi
[ ! -e /etc/better-sudo ] || say "/etc/better-sudo: left over, run install.sh"
if [ -n "${1:-}" ]; then
    copy=/usr/local/lib/better-sudo/completions
    for f in inference/_messages.py inference/commands/anthropic_completions.py; do
        cmp -s "$1/../packages/smorgasbot/smorgasbot/$f" "$copy/smorgasbot/$f" || say "$f: the copy differs from the package beside $1"
    done
    cmp -s "$here/_inference_db.py" "$copy/smorgasbot/inference/_inference_db.py" || say "_inference_db.py: differs, the server may not be the fixed one"
    cmp -s "$here/review.py" "$copy/review.py" || say "review.py: differs"
    [ -z "$(find "$copy" ! -user root -o -perm /022)" ] || say "$copy: not root's alone"
fi
exit $bad
