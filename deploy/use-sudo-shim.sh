#!/bin/sh
# /usr/local/bin/pkexec, run0 and systemd-run (better-sudo): the real program, plus a hint when polkit refuses.
name=${0##*/}
real=/usr/bin/$name
[ "$(id -u)" = 0 ] && exec "$real" "$@"
for arg; do
    case $arg in
        --user) exec "$real" "$@" ;; # the user's own systemd: no root involved
        --) break ;;
    esac
done
"$real" "$@"
status=$?
if [ $status != 0 ]; then
    cat >&2 <<EOF
$name: root through polkit is disabled on this machine, retrying will not help.
Use instead:  sudo COMMAND [ARG...]
  It shows the exact command on a full screen and waits up to 60 s for a person to touch the YubiKey.
  If you are an agent: say what you will run and why before you call it. A refusal is the person's answer, do not retry.
  Services of your own need no root:  systemd-run --user ..., systemctl --user ...
EOF
fi
exit $status
