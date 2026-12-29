#!/bin/bash
# deploy/send-published.sh [SSH_OPTION...] sudo-witness@HOST
# Adds the published files that HOST does not have yet. Silent if there is none. Not as root: they are readable by all.
set -euo pipefail
[ $# -ge 1 ] || { sed -n 2,3p "$0" >&2; exit 2; }
from=${BETTER_SUDO_PUBLISHED:-/var/lib/better-sudo-published}
there=$(ssh -T "$@" list)
missing=$(LC_ALL=C comm -23 <(cd "$from" && LC_ALL=C ls) <(LC_ALL=C sort <<< "$there"))
[ -n "$missing" ] || exit 0
tar -c -C "$from" --verbatim-files-from -T - <<< "$missing" | ssh -T "$@" add
