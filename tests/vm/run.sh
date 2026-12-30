#!/bin/bash
# tests/vm/run.sh attacks|refusals|screens|timeout|review|stress|compositor|polkit|log|signatures|tpm|publish|witness|approve ...   Each group gets its own throwaway VM; groups run in parallel
# (2 GB of memory each).
# Needs swtpm, provision.sh once and `cargo build --release --bins --example attack`. Exit 0 if every check passes.
set -uo pipefail
cd "$(dirname "$0")" || exit 2
pids=() rc=0 out=$(mktemp -d)
for g in "$@"; do python3 -B vm.py "$g" > "$out/$g" 2>&1 & pids+=($!); done
for p in "${pids[@]}"; do wait "$p" || rc=1; done
for g in "$@"; do echo "== $g"; cat "$out/$g"; done
exit $rc
