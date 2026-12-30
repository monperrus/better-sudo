#!/usr/bin/python3
# Functional test of the installed approval screen, with no caller-side side effects.
# Run as one of the allowlisted users, e.g.:  sudo -u pigeon-console python3 deploy/approve-test.py
# It connects to the service, which shows this request on the trusted screen; a touch approves.
import json
import socket
import struct

SOCK = "/run/better-sudo-approve.sock"
frame = json.dumps({
    "kind": "test",
    "title": "approval-screen install check",
    "text": "This is an install test for the hardware-sudo approval screen.\n"
            "Nothing happens either way. Touch the key to approve, or Esc to refuse.",
}).encode()

s = socket.socket(socket.AF_UNIX)
s.settimeout(120)
s.connect(SOCK)
s.sendall(struct.pack(">I", len(frame)) + frame)
try:
    verdict = s.recv(64).decode(errors="replace").strip()
except OSError:
    verdict = ""
print("verdict:", verdict or "(connection closed without a verdict = refused)")
