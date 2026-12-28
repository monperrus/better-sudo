#!/usr/bin/env python3
"""Checks deploy/better-sudo-publish against a log and its tools that are faked here: no network, no key, no root.

tests/publish.py            all the attacks, some seconds
tests/publish.py --network  one round with the real tools and the public test log of Sigsum (random data, new keys)
"""
from __future__ import annotations

import base64
import hashlib
import http.server
import json
import os
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TOOL = ROOT / "deploy/better-sudo-publish"
DAY = 86400
failed = 0


def check(name: str, ok: object, detail: object = "") -> None:
    global failed
    failed += not ok
    print(f"{'ok  ' if ok else 'FAIL'} {name}" + (f"  {detail}" if detail and not ok else ""), flush=True)


def h(*parts: bytes) -> bytes:
    return hashlib.sha256(b"".join(parts)).digest()


def tree(leaves: list[bytes]) -> bytes:
    """RFC 6962, written as the RFC states it: the reference for the tool's own way to compute it."""
    if len(leaves) < 2:
        return h(b"\0", leaves[0]) if leaves else h()
    k = 1
    while k * 2 < len(leaves):
        k *= 2
    return h(b"\1", tree(leaves[:k]), tree(leaves[k:]))


class Log(http.server.BaseHTTPRequestHandler):
    leaves: list[bytes] = []

    def do_GET(self) -> None:
        start, end = map(int, self.path.split("/")[-2:])
        some = self.leaves[start:min(end, start + 7)]  # a log may answer with fewer than asked
        self.send_response(200 if some else 404)
        self.end_headers()
        for x in some:
            self.wfile.write(f"leaf={x[:32].hex()} {x[32:96].hex()} {x[96:].hex()}\n".encode())

    def log_message(self, *a: object) -> None:
        pass


# The fake tools: a proof is right if a file next to the key says that this key signed this message.
VERIFY = """#!/usr/bin/env python3
import hashlib, sys
a = sys.argv[1:]
key = open(a[a.index("-k") + 1]).read()
proof = open(a[-1]).read()
message = hashlib.sha256(sys.stdin.buffer.read()).hexdigest()
sys.exit(0 if f"fake={hashlib.sha256((key + message + proof.split('fake=')[0]).encode()).hexdigest()}" in proof else 1)
"""


class World:
    """beethoven's files, the public log, and what the checker keeps."""

    def __init__(self, tmp: Path, url: str) -> None:
        self.tmp, self.dir, self.log, self.reference = tmp, tmp / "published", tmp / "log.jsonl", tmp / "reference.json"
        self.dir.mkdir()
        self.reference.write_text('{"keys":["one"]}')
        self.log.write_text("")
        (tmp / "policy").write_text(f"# test\nlog {'ab' * 32} {url}\n")
        self.bin = tmp / "bin"
        self.bin.mkdir()
        (self.bin / "sigsum-verify").write_text(VERIFY)
        (self.bin / "sigsum-submit").write_text(f"#!/bin/sh\necho \"$@\" >> {tmp}/submitted\nexit 1\n")
        for f in self.bin.iterdir():
            f.chmod(0o755)
        self.keys = {}
        for i, name in enumerate(("state", "reference", "reference2"), 1):
            raw = bytes([i]) * 32
            blob = b"\0\0\0\x0bssh-ed25519\0\0\0\x20" + raw
            (tmp / f"{name}.pub").write_text(f"ssh-ed25519 {base64.b64encode(blob).decode()} {name}\n")
            self.keys[name] = raw
        self.now = int(time.time()) - 30 * DAY
        self.fill(5)

    def fill(self, n: int) -> None:
        Log.leaves += [os.urandom(128) for _ in range(n)]

    def record(self, n: int = 1) -> None:
        with self.log.open("a") as f:
            for _ in range(n):
                f.write(json.dumps({"request": {"seq": len(self.log.read_text().splitlines()), "x": os.urandom(4).hex()}}) + "\n")
                f.flush()

    def enter(self, kind: str, data: bytes) -> int:
        """What the public log does with a signed message; returns the leaf's index."""
        Log.leaves.append(h(h(data)) + os.urandom(64) + h(self.keys[kind]))
        return len(Log.leaves) - 1

    def prove(self, kind: str, path: Path) -> None:
        data = path.read_bytes()
        index = self.enter(kind, data)
        self.fill(3)
        text = (f"version=2\nlog={'cd' * 32}\nleaf={h(self.keys[kind]).hex()} {'00' * 64}\n\nsize={len(Log.leaves)}\n"
                f"root_hash={tree(Log.leaves).hex()}\nsignature={'00' * 64}\n"
                f"cosignature={'11' * 32} {self.now} {'00' * 64}\n\nleaf_index={index}\n")
        key = (self.tmp / f"{kind}.pub").read_text()
        Path(f"{path}.proof").write_text(text + "fake=" + hashlib.sha256((key + h(data).hex() + text).encode()).hexdigest() + "\n")

    def run(self, *args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run([sys.executable, "-I", str(TOOL), *args], capture_output=True, text=True, timeout=60, check=False,
                              env={**os.environ, "BETTER_SUDO_SIGSUM_BIN": str(self.bin)})

    def state(self) -> Path:
        """One daily run: the tool writes the statement, this enters it in the log."""
        before = set(self.dir.glob("state-*.json"))
        self.run("state", "--dir", str(self.dir), "--log", str(self.log), "--reference", str(self.reference),
                 "--key", str(self.tmp / "state.pub"), "--policy", str(self.tmp / "policy"), "--now", str(self.now))
        new = set(self.dir.glob("state-*.json")) - before
        assert len(new) == 1, new
        self.prove("state", *new)
        self.now += DAY
        return new.pop()

    def publish_reference(self, key: str = "reference") -> Path:
        path = self.dir / f"reference-{hashlib.sha256(self.reference.read_bytes()).hexdigest()[:16]}.json"
        path.write_bytes(self.reference.read_bytes())
        self.prove(key, path)
        return path

    def check(self, *more: str, log: bool = True, cache: bool = True) -> list[str]:
        r = self.run("check", "--dir", str(self.dir), "--state-key", str(self.tmp / "state.pub"),
                     "--reference-key", str(self.tmp / "reference.pub"), "--policy", str(self.tmp / "policy"),
                     "--now", str(self.now), *(["--log", str(self.log), "--reference", str(self.reference)] if log else []),
                     *(["--cache", str(self.tmp / "cache")] if cache else []), *more)
        assert r.returncode == (1 if r.stdout else 0), r
        return r.stdout.splitlines()


def attacks(url: str) -> None:
    def world() -> World:
        Log.leaves = []
        w = World(Path(tempfile.mkdtemp(dir=scratch.name)), url)
        w.publish_reference()
        for _ in range(3):
            w.record(2)
            w.state()
        return w

    def says(name: str, got: list[str], *words: str) -> None:
        check(name, len(got) == len(words) and all(x in g for x, g in zip(words, got, strict=True)), got)

    w = world()
    says("all well: silent", w.check())
    says("again, from the cache: silent", w.check())
    w.state()
    says("a quiet day: silent", w.check())
    says("without the log, as on another host: silent", w.check(log=False))
    w.state()
    says("from an old cache: silent", w.check())

    w.enter("state", b"not ours")
    w.fill(4)
    says("a foreign entry that no proof covers yet: nothing to say", w.check())
    w.state()
    says("a foreign state entry", w.check(), "state key")
    says("... and without a cache", w.check(cache=False), "state key")
    w = world()
    w.enter("reference", b"not ours")
    w.state()
    says("a foreign reference entry", w.check(), "reference key")

    w = world()
    w.reference.write_text('{"keys":["evil"]}')
    w.log.write_text("")
    w.record(9)
    w.state()
    says("log and reference swapped: its state names a reference nobody published", w.check(log=False), "not published")

    w = world()
    text = w.log.read_text()
    w.log.write_text("")
    w.record(9)
    says("log rebuilt, reference kept", w.check(), "differs from the log", "differs from the log", "differs from the log")
    w.log.write_text("".join(text.splitlines(keepends=True)[:3]))
    says("log cut", w.check(), "not in the log", "not in the log")
    w.state()
    says("... and seen from another host after the next state", w.check(log=False), "went back")

    w = world()
    w.log.write_text(w.log.read_text().replace('"x": "', '"x": "0'))
    w.state()
    says("same length, other content, from another host", w.check(log=False), "changed")

    w = world()
    w.now += 8 * DAY
    says("no state for 8 days", w.check(), "days")
    says("... with a longer limit", w.check("--max-age", "20"))

    w = world()
    last = max(w.dir.glob("state-*.json"))
    last.write_text(last.read_text().replace('"seq":5', '"seq":4'))
    says("a statement was edited", w.check(), "does not prove")
    w.state()
    got = w.check(log=False)
    check("... and the next proof shows the entry it had", any("does not prove" in g for g in got) and any("state key" in g for g in got), got)
    w = world()
    max(w.dir.glob("state-*.json")).unlink()
    check("a statement was removed", any("state key" in g or "no statement" in g for g in w.check()), w.check())
    w = world()
    w.dir.joinpath(next(w.dir.glob("reference-*.json")).name).unlink()
    check("the reference was removed", w.check() != [])

    w = world()
    w.reference.write_text('{"keys":["one","two"]}')
    says("a key was enrolled, not yet published", w.check(), "not published")
    w.publish_reference()
    w.record()
    w.state()
    says("... and published: silent", w.check())
    old = w.reference.read_text()
    w.reference.write_text('{"keys":["new log"]}')
    w.log.write_text("")
    w.publish_reference()
    w.state()
    says("a new log, empty, with its reference published: silent", w.check())
    w.reference.write_text(old)
    w.state()
    check("back to an older reference", any("older reference" in g for g in w.check(log=False)), w.check(log=False))

    w = world()
    w.reference.write_text('{"keys":["new YubiKey"]}')
    w.publish_reference("reference2")
    w.record()
    w.state()
    both = ["--reference-key", str(w.tmp / "reference2.pub")]
    says("the YubiKey was replaced, the checker knows both keys: silent", w.check(*both))
    says("... knows the old one only", w.check(log=False), "does not prove", "not published")
    w.enter("reference", b"not ours")
    w.state()
    says("... and an entry made with the lost one", w.check(*both), "reference key")

    w = world()
    w.check()
    Log.leaves[2] = os.urandom(128)
    says("the public log answers with other leaves than its witnesses saw", w.check(cache=False), "witnesses")
    w = world()
    (w.tmp / "cache").write_text("garbage")
    says("a broken cache is made again", w.check())

    w = world()
    before = w.log.read_text()
    w.log.write_text(before + '{"half')
    path = w.state()
    says("a record being written is left for the next day", w.check())
    w.log.write_text(before)
    got = json.loads(path.read_text())
    check("the statement", got["seq"] == 5 and got["record"] == h(before.splitlines()[-1].encode()).hex()
          and got["reference"] == h(w.reference.read_bytes()).hex() and set(got) == {"v", "time", "seq", "record", "reference"}, got)

    # The publishing side when the network fails: the same statement is tried again, no other is lost.
    w = world()
    (w.tmp / "submitted").unlink()
    run = ["state", "--dir", str(w.dir), "--log", str(w.log), "--reference", str(w.reference), "--key", str(w.tmp / "state.pub"),
           "--policy", str(w.tmp / "policy")]
    r = w.run(*run, "--now", str(w.now), "--token-key", "/t", "--domain", "example.org")
    pending = [p for p in w.dir.glob("state-*.json") if not Path(f"{p}.proof").exists()]
    check("no network: fails, and keeps the statement", r.returncode == 1 and len(pending) == 1, (r, pending))
    w.run(*run, "--now", str(w.now + DAY))
    lines = (w.tmp / "submitted").read_text().splitlines()
    check("next day: the kept one first, then the new one", len(lines) == 3 and lines[1].split()[-1] == lines[0].split()[-1]
          and lines[2].split()[-1] != lines[1].split()[-1], lines)
    check("the token key and the domain go to the tool", "-a /t -d example.org" in lines[0], lines[0])


def network() -> None:
    tmp = Path(tempfile.mkdtemp(dir=scratch.name))
    w = World(tmp, "")
    policy = subprocess.run(["sigsum-policy", "show", "sigsum-test-2025-3"], capture_output=True, text=True, check=True).stdout
    (tmp / "policy").write_text("".join(x for x in policy.splitlines(keepends=True) if not x.startswith("log ") or "barreleye" in x))
    for name in ("state", "reference"):
        (tmp / f"{name}.pub").unlink()
        subprocess.run(["sigsum-key", "generate", "-o", str(tmp / name)], check=True)
    where = str(Path(subprocess.run(["which", "sigsum-submit"], capture_output=True, text=True, check=True).stdout.strip()).parent)
    w.bin = Path(where)
    common = ["--dir", str(w.dir), "--policy", str(tmp / "policy")]
    w.record(3)
    r = w.run("reference", str(w.reference), "--key", str(tmp / "reference"), *common)
    check("reference published", r.returncode == 0, r)
    state = ["state", "--log", str(w.log), "--reference", str(w.reference), "--key", str(tmp / "state"), *common]
    r = w.run(*state)
    check("state published", r.returncode == 0 and r.stdout == "", r)
    looked = ["check", "--state-key", str(tmp / "state.pub"), "--reference-key", str(tmp / "reference.pub"), "--log", str(w.log),
              "--reference", str(w.reference), "--cache", str(tmp / "cache"), *common]
    start = time.time()
    r = w.run(*looked)
    check(f"the whole log scanned in {time.time() - start:.0f} s: silent", r.returncode == 0 and r.stdout == "", r)
    (tmp / "foreign").write_bytes(os.urandom(32))
    subprocess.run(["sigsum-submit", "-k", str(tmp / "state"), "-p", str(tmp / "policy"), str(tmp / "foreign")], check=True, capture_output=True)
    w.record()
    r = w.run(*state, "--now", str(int(time.time()) + 1))
    r = w.run(*looked)
    check("an entry made behind its back is reported", r.returncode == 1 and "state key" in r.stdout, r)


if __name__ == "__main__":
    scratch = tempfile.TemporaryDirectory()
    if sys.argv[1:] == ["--network"]:
        network()
    elif sys.argv[1:]:
        sys.exit(__doc__)
    else:
        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Log)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        attacks(f"http://127.0.0.1:{server.server_port}")
    sys.exit(failed > 0)
