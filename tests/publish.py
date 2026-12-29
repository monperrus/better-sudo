#!/usr/bin/env python3
"""Checks deploy/better-sudo-publish against a log and its tools that are faked here: no network, no key, no root.

tests/publish.py            all the attacks, under a minute
tests/publish.py states     those on what is published; `receipts`: those on the signatures of each approval
tests/publish.py --network  one round with the real tools and the public test log of Sigsum (random data, new keys)
"""
from __future__ import annotations

import base64
import copy
import hashlib
import http.server
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
TOOL = ROOT / "deploy/better-sudo-publish"
DAY = 86400
PARTS = ("states", "receipts")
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


class Signer:
    """A P-256 key: the YubiKey's or the TPM's part."""

    def __init__(self, tmp: Path, name: str) -> None:
        self.file = tmp / f"{name}.pem"
        self.openssl("ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", str(self.file))
        self.pem = self.openssl("pkey", "-in", str(self.file), "-pubout").decode()
        self.point = base64.b64encode(self.openssl("pkey", "-in", str(self.file), "-pubout", "-outform", "DER")[-64:]).decode()

    def openssl(self, *args: str, data: bytes = b"") -> bytes:
        return subprocess.run(["openssl", *args], input=data, capture_output=True, check=True).stdout

    def sign(self, data: bytes) -> str:
        return base64.b64encode(self.openssl("dgst", "-sha256", "-sign", str(self.file), data=data)).decode()


ORIGIN = "pam://test"
INDEX = b"\0\x0b" + bytes(range(32))


class World:
    """beethoven's files, the public log, and what the checker keeps."""

    def __init__(self, tmp: Path, url: str) -> None:
        self.tmp, self.dir, self.log, self.reference = tmp, tmp / "published", tmp / "log.jsonl", tmp / "reference.json"
        self.dir.mkdir()
        self.yubikey, self.tpm, self.other = (Signer(tmp, x) for x in ("yubikey", "tpm", "other"))
        self.counter = 3
        self.refer()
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

    def copy(self, tmp: Path) -> World:
        """The same start for the next attack, without making keys and signatures again."""
        shutil.copytree(self.tmp, tmp, dirs_exist_ok=True)
        w = copy.copy(self)
        w.tmp, w.dir, w.log, w.reference, w.bin = tmp, tmp / "published", tmp / "log.jsonl", tmp / "reference.json", tmp / "bin"
        submit = w.bin / "sigsum-submit"
        submit.write_text(submit.read_text().replace(str(self.tmp), str(tmp)))
        return w

    def fill(self, n: int) -> None:
        Log.leaves += [os.urandom(128) for _ in range(n)]

    def refer(self, *more: str) -> None:
        self.reference.write_text(json.dumps({"origin": ORIGIN, "keys": [self.yubikey.point, *more],
                                              "tpm": {"first": 3, "index": INDEX.hex(), "key": self.tpm.pem}}))

    def record(self, n: int = 1, *, yubikey: Signer | None = None, tpm: Signer | None = None, flags: int = 1, origin: str = ORIGIN,
               index: bytes = INDEX, certified: bool = True, count: int | None = None, argv: str = "secret-command") -> None:
        """What an approved sudo leaves. The rest of the arguments: what an attacker would do otherwise."""
        for _ in range(n):
            lines = self.log.read_text().splitlines()
            value = self.counter if count is None else count
            request = json.dumps({"argv": ["sudo", argv], "n": value if certified else None, "nonce": os.urandom(32).hex(), "seq": len(lines)},
                                 separators=(",", ":"))
            challenge, sealed = (h(f"hardware-sudo {x} v1\n".encode(), request.encode()) for x in ("request", "record"))
            authdata = h(origin.encode()) + bytes([flags, 0, 0, 0, 7])
            key = yubikey or self.yubikey
            touch = {"authdata": base64.b64encode(b"\x58\x25" + authdata).decode(), "key": key.point, "sig": key.sign(authdata + challenge)}
            attest = (b"\xffTCG\x80\x14" + b"\0\x22" + bytes(34) + b"\0\x20" + sealed + bytes(25) + b"\0\x22" + index + b"\0\0"
                      + b"\0\x08" + value.to_bytes(8, "big"))
            cert = {"attest": base64.b64encode(attest).decode(), "sig": (tpm or self.tpm).sign(attest)} if certified else None
            self.append(json.dumps({"request": json.loads(request), "touch": touch, "tpm": cert}, separators=(",", ":")))
            if certified and count is None:
                self.counter += 1

    def append(self, *lines: str) -> None:
        with self.log.open("a") as f:
            f.writelines(x + "\n" for x in lines)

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


def receipts(world: Callable[[], World], says: Callable[..., None]) -> None:
    """Each record's two signatures, checked by a host that sees no command."""
    def after(name: str, *words: str, **how: Any) -> None:
        w = world()
        w.record(**how)
        w.state()
        says(name, w.check(log=False), *words)

    w = world()
    text = "".join(p.read_text() for p in w.dir.iterdir())
    check("what is published names no command", "secret-command" not in text and "argv" not in text and "nonce" not in text)
    files = sorted(w.dir.glob("receipts-*.jsonl"))
    check("each record has one receipt", [json.loads(x)["seq"] for f in files for x in f.read_text().splitlines()] == list(range(6)), files)
    after("one more approval: silent")
    after("a made-up record, signed by another key", "no valid touch", yubikey=w.other)
    after("made without a touch", "no valid touch", flags=0)
    after("a touch for another site", "no valid touch", origin="pam://other")
    after("another TPM", "no valid TPM certificate", tpm=w.other)
    after("another counter of the TPM", "no valid TPM certificate", index=INDEX[::-1])
    after("a record was left out", "counter is 10, expected 9", count=10)
    after("a counter value used twice", "counter is 8, expected 9", count=8)

    w = world()
    w.record(certified=False)
    w.state()
    says("the TPM did not answer: said", w.check(log=False), "uncertified")
    w.record()
    w.state()
    says("... once", w.check(log=False))

    w = world()
    w.log.write_text("")
    w.record(9)
    w.state()
    got = w.check(log=False)
    check("a log rebuilt with more records, each with a real touch", any("counter is 15, expected 9" in g for g in got), got)

    w = world()
    lines = w.log.read_text().splitlines()
    w.append(lines[1])
    w.state()
    got = w.check(log=False)
    check("a real record used twice", any("twice" in g for g in got), got)

    # Root goes on from the published state as if nothing happened, and hides one approval.
    w = world()
    w.record(2)
    lines = w.log.read_text().splitlines()
    w.log.write_text("".join(x + "\n" for x in lines[:6] + lines[7:]))
    w.state()
    got = w.check(log=False)
    check("an approval was hidden before it was published", any("counter is 10, expected 9" in g for g in got), got)

    w = world()
    last = max(w.dir.glob("receipts-*.jsonl"))
    last.write_text(last.read_text().replace('"seq":5', '"seq":6'))
    got = w.check(log=False)
    check("receipts were edited", any("not the receipts" in g for g in got), got)
    last.unlink()
    got = w.check(log=False)
    check("receipts were removed", any("not the receipts" in g for g in got), got)

    w = world()
    w.append("garbage")
    w.state()
    got = w.check(log=False)
    check("a line that is no record", any("not a receipt" in g for g in got), got)

    # Signed with the state key, but no statement: it must not stop the check, which would hide the rest.
    for text in ("", "[]", "null", "{}", '{"v":2}', '{"v":3,"seq":5,"record":"","reference":"","receipts":null}', '{"v":2,"seq":"x","record":"","reference":"","receipts":null}',
                 '{"v":2,"seq":-7,"record":"","reference":"","receipts":null}', '{"v":2,"seq":5,"record":"","reference":"","receipts":7}', "\xff"):
        w = world()
        path = w.dir / f"state-{w.now:012d}.json"
        path.write_bytes(text.encode("latin-1"))
        w.prove("state", path)
        w.now += DAY
        w.record(yubikey=w.other)
        w.state()
        got = w.check(log=False)
        check(f"a signed file that is no statement, {text!r}: said, and the rest is checked", any("not a statement" in g for g in got)
              and any("no valid touch" in g for g in got), got)

    # The commands belong to the signatures: only the log can tell.
    w = world()
    w.record()
    line = json.loads(w.log.read_text().splitlines()[-1])
    w.state()
    line["request"]["argv"][1] = "harmless"
    w.log.write_text("".join(x + "\n" for x in [*w.log.read_text().splitlines()[:-1], json.dumps(line, separators=(",", ":"))]))
    got = w.check()
    check("the log names another command than the one signed", any("signed for another request" in g for g in got), got)

    # A checker that has states from before there were receipts.
    w = world()
    for p in sorted(w.dir.glob("state-*.json"))[:2]:
        s = json.loads(p.read_text())
        del s["receipts"]
        p.write_text(json.dumps(s | {"v": 1}, separators=(",", ":")))
        w.prove("state", p)
    for f in sorted(w.dir.glob("receipts-*.jsonl")):
        f.unlink()
    max(w.dir.glob("state-*.json")).unlink()
    max(w.dir.glob("state-*.json.proof")).unlink()
    w.now -= DAY
    w.record()
    w.state()
    got = [g for g in w.check(log=False) if "state key" not in g]
    check("the first receipts after states without any start at record 0", got == [] and
          len(max(w.dir.glob("receipts-*.jsonl")).read_text().splitlines()) == 7, got)


def attacks(url: str, part: str) -> None:
    Log.leaves = []
    start = World(Path(tempfile.mkdtemp(dir=scratch.name)), url)
    start.publish_reference()
    for _ in range(3):
        start.record(2)
        start.state()
    leaves = Log.leaves

    def world() -> World:
        Log.leaves = list(leaves)
        return start.copy(Path(tempfile.mkdtemp(dir=scratch.name)))

    def says(name: str, got: list[str], *words: str) -> None:
        check(name, len(got) == len(words) and all(x in g for x, g in zip(words, got, strict=True)), got)

    if part == "receipts":
        return receipts(world, says)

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
    w.refer("evil")
    w.log.write_text("")
    w.record(9)
    w.state()
    says("log and reference swapped: its state names a reference nobody published", w.check(log=False), "not published")

    w = world()
    text = w.log.read_text()
    w.log.write_text("")
    w.record(9)
    got = w.check()
    check("log rebuilt, reference kept", sum("differs from the log" in g for g in got) == 3, got)
    w.log.write_text("".join(text.splitlines(keepends=True)[:3]))
    got = w.check()
    check("log cut", sum("not in the log" in g for g in got) >= 2, got)
    w.state()
    got = w.check(log=False)
    check("... and seen from another host after the next state", any("went back" in g for g in got), got)

    w = world()
    w.log.write_text(w.log.read_text().replace("secret-command", "other-command"))
    w.state()
    got = w.check(log=False)
    check("same length, other content, from another host", any("changed" in g for g in got), got)

    w = world()
    w.now += 8 * DAY
    says("no state for 8 days", w.check(), "days")
    says("... with a longer limit", w.check("--max-age", "20"))

    w = world()
    last = max(w.dir.glob("state-*.json"))
    last.write_text(last.read_text().replace('"seq":5', '"seq":4'))
    got = w.check()
    check("a statement was edited", any("does not prove" in g for g in got), got)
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
    w.refer(w.other.point)
    says("a key was enrolled, not yet published", w.check(), "not published")
    w.publish_reference()
    w.record(yubikey=w.other)
    w.state()
    says("... and published: silent", w.check())
    old = w.reference.read_text()
    w.tpm, w.counter = Signer(w.tmp, "tpm2"), 3
    w.refer()
    w.log.write_text("")
    w.publish_reference()
    w.state()
    says("a new log, empty, with its reference published: silent", w.check())
    w.reference.write_text(old)
    w.state()
    check("back to an older reference", any("older reference" in g for g in w.check(log=False)), w.check(log=False))

    w = world()
    w.refer(w.other.point)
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
          and got["reference"] == h(w.reference.read_bytes()).hex() and got["v"] == 2 and got["receipts"] is None
          and set(got) == {"v", "time", "seq", "record", "reference", "receipts"}, got)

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
    check("still no network: the new one waits behind it", len(lines) == 2 and lines[0].split()[-1] == lines[1].split()[-1], lines)
    submit = w.bin / "sigsum-submit"
    submit.write_text(submit.read_text().replace("exit 1", 'for f; do :; done; echo > "$f.proof"'))
    (w.tmp / "submitted").write_text(lines[0] + "\n")
    r = w.run(*run, "--now", str(w.now + DAY))
    lines = (w.tmp / "submitted").read_text().splitlines()
    check("the network is back: the kept one first, then the new one", r.returncode == 0 and len(lines) == 3 and lines[1].split()[-1] == lines[0].split()[-1]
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
    elif not sys.argv[1:]:
        parts = [subprocess.Popen([sys.executable, __file__, x]) for x in PARTS]
        failed = sum([x.wait() != 0 for x in parts])
    elif sys.argv[1:] not in [[x] for x in PARTS]:
        sys.exit(__doc__)
    else:
        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Log)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        attacks(f"http://127.0.0.1:{server.server_port}", sys.argv[1])
    sys.exit(failed > 0)
