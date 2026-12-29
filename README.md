# hardware-sudo

Root takes a finger on a physical key, after the exact command was shown on a display that only root controls. Each approval
leaves evidence that is hard to forge and hard to remove. Malware or an AI agent running as you can call `sudo`; it cannot press
the YubiKey, and it cannot change what the screen says you are approving.

- **Before**: the graphics card shows the command, and nothing but the command.
- **At the touch**: the YubiKey signs that exact command.
- **After**: the TPM counts the approval, so that a missing record shows.
- **For good**: hashes of the log go into [Sigsum](#published-evidence), a public log that independent witnesses watch. Not even root
  on this machine can take them back.

For Ubuntu 26.04 with sudo-rs, a Wayland session and `pam_u2f`.

## What guarantees what

| Part | Guarantee | Enforced by |
|---|---|---|
| **YubiKey** | No touch, no root. Software cannot press the button, and there is no password to steal, guess or replay: each approval is a signature of this very command, with a secret that stays bound to the key. | the key itself, checked as root |
| **TPM** | No approval disappears from the [log](#the-log) unseen: each one is counted, and the counter never goes back. | the TPM, with a key and a counter that only root can use |
| **Sigsum** (optional) | A log rewritten by root contradicts what was published before. | a public append-only log, and 2 of 3 witnesses run by other organizations |
| **Display** | While you decide, every display connected to the graphics card shows the request and nothing else. No process of the user can draw on it, read it or replace it. | the kernel: one owner of the display hardware at a time (DRM master), and it is root's helper |
| **Console** | No process of the user can switch the screen away. | the kernel: console switching is locked |

Touch and screen are tied together: the key is asked only while the helper owns both display and console, and an
approval counts only if it still owns them after the touch. Everything else refuses: Esc, 60 s without a touch, a crash,
a display held by another process. A hostile program can cause a refusal, never a false screen that gives root.

`tests/vm/run.sh attacks` checks the display and console rows. It paints through `/dev/fb0` and through the
graphics card, reads the screen and switches it away: all of that works against a plain text console, and fails here.

### What it does not guarantee

- **The key signs blindly.** It has no display. The helper and the kernel make sure that the command it signs is the one on the
  screen; an attacker who already has root or the kernel could show one and have another signed.
- **What the command does later.** `sudo bash`, or a script you can still edit, stays open-ended, and the screen says so.
- **sudo's credential cache.** If sudo remembers an earlier approval, it asks for neither screen nor touch. Set
  `Defaults timestamp_timeout=0` in sudoers; `install.sh` does not do it.
- **Other routes to root.** `su` and `NOPASSWD` rules do not pass through it. `pkexec`, `run0` and `systemd-run` do not
  either, until you [close them](#install).
- **A second graphics card.** The helper takes over one card, the first with a connected display. Displays on another
  card are not covered.
- **Other uses of the key.** A program can draw a look-alike in the desktop. For sudo that gains nothing, since a real
  request always takes the display over. But the touch could go to something else that is waiting for the key, such as
  ssh, and nothing on the screen tells the two apart.

## What you see

- Every argument, the directory, the target user, and rule-based warnings. Hidden and non-ASCII characters are spelled
  out, and a long command asks for the touch only after its last page.
- The screen appears for every sudo that needs a touch: with or without a terminal, and for `sudo -n`, which would
  otherwise be refused unseen. So a probe such as `sudo -n true` takes the display too.

## Install

You need a touch-only sudo first: a `pam_u2f` line in `/etc/pam.d/sudo` and `sudo-i`, with an `authfile` that belongs to
root. Keep a root shell open (`sudo -i`) until the test works.

```bash
cargo build --release
sudo ./deploy/install.sh
sudo true                         # in another terminal
sudo ./deploy/install-polkit.sh   # closes pkexec, run0 and systemd-run, see below
sudo ./deploy/check-install.sh    # silent if all is well
```

Undo with `deploy/uninstall.sh`, from `su -` if sudo does not work.

The project was called better-sudo. The helper and the installed files keep that name, so that existing
installations keep working.

**Close the other doors.** `pkexec`, `run0` and `systemd-run` give root for a password, without the screen.
`sudo ./deploy/install-polkit.sh` refuses them, with a hint that tells people and agents to use `sudo`. Other
administrator dialogs (network, printers, packages) then take a touch instead of a password, but do not show details on
the trusted screen. Some of those can still lead to root, such as installing a local package file or changing a user's
groups: touch only for a dialog you caused yourself.

An optional comment by a language model can appear beside the command (`install.sh DIR`, see its header). It has no say in the
approval, and is off by default: it sends the command to `api.anthropic.com`.

## How it works

`pam_exec` runs the helper, `better-sudo-confirm`, in place of `pam_u2f`. The helper:

1. reads the request from sudo's `/proc` entry, which the user cannot alter;
2. switches to tty10 and blocks console switching;
3. takes the display as DRM master, and resets the planes and colour tables that could cover or hide text;
4. draws, and waits 0.8 s so that a touch meant for something else does not count. Meanwhile the TPM certifies the request
   with its counter;
5. checks that display and console are still its own, has the YubiKey sign the request (`fido2-assert`), and checks the
   signature, the display and the console after the touch;
6. writes the request, the signature and the certificate to the log, and has the TPM count up. Only then sudo goes on.

A guard process gives the session back if the first one dies.

After drawing, the helper reads back from the driver what is on the display and logs it with the delay, and the return
of the session: `journalctl -o cat | grep '^hardware-sudo:'` should show `display clean` and `session back` for each sudo.
It only logs: a driver that reports odd values must not lock you out.

Every request is logged before the screen appears, also those you refuse: the exact argv, the directory, the target user,
and up to 16 parent processes with their pid, program and command line. The verdict follows, with the same number:
`journalctl -o cat | grep '^hardware-sudo:.*request'`. So a secret in the arguments of a refused command is in the journal
too, as sudo already does for the ones it runs.

labwc 0.9.3 crashes if the console leaves twice in quick succession, so requests are at least 2 s apart.

## The log

`sudo better-sudo-log verify` is silent if every approved command is in the log, unchanged and with its touch.
`better-sudo-log show` prints them. A record holds the exact command, directory, user and time, the YubiKey's signature of
all that, the TPM's certificate, and the hash of the record before it.

- Edited, reordered or removed records break the chain of signatures. Records cut from the end leave the TPM counter too high.
  A record that nobody touched the key for has no valid signature, even if root wrote it.
- `verify` compares with `/var/lib/better-sudo/reference.json`: the public keys and the first counter value. An attacker with
  root can replace that file together with the log. Against this, [publish its hash](#published-evidence), or keep a copy
  elsewhere: `verify --reference FILE`.
- A broken TPM or a full disk does not lock you out: sudo works, the journal says what is missing, and `verify` reports it.
- The arguments are kept as they are, so a secret given on a command line is in the log, which only root can read.
- polkit's dialogs have no command to sign, and are not in the log.

After you enroll another key, run `sudo better-sudo-log init`, and publish the new reference if you publish.

## Published evidence

The signed log has one weak point: root on the same machine can replace the log, its reference and the TPM counter together, and
start a clean history. `verify` then finds nothing wrong. So hashes of both go into a public log that nobody can rewrite, not even
its operator. That does not prevent the swap; it leaves evidence that the attacker cannot take back.

```
 this laptop                                 the public                              another host
 ───────────                                 ──────────                              ────────────
 reference.json ──YubiKey signs, touch──►  ┌──────────────────┐
                                           │  Sigsum log       │──every entry──►  better-sudo-publish check
 newest record, ──daily, root's key─────►  │  only ever grows  │                    ▲
 receipts                                  │                   │                    │
        │                                  └────────▲─────────┘                    │
        │                                 2 of 3 independent witnesses             │
        │                                 sign that it only grew                   │
        └──────────── the hashed files, each with its proof (rsync) ───────────────┘
```

### Why Sigsum

[Sigsum](https://www.sigsum.org/) is a [transparency log](https://git.glasklar.is/sigsum/project/documentation/-/blob/main/log.md),
like those that list every web certificate, reduced to the minimum: an entry is a hash, a signature and the hash of the signing key,
128 bytes in all.

- **It takes no content.** A log of sudo commands must not become public, and here it cannot.
- **It does not ask to be trusted.** Witnesses run by other organizations (Glasklar, Mullvad and Tillitis) sign its state only if it
  still contains everything they saw before. An entry counts here when 2 of the 3 have signed: [`deploy/sigsum-policy`](deploy/sigsum-policy).
- **The proof travels with the file.** `X.json.proof` is a small text file, like a detached signature. It is checked offline, so the
  copy can lie anywhere: a forged one does not verify.
- **There is no server to run.** The log is [seasalp](https://git.glasklar.is/glasklar/services/sigsum-logs/-/blob/main/instances/seasalp.md).

### What is published

| Entry | When | Signed with | What its hash is of |
|---|---|---|---|
| reference | when `reference.json` changes | an Ed25519 key in the YubiKey, with a touch | the public keys and the first counter value, against which the log is checked |
| state | daily at noon | a file that only root can read | number and hash of the newest record, hash of the reference, hash of the new receipts, time |

A **receipt** is what the YubiKey and the TPM signed for one record: two hashes of the request, the two signatures and the counter, not the
request. The receipts themselves go only to the host that checks, not to the public log. The request has a random number in it, so nobody can
find the command by trying.

Two keys, because an entry does not say what it is about. Root can sign a false state, and that shows; it cannot sign a new reference
without your touch.

The public sees: two key hashes, and a new entry each day. No command, no host or user name, no count of commands. It can infer on
which days the laptop was off, since that day's entry comes late. When sudo is used does not show: the hour is fixed, and quiet days
have an entry too. The log's operator also sees your domain and IP address.

### Set it up

```bash
sudo ./deploy/install-publish.sh example.org   # a domain of yours: the log allows 288 entries a day for each
```

It prints a TXT record to add to that domain's DNS, and the public key of the states. The record holds the hash of a third key, used
for nothing else, so that it does not lead from the domain to the entries.

Then the reference. Its key is an Ed25519 key in the YubiKey's OpenPGP authentication slot, made there once, so no copy exists
([`oct`](https://codeberg.org/openpgp-card/openpgp-card-tools); it needs the admin PIN, `oct list` gives the card's name):

```bash
oct admin --card "$CARD" generate --no-dec --userid "hardware-sudo reference" --output reference.asc curve25519
oct admin --card "$CARD" touch --key AUT --policy Fixed    # only a reset of the OpenPGP application turns the touch off
oct admin --card "$CARD" touch --key SIG --policy Fixed    # this key comes with it and is not used
./deploy/publish-reference.sh example.org reference-key.pub    # not as root: PIN, touch; writes the public key
```

Do this again after `better-sudo-log init`, `end` or a new key: until then `check` reports the reference as not published.

If the YubiKey is lost: make a key in the new one, publish the new reference with it, and give `check` both keys
(`--reference-key new.pub --reference-key old.pub`). What the old key signed stays valid, and any new use of it is reported.

The public keys are the link between you and the entries: give them to the host that checks, and do not publish them.

### Check it

On another host, with `sigsum-go` 0.14 or later, a copy of `/var/lib/better-sudo-published`, and **your own** copies of the two public
keys and the policy, taken when all was well:

```bash
better-sudo-publish check --dir published --state-key state.pub --reference-key reference-key.pub \
    --policy sigsum-policy --cache cache.json
```

Silent if all is well. It checks each receipt: the YubiKey's signature with the touch, the TPM's, and that the counter goes up by exactly one
from each approval to the next. So an approval cannot be invented, left out, or made again, though this host never sees a command. It needs
`openssl` for that. It checks each proof, reads the whole public log, makes sure that this is the log the witnesses saw, and reports:

- an entry made with one of the keys for which it has no file: somebody else used the key, or a file was withheld;
- a state that names an unpublished or an older reference, goes back to a lower number, or gives another hash for the same record;
- no state for 7 days.

It learns how many approvals there were between two states, and the counter's value; not what was approved, for whom or at what hour.

That the receipts and hashes belong to the commands in the log takes the log itself. On the laptop: the same command with `sudo` and
`--log /var/lib/better-sudo/log.jsonl`. If you no longer trust the laptop, take the log and `reference.json` to another host, and add
`--log log.jsonl --reference reference.json` there.

One file by hand, without this project's code: `sigsum-verify -k reference-key.pub -p sigsum-policy X.json.proof < X.json`

### Put the check out of reach

A check that the laptop's malware can switch off is worth little, and the ssh key you use every day usually gives that malware a shell on your
other hosts. So on the host that checks, the check belongs to root, and the laptop may only add files:

```bash
sudo ./deploy/install-witness.sh DIR https://example.org/messages   # on that host; DIR: the public keys and sigsum-verify, see its header
./deploy/send-published.sh -i SENDER_KEY sudo-witness@HOST          # on the laptop, hourly; not as root
```

- The account `sudo-witness` has one key, which can add a published file and list their names, nothing else: not read, replace or delete one, no shell,
  no forwarding.
- The check runs daily as another account, `sudo-witness-check`. Its program and the pinned keys are root's.
- If something is wrong, it sends a JSON message to the URL, with a token of its own that is made there and kept encrypted.
- Every user of that host can read the results: `journalctl -u sudo-witness`, and the time of the last good check in
  `/var/lib/sudo-witness-check/last-good`. Watch that file from a third host if a check that has stopped must not go unseen.

This holds as long as your account on that host cannot become root there without a touch.

### What root on the laptop can still do

- Stop publishing. The check reports it after 7 days.
- Hide an approval, or rebuild the log: the counter then jumps, and the next check reports it. Rebuilding also takes a touch for each command.
- Between an approval and the next noon, replace the request in the log. The receipt that follows still counts it; `verify` on the laptop
  shows that the signature is of another request.
- Send false files. The check reports them, and they stay.

Turn it off with `sudo ./deploy/uninstall-publish.sh`. What is in the public log stays there forever.

## Tests

`cargo test --lib`, `tests/publish.py` (attacks on the published evidence, against a fake public log; `--network`: the real tools
and Sigsum's public test log), and in throwaway VMs (KVM, 2 GB each): `tests/vm/provision.sh` once, then
`cargo build --release --bins --example attack` and `tests/vm/run.sh attacks refusals screens stress`, then
`tests/vm/run.sh review timeout compositor polkit` and
`tests/vm/run.sh log signatures tpm publish witness`. They need `swtpm`, and use a software key in place of the YubiKey. The `review` group and
the install step of the others use the smorgasbot package installed on this machine (`SMORGASBOT` names another copy).

## Status

A prototype, in use on one laptop (Intel graphics, labwc). Not audited.

MIT license. The font is Terminus Font, under the [SIL Open Font License](assets/LICENSE-terminus).
