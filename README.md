# hardware-sudo

Root takes a finger on a physical key, after the exact command was shown on a display that only root controls. Malware or
an AI agent running as you can call `sudo`; it cannot press the YubiKey, and it cannot change what the screen says you
are approving. For Ubuntu 26.04 with sudo-rs, a Wayland session and `pam_u2f`.

## What the hardware guarantees

| Hardware | Guarantee | Enforced by |
|---|---|---|
| **YubiKey** | No touch, no root. Software cannot press the button, and there is no password to steal, guess or replay: each approval is a signature of this very command, with a secret that stays bound to the key. | the key itself, checked as root |
| **TPM** | No approval disappears from the [log](#the-log) unseen: each one is counted, and the counter never goes back. | the TPM, with a key and a counter that only root can use |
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
- An LLM review, when it is ready (about 2 s), with the model and the URL that gave it. It is advice: it never approves, refuses or delays.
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

**LLM review** is optional: `install.sh DIR` takes a directory with `../packages/smorgasbot`, a Python package that is
not published. It makes a root-owned copy of the two modules it needs, with the server fixed to
`api.anthropic.com`, and runs it as a throwaway user. The command goes to that server, with known secret formats removed
as far as possible.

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
  root can replace that file together with the log. Against this, keep a copy elsewhere: `verify --reference FILE`.
- A broken TPM or a full disk does not lock you out: sudo works, the journal says what is missing, and `verify` reports it.
- The arguments are kept as they are, so a secret given on a command line is in the log, which only root can read.
- polkit's dialogs have no command to sign, and are not in the log.

After you enroll another key, run `sudo better-sudo-log init`.

## Tests

`cargo test --lib`, and in throwaway VMs (KVM, 2 GB each): `tests/vm/provision.sh` once, then
`cargo build --release --bins --example attack` and `tests/vm/run.sh attacks refusals screens stress`, then
`tests/vm/run.sh review timeout compositor polkit` and
`tests/vm/run.sh log signatures tpm`. They need `swtpm`, and use a software key in place of the YubiKey. The `review` group and
the install step of the others use the smorgasbot package installed on this machine (`SMORGASBOT` names another copy).

## Status

A prototype, in use on one laptop (Intel graphics, labwc). Not audited.

MIT license. The font is Terminus Font, under the [SIL Open Font License](assets/LICENSE-terminus).
