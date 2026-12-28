# hardware-sudo

Root takes a finger on a physical key, after the exact command was shown on a display that only root controls. Malware or
an AI agent running as you can call `sudo`; it cannot press the YubiKey, and it cannot change what the screen says you
are approving. For Ubuntu 26.04 with sudo-rs, a Wayland session and `pam_u2f`.

## What the hardware guarantees

| Hardware | Guarantee | Enforced by |
|---|---|---|
| **YubiKey** | No touch, no root. Software cannot press the button, and there is no password to steal, guess or replay: each approval signs a fresh challenge with a secret that stays bound to the key. | the key itself, checked by `pam_u2f` as root |
| **Display** | While you decide, every display connected to the graphics card shows the request and nothing else. No process of the user can draw on it, read it or replace it. | the kernel: one owner of the display hardware at a time (DRM master), and it is root's helper |
| **Console** | No process of the user can switch the screen away. | the kernel: console switching is locked |

The two halves are tied together: the key is asked only while the helper owns both display and console, and an
approval counts only if it still owns them after the touch. Everything else refuses: Esc, 60 s without a touch, a crash,
a display held by another process. A hostile program can cause a refusal, never a false screen that gives root.

`tests/vm/run.sh attacks` checks the display and console rows. It paints through `/dev/fb0` and through the
graphics card, reads the screen and switches it away: all of that works against a plain text console, and fails here.

### What it does not guarantee

- **The key does not sign the command.** It proves a touch; the helper, sudo and the kernel tie that touch to the command
  on the screen. An attacker who already has root or the kernel is out of scope.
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
- An LLM review, when it is ready (about 2 s). It is advice: it never approves, refuses or delays.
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

The project was called better-sudo. The helper, the installed files and the log lines keep that name, so that existing
installations keep working.

**Close the other doors.** `pkexec`, `run0` and `systemd-run` give root for a password, without the screen.
`sudo ./deploy/install-polkit.sh` refuses them, with a hint that tells people and agents to use `sudo`. Other
administrator dialogs (network, printers, packages) then take a touch instead of a password, but do not show details on
the trusted screen. Some of those can still lead to root, such as installing a local package file or changing a user's
groups: touch only for a dialog you caused yourself.

**LLM review** is optional: `install.sh DIR` takes a directory with completion scripts (`best-effort-completions.py`,
`anthropic-completions.py`, `_quota.py`; not published). It makes a root-owned copy whose server is fixed to
`api.anthropic.com` and runs it as a throwaway user. The command goes to that server, with known secret formats removed
as far as possible.

## How it works

`pam_exec` runs the helper, `better-sudo-confirm`, in place of `pam_u2f`. The helper:

1. reads the request from sudo's `/proc` entry, which the user cannot alter;
2. switches to tty10 and blocks console switching;
3. takes the display as DRM master, and resets the planes and colour tables that could cover or hide text;
4. draws, and waits 0.8 s so that a touch meant for something else does not count;
5. checks that display and console are still its own, runs `pam_u2f`, and checks again after the touch.

A guard process gives the session back if the first one dies.

After drawing, the helper reads back from the driver what is on the display and logs it with the delay, and the return
of the session: `journalctl -o cat | grep '^better-sudo:'` should show `display clean` and `session back` for each sudo.
It only logs: a driver that reports odd values must not lock you out.

Every request is logged before the screen appears, also those you refuse: the exact argv, the directory, the target user,
and up to 16 parent processes with their pid, program and command line. The verdict follows, with the same number:
`journalctl -o cat | grep '^better-sudo:.*request'`. So a secret in the arguments of a refused command is in the journal
too, as sudo already does for the ones it runs.

labwc 0.9.3 crashes if the console leaves twice in quick succession, so requests are at least 2 s apart.

## Tests

`cargo test --lib`, and in throwaway VMs (KVM, 2 GB each): `tests/vm/provision.sh` once, then
`cargo build --release --bins --example attack` and `tests/vm/run.sh attacks refusals screens stress`, then
`tests/vm/run.sh review timeout compositor polkit`. The `review` group and
the install step of the others use the completion scripts installed on this machine.

## Status

A prototype, in use on one laptop (Intel graphics, labwc). Not audited.

MIT license. The font is Terminus Font, under the [SIL Open Font License](assets/LICENSE-terminus).
