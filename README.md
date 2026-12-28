# better-sudo

Before a YubiKey touch gives root, a full screen shows the exact command. No process of the user can draw on that
screen, read it or dismiss it. For Ubuntu 26.04 with sudo-rs, a Wayland session and `pam_u2f`.

- The screen shows every argument, the directory, the target user, and rule-based warnings.
- An LLM review appears when it is ready (about 2 s). It is advice: it never approves, refuses or delays.
- Esc refuses. So do 60 s without a touch, and any failure of the screen.
- It appears for every sudo that needs a touch: with or without a terminal, and for `sudo -n`, which would otherwise be
  refused unseen. So a probe such as `sudo -n true` takes the display too.

It shows what you approve, not what that command does later: `sudo bash`, or a script you can still edit, stays
open-ended, and the screen says so. `su` and `NOPASSWD` rules do not pass through it.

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

`pam_exec` runs `better-sudo-confirm` in place of `pam_u2f`. It reads the request from sudo's `/proc` entry, switches to
tty10, blocks console switching, takes the display as DRM master, resets planes and colour tables, draws, and only then
runs `pam_u2f`. A guard process gives the session back if the first one dies.

A program can still draw a look-alike in the desktop. For sudo that gains nothing: a real request always takes the
display over, so the command you approve is the one on the real screen. But the touch of a look-alike could go to
something else that is waiting for the key, such as ssh. Nothing on the screen tells the two apart.

A text console is not enough: a user in group `video` can paint over it through `/dev/fb0` or the graphics card, read
it, and switch it away. `tests/vm/run.sh attacks` shows all of that, then shows it failing here.

After drawing, the helper reads back from the driver what is on the display and logs it with the delay, and the return
of the session: `journalctl -o cat | grep '^better-sudo:'` should show `display clean` and `session back` for each sudo.
It only logs: a driver that reports odd values must not lock you out.

labwc 0.9.3 crashes if the console leaves twice in quick succession, so requests are at least 2 s apart.

## Tests

`cargo test --lib`, and in throwaway VMs (KVM, 2 GB each): `tests/vm/provision.sh` once, then
`cargo build --release --bins --example attack` and `tests/vm/run.sh attacks refusals screens stress`, then
`tests/vm/run.sh review timeout compositor polkit`. The `review` group and
the install step of the others use the completion scripts installed on this machine.

## Status

A prototype, in use on one laptop (Intel graphics, labwc). Not audited.

MIT license. The font is Terminus Font, under the [SIL Open Font License](assets/LICENSE-terminus).
