//! The virtual console: switch to ours, keep others from switching away, give the session back.
use std::fs::{File, OpenOptions};
use std::io::{self, Read};
use std::os::fd::{AsRawFd, RawFd};
use std::os::unix::fs::OpenOptionsExt;
use std::time::{Duration, Instant};

/// Free on a stock Ubuntu: gettys use 1 to 6, the session the first one from 7 on.
pub const VT: u16 = 10;

const VT_GETSTATE: libc::c_ulong = 0x5603;
const VT_ACTIVATE: libc::c_ulong = 0x5606;
const VT_LOCKSWITCH: libc::c_ulong = 0x560B;
const VT_UNLOCKSWITCH: libc::c_ulong = 0x560C;
const KDSETMODE: libc::c_ulong = 0x4B3A;
const KDSKBMODE: libc::c_ulong = 0x4B45;
const KD_TEXT: libc::c_int = 0;
const KD_GRAPHICS: libc::c_int = 1;
const K_UNICODE: libc::c_int = 3;

#[repr(C)]
#[derive(Default)]
struct VtStat {
    active: u16,
    signal: u16,
    state: u16,
}

fn open(path: &str) -> io::Result<File> {
    OpenOptions::new().read(true).write(true).custom_flags(libc::O_NOCTTY | libc::O_NONBLOCK).open(path)
}

fn ioctl(fd: RawFd, request: libc::c_ulong, arg: libc::c_int) -> io::Result<()> {
    // SAFETY: these requests take an integer argument.
    if unsafe { libc::ioctl(fd, request, libc::c_long::from(arg)) } < 0 { Err(io::Error::last_os_error()) } else { Ok(()) }
}

fn active_on(console: &File) -> io::Result<u16> {
    let mut st = VtStat::default();
    // SAFETY: VT_GETSTATE fills the struct.
    if unsafe { libc::ioctl(console.as_raw_fd(), VT_GETSTATE, &mut st) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(st.active)
}

pub fn active() -> io::Result<u16> {
    active_on(&open("/dev/tty0")?)
}

fn switch(console: &File, vt: u16, limit: Duration) -> io::Result<()> {
    let end = Instant::now() + limit;
    ioctl(console.as_raw_fd(), VT_ACTIVATE, vt.into())?;
    // Not VT_WAITACTIVE: a compositor that never lets go would block it for ever.
    while active_on(console)? != vt {
        if Instant::now() > end {
            return Err(io::Error::other("the session did not release the screen"));
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    Ok(())
}

pub struct Console {
    tty0: File,
    tty: File,
}

impl Console {
    pub fn take() -> io::Result<Console> {
        let tty0 = open("/dev/tty0")?;
        let tty = open(&format!("/dev/tty{VT}"))?;
        switch(&tty0, VT, Duration::from_secs(3))?;
        ioctl(tty0.as_raw_fd(), VT_LOCKSWITCH, 0)?;
        let c = Console { tty0, tty };
        // Somebody may have switched between the two calls; from here on nobody can.
        if !c.is_ours() {
            return Err(io::Error::other("another console came to the front"));
        }
        let fd = c.tty.as_raw_fd();
        ioctl(fd, KDSETMODE, KD_GRAPHICS)?;
        ioctl(fd, KDSKBMODE, K_UNICODE)?;
        // SAFETY: a zeroed termios is filled by tcgetattr before use.
        unsafe {
            let mut t: libc::termios = std::mem::zeroed();
            if libc::tcgetattr(fd, &mut t) == 0 {
                libc::cfmakeraw(&mut t);
                libc::tcsetattr(fd, libc::TCSAFLUSH, &t);
            }
        }
        Ok(c)
    }

    pub fn is_ours(&self) -> bool {
        active_on(&self.tty0).is_ok_and(|v| v == VT)
    }

    pub fn fd(&self) -> RawFd {
        self.tty.as_raw_fd()
    }

    pub fn keys(&mut self) -> Vec<u8> {
        let mut buf = [0u8; 64];
        let n = self.tty.read(&mut buf).unwrap_or(0);
        buf[..n].to_vec()
    }
}

/// Gives the screen back to `vt`. Safe to call twice, and after a crash of the process that took it.
pub fn restore(vt: u16) {
    if let Ok(tty) = open(&format!("/dev/tty{VT}")) {
        let _ = ioctl(tty.as_raw_fd(), KDSETMODE, KD_TEXT);
        // SAFETY: plain call; drops typed keys so that no later reader gets them.
        unsafe { libc::tcflush(tty.as_raw_fd(), libc::TCIFLUSH) };
    }
    if let Ok(tty0) = open("/dev/tty0") {
        let _ = ioctl(tty0.as_raw_fd(), VT_UNLOCKSWITCH, 0);
        if active_on(&tty0).is_ok_and(|v| v == VT) {
            let _ = switch(&tty0, vt, Duration::from_secs(3));
        }
    }
}
