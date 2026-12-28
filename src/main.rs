//! Called by pam_exec in place of pam_u2f: shows the sudo request on a screen of its own, then has the YubiKey sign it.
//! Exit 0 approves. Everything else, a crash included, refuses.
mod caller;
mod review;
mod screen;
mod touch;
mod vt;

use hardware_sudo::view::{self, Content, Review};
use hardware_sudo::{advice, proof, record, request, signed};
use std::fs::{File, TryLockError};
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::process::CommandExt;
use std::process::{Child, Command, Stdio, exit};
use std::sync::mpsc;
use std::time::{Duration, Instant};

/// A touch meant for something else, already on its way when the screen appears, must not count.
const SETTLE: Duration = Duration::from_millis(800);
/// labwc 0.9.3 crashes, and the session with it, when the console leaves again while it still sets its display up
/// after coming back (it tests every mode, all fail, and it commits without one: `configure_new_output`).
const SESSION_REST: Duration = Duration::from_secs(2);
const TIMEOUT: Duration = Duration::from_secs(60);
const REVIEW_TIMEOUT: Duration = Duration::from_secs(8);

fn log(message: &str) {
    if let Ok(m) = std::ffi::CString::new(message.replace('\0', " ")) {
        // SAFETY: a constant format with one string argument.
        unsafe { libc::syslog(libc::LOG_AUTHPRIV | libc::LOG_NOTICE, c"hardware-sudo: %s".as_ptr(), m.as_ptr()) };
    }
}

fn pidfd(pid: i32) -> io::Result<OwnedFd> {
    // SAFETY: returns a new descriptor (close-on-exec) or -1.
    let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0) };
    if fd < 0 { Err(io::Error::last_os_error()) } else { Ok(unsafe { OwnedFd::from_raw_fd(fd as RawFd) }) }
}

/// Which of the descriptors are readable (or closed at the other end) within `wait`. A `None` never is.
fn poll(fds: &[Option<RawFd>], wait: Duration) -> Vec<bool> {
    let mut p: Vec<libc::pollfd> = fds.iter().map(|f| libc::pollfd { fd: f.unwrap_or(-1), events: libc::POLLIN, revents: 0 }).collect();
    // SAFETY: the array outlives the call.
    unsafe { libc::poll(p.as_mut_ptr(), p.len() as libc::nfds_t, wait.as_millis() as libc::c_int) };
    p.iter().map(|x| x.revents != 0).collect()
}

/// Declared before the reviewer, so dropped after it: whatever way the request ends, no socket stays.
struct CleanOnDrop;
impl Drop for CleanOnDrop {
    fn drop(&mut self) {
        review::clean();
    }
}

struct KillOnDrop(Child);
impl Drop for KillOnDrop {
    fn drop(&mut self) {
        // The whole group: a PAM module or systemd-run may have started processes of its own.
        if let (Ok(None), Ok(pid)) = (self.0.try_wait(), i32::try_from(self.0.id())) {
            // SAFETY: the child is not reaped yet, so the group is still its own.
            unsafe { libc::kill(-pid, libc::SIGKILL) };
        }
        let _ = self.0.wait();
    }
}

fn helper(args: &[String], stdin: Stdio, stdout: Stdio) -> io::Result<KillOnDrop> {
    // exec closes the card and the console (close-on-exec): a leftover child never holds the display.
    Command::new("/proc/self/exe").args(args).stdin(stdin).stdout(stdout).process_group(0).spawn().map(KillOnDrop)
}

fn start_review(c: &caller::Caller, parsed: &request::Parsed, facts: &request::Facts, warnings: &[String]) -> Option<KillOnDrop> {
    let script = facts.changeable_args.first().or(facts.program.as_ref().filter(|p| p.1).map(|p| &p.0));
    let script = script.and_then(|p| caller::read_script(c.uid, p));
    let payload = advice::payload(&caller::lossy(&c.argv), &c.cwd.to_string_lossy(), &parsed.user, warnings, script.as_deref());
    let mut child = helper(&["--review".into(), c.uid.to_string()], Stdio::piped(), Stdio::piped()).ok()?;
    child.0.stdin.take()?.write_all(payload.to_string().as_bytes()).ok()?;
    Some(child)
}

type Proofs = (mpsc::Receiver<io::Result<serde_json::Value>>, mpsc::Receiver<Option<serde_json::Value>>);

/// What the key signs and the log keeps, fixed now; then the TPM's certificate for it. A slow TPM takes seconds, so this
/// goes on while the person reads. Nothing may fork without exec after this starts.
fn prepare(c: &caller::Caller, parsed: &request::Parsed) -> Proofs {
    let ((request_to, request), (certificate_to, certificate)) = (mpsc::channel(), mpsc::channel());
    let (uid, user, cwd, argv, chain) = (c.uid, parsed.user.clone(), c.cwd.clone(), c.argv.clone(), c.chain.clone());
    std::thread::spawn(move || {
        let made = std::fs::read_to_string("/proc/sys/kernel/hostname").and_then(|host| {
            let cwd = std::os::unix::ffi::OsStrExt::as_bytes(cwd.as_os_str());
            // The time is set there.
            proof::request(&signed::Asked { host: host.trim(), time: 0, uid, user: &user, cwd, argv: &argv, caller: &chain })
        });
        let request = made.as_ref().ok().cloned();
        let _ = request_to.send(made);
        let _ = certificate_to.send(request.and_then(|r| proof::certificate(&r)));
    });
    (request, certificate)
}

/// One request at a time; the others wait here, with nothing on the screen. The lock belongs to the open file, which
/// the guard shares: it lasts until the session is back. The file's date is when that was.
fn lock(file: &File, sudo: &OwnedFd, guard: RawFd) -> io::Result<()> {
    let gone = |wait| poll(&[Some(sudo.as_raw_fd()), Some(guard)], wait).contains(&true);
    loop {
        match file.try_lock() {
            Ok(()) => {
                let rested = file.metadata()?.modified()?.elapsed().unwrap_or(SESSION_REST);
                if gone(SESSION_REST.saturating_sub(rested)) {
                    return Err(io::Error::other("sudo went away while waiting"));
                }
                return Ok(());
            }
            Err(TryLockError::Error(e)) => return Err(e),
            Err(TryLockError::WouldBlock) => {
                if gone(Duration::from_millis(100)) {
                    return Err(io::Error::other("sudo went away while waiting"));
                }
            }
        }
    }
}

/// `Ok(true)` if the key was touched while this screen, and no other, was up.
fn confirm(sudo_pid: i32, guard: RawFd, lock_file: &File, tell_vt: &mut File) -> io::Result<bool> {
    let start = Instant::now();
    let sudo = pidfd(sudo_pid)?;
    let caller = caller::Caller::read(sudo_pid)?;
    let parsed = request::parse(&caller.argv);
    // Before anything can refuse it, or make it wait.
    let cwd = std::os::unix::ffi::OsStrExt::as_bytes(caller.cwd.as_os_str());
    for line in record::lines(sudo_pid, caller.uid, &parsed.user, cwd, &caller.argv, &caller.parents) {
        log(&line);
    }
    let asked = start.elapsed();
    lock(lock_file, &sudo, guard)?;
    let waited = (start.elapsed() - asked).as_millis();
    let facts = caller::facts(&caller, &parsed);
    let content = Content {
        argv: caller.argv.clone(),
        user: parsed.group.as_ref().map_or(parsed.user.clone(), |g| format!("{} (group {g})", parsed.user)),
        cwd: cwd.to_vec(),
        program: match (&facts.program, parsed.action) {
            (Some((p, _)), _) => p.display().to_string(),
            (None, request::Action::Run) => "not found".into(),
            (None, a) => format!("{a:?}").to_lowercase(),
        },
        caller: caller.chain.clone(),
        warnings: request::warnings(&caller.argv, &parsed, &facts),
    };
    review::clean();
    let _clean = CleanOnDrop;
    let mut reviewer = start_review(&caller, &parsed, &facts, &content.warnings);
    let mut review = if reviewer.is_some() { Review::Pending } else { Review::None };
    let review_end = Instant::now() + REVIEW_TIMEOUT;

    // The guard needs the console to go back to before this process can break anything.
    tell_vt.write_all(&vt::active()?.to_le_bytes())?;
    let mut console = vt::Console::take()?;
    let mut screen = screen::Screen::take()?;
    let (cols, rows) = screen.grid();
    let pages = view::pages(&content, cols, rows);

    let (mut page, mut last_seen) = (0, pages == 1);
    let mut toucher: Option<KillOnDrop> = None;
    let mut signing = serde_json::Value::Null;
    let (to_sign, certificate) = prepare(&caller, &parsed);
    let mut touch_fd: Option<OwnedFd> = None;
    let mut redraw = true;
    let mut reported = false;
    let mut arm_at = Instant::now() + SETTLE;
    let mut deadline = Instant::now() + TIMEOUT;
    loop {
        if redraw {
            let footer = match () {
                _ if !last_seen => "PgDn: next page, the touch comes after the last one   Esc: refuse",
                _ if toucher.is_some() => "TOUCH THE KEY to run this   Esc: refuse",
                _ => "read first...   Esc: refuse",
            };
            screen.draw(&view::screen(&content, &review, footer, page, cols, rows))?;
            redraw = false;
            if !reported {
                reported = true;
                // For the log only: a driver that reports odd values must not lock everybody out of sudo.
                let shown = start.elapsed().as_millis();
                let state = screen.problems().map_or_else(|e| format!("cannot read it back: {e}"), |p| if p.is_empty() { "clean".into() } else { p.join("; ") });
                log(&format!("screen up in {shown} ms, {waited} of them waiting for its turn, display {state}"));
            }
        }
        if last_seen && toucher.is_none() && Instant::now() >= arm_at {
            if !console.is_ours() || !screen.is_master() {
                return Err(io::Error::other("lost the screen before the touch"));
            }
            signing = to_sign.recv().map_err(io::Error::other)??;
            let mut child = helper(&["--touch".into()], Stdio::piped(), Stdio::piped())?;
            let challenge = signed::hex(&signed::challenge(&signing));
            child.0.stdin.take().map_or(Ok(()), |mut i| writeln!(i, "{challenge}"))?;
            touch_fd = Some(pidfd(child.0.id() as i32)?);
            toucher = Some(child);
            redraw = true;
            continue;
        }
        let now = Instant::now();
        if now >= deadline {
            return Err(io::Error::other("timeout"));
        }
        if reviewer.is_some() && now >= review_end {
            (reviewer, review, redraw) = (None, Review::None, true);
            continue;
        }
        let mut until = deadline;
        if last_seen && toucher.is_none() {
            until = until.min(arm_at);
        }
        if reviewer.is_some() {
            until = until.min(review_end);
        }
        let reviewer_fd = reviewer.as_ref().and_then(|r| r.0.stdout.as_ref()).map(AsRawFd::as_raw_fd);
        let ready = poll(
            &[Some(sudo.as_raw_fd()), Some(guard), touch_fd.as_ref().map(AsRawFd::as_raw_fd), Some(console.fd()), reviewer_fd],
            until.saturating_duration_since(now) + Duration::from_millis(1),
        );
        if ready[0] || ready[1] {
            return Err(io::Error::other("sudo went away"));
        }
        // Keys before the touch: an Esc pressed first wins.
        if ready[3] {
            let keys = console.keys();
            match keys.as_slice() {
                [0x1b] | [3] => return Err(io::Error::other("refused with the keyboard")),
                b"\x1b[6~" | b"\x1b[B" | b" " => page = (page + 1).min(pages - 1),
                b"\x1b[5~" | b"\x1b[A" => page = page.saturating_sub(1),
                _ => continue,
            }
            if page == pages - 1 && !last_seen {
                (last_seen, arm_at) = (true, Instant::now() + SETTLE);
            }
            (redraw, deadline) = (true, Instant::now() + TIMEOUT);
            continue;
        }
        if ready[2] {
            let touch = toucher.as_mut().and_then(|t| {
                t.0.wait().ok().filter(|s| s.success())?;
                let mut out = String::new();
                t.0.stdout.take()?.take(8192).read_to_string(&mut out).ok()?;
                serde_json::from_str(&out).ok()
            });
            if let Some(touch) = touch.filter(|_| console.is_ours() && screen.is_master()) {
                let n = &signing["seq"];
                match proof::keep(&signing, &touch, certificate.recv().ok().flatten().as_ref()) {
                    Ok(()) => log(&format!("record {n} signed and counted (request {sudo_pid})")),
                    Err(e) => log(&format!("record {n} is {e} (request {sudo_pid})")),
                }
                return Ok(true);
            }
            screen.draw(&view::screen(&content, &review, "REFUSED: no valid touch. Is the key plugged in?", page, cols, rows))?;
            std::thread::sleep(Duration::from_millis(1500));
            return Err(io::Error::other("no valid touch"));
        }
        if ready[4] {
            let mut out = String::new();
            if let Some(o) = reviewer.as_mut().and_then(|r| r.0.stdout.take()) {
                let _ = o.take(8192).read_to_string(&mut out);
            }
            (reviewer, review, redraw) = (None, advice::from_line(&out), true);
        }
    }
}

fn pipe() -> io::Result<(File, File)> {
    let mut p = [0; 2];
    // SAFETY: two new descriptors, owned from here on.
    unsafe {
        if libc::pipe2(p.as_mut_ptr(), libc::O_CLOEXEC) < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok((File::from_raw_fd(p[0]), File::from_raw_fd(p[1])))
    }
}

fn main() {
    // SAFETY: plain system calls, before any thread or child exists.
    let sudo_pid = unsafe {
        if libc::geteuid() != 0 {
            eprintln!("better-sudo-confirm: called by PAM only");
            exit(2);
        }
        for (key, _) in std::env::vars_os() {
            std::env::remove_var(key);
        }
        std::env::set_var("PATH", "/usr/sbin:/usr/bin:/sbin:/bin");
        libc::umask(0o077);
        libc::getppid()
    };
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.iter().map(String::as_str).collect::<Vec<_>>()[..] {
        [] => {}
        ["--touch"] => exit(touch::run()),
        ["--review", uid] => exit(i32::from(uid.parse().ok().and_then(review::run).is_none())),
        _ => exit(2),
    }
    // Real and saved uid must be root too, or the user could send signals; an own session keeps Ctrl-C of the
    // terminal away (it still ends sudo, which we notice).
    // SAFETY: plain system calls.
    unsafe {
        if libc::setresgid(0, 0, 0) != 0 || libc::setresuid(0, 0, 0) != 0 {
            exit(2);
        }
        libc::setsid();
    }
    let _ = std::fs::write("/proc/self/oom_score_adj", "-1000");
    let (Ok((mut vt_read, mut vt_write)), Ok((alive_read, alive_write))) = (pipe(), pipe()) else { exit(2) };

    let Ok(lock_file) = proof::lock_file() else { exit(2) };

    // Worker and guard: whichever survives a crash of the other gives the session back.
    // SAFETY: no threads yet.
    match unsafe { libc::fork() } {
        -1 => exit(2),
        0 => {
            drop((vt_read, alive_write));
            let back = vt::active();
            let result = confirm(sudo_pid, alive_read.as_raw_fd(), &lock_file, &mut vt_write);
            if poll(&[Some(alive_read.as_raw_fd())], Duration::ZERO)[0] {
                if let Ok(vt) = back {
                    vt::restore(vt);
                    let _ = lock_file.set_modified(std::time::SystemTime::now());
                }
            }
            match result {
                Ok(true) => {
                    log(&format!("approved (request {sudo_pid})"));
                    exit(0)
                }
                Ok(false) => log(&format!("refused (request {sudo_pid})")),
                Err(e) => log(&format!("refused: {e} (request {sudo_pid})")),
            }
            exit(1)
        }
        worker => {
            drop((vt_write, alive_read));
            let mut status = 0;
            // SAFETY: waits for our own child.
            let done = loop {
                let r = unsafe { libc::waitpid(worker, &mut status, 0) };
                if r != -1 || io::Error::last_os_error().kind() != io::ErrorKind::Interrupted {
                    break r;
                }
            };
            let mut vt = [0; 2];
            if vt_read.read_exact(&mut vt).is_ok() {
                let vt = u16::from_le_bytes(vt);
                vt::restore(vt);
                let _ = lock_file.set_modified(std::time::SystemTime::now());
                log(if vt::active().is_ok_and(|now| now == vt) { "session back" } else { "session NOT back" });
            }
            drop(alive_write);
            let ok = done == worker && libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0;
            if libc::WIFSIGNALED(status) {
                log(&format!("refused: the screen process was killed (request {sudo_pid})"));
            }
            exit(i32::from(!ok))
        }
    }
}
