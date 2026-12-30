//! Called by pam_exec in place of pam_u2f: shows the sudo request on a screen of its own, then has the YubiKey sign it.
//! Exit 0 approves. Everything else, a crash included, refuses.
//! With `--approve UID:NAME...` it is instead a root service on a unix socket: another daemon (pigeond, unambientd)
//! sends a request, the same trusted screen shows it, and a touch approves it. The asker is the socket peer's uid, which
//! must be on the allowlist; the payload cannot claim to be someone else.
mod caller;
mod review;
mod screen;
mod touch;
mod vt;

use hardware_sudo::view::{self, Content, Review};
use hardware_sudo::{advice, approve, proof, record, request, signed};
use std::fs::{File, Permissions, TryLockError};
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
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
/// Where the approval service listens. The uid check (SO_PEERCRED) is the real gate; `/run` only has to be traversable.
const APPROVE_SOCK: &str = "/run/better-sudo-approve.sock";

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
    let (uid, user, cwd, argv, chain) = (c.uid, parsed.user.clone(), c.cwd.clone(), c.argv.clone(), c.chain.clone());
    sign_thread(move || {
        let cwd = std::os::unix::ffi::OsStrExt::as_bytes(cwd.as_os_str()).to_vec();
        (uid, user, cwd, argv, chain)
    })
}

/// The same, for an approval asked over the socket: the asker's uid and name, and the approval laid out as its argv.
fn prepare_approval(uid: u32, name: &str, approval: &approve::Approval) -> Proofs {
    let (user, argv) = (name.to_string(), approve::argv(approval));
    sign_thread(move || (uid, user, Vec::new(), argv, String::new()))
}

/// Spawns the signing thread. `what` yields (uid, user, cwd, argv, caller) for `signed::Asked`; the time is set in `proof`.
fn sign_thread(what: impl FnOnce() -> (u32, String, Vec<u8>, Vec<Vec<u8>>, String) + Send + 'static) -> Proofs {
    let ((request_to, request), (certificate_to, certificate)) = (mpsc::channel(), mpsc::channel());
    std::thread::spawn(move || {
        let (uid, user, cwd, argv, caller) = what();
        let made = std::fs::read_to_string("/proc/sys/kernel/hostname").and_then(|host| {
            proof::request(&signed::Asked { host: host.trim(), time: 0, uid, user: &user, cwd: &cwd, argv: &argv, caller: &caller })
        });
        let request = made.as_ref().ok().cloned();
        let _ = request_to.send(made);
        let _ = certificate_to.send(request.and_then(|r| proof::certificate(&r)));
    });
    (request, certificate)
}

/// One request at a time; the others wait here, with nothing on the screen. The lock belongs to the open file, which
/// the guard shares: it lasts until the session is back. The file's date is when that was. `gone_fds`: readable means
/// the asker left (sudo's pidfd, or the client socket).
fn lock(file: &File, gone_fds: &[RawFd], guard: RawFd) -> io::Result<()> {
    let mut fds: Vec<Option<RawFd>> = gone_fds.iter().map(|f| Some(*f)).collect();
    fds.push(Some(guard));
    let gone = |wait| poll(&fds, wait).contains(&true);
    loop {
        match file.try_lock() {
            Ok(()) => {
                let rested = file.metadata()?.modified()?.elapsed().unwrap_or(SESSION_REST);
                if gone(SESSION_REST.saturating_sub(rested)) {
                    return Err(io::Error::other("asker went away while waiting"));
                }
                return Ok(());
            }
            Err(TryLockError::Error(e)) => return Err(e),
            Err(TryLockError::WouldBlock) => {
                if gone(Duration::from_millis(100)) {
                    return Err(io::Error::other("asker went away while waiting"));
                }
            }
        }
    }
}

/// What goes on the trusted screen, paged to the grid. A sudo command and a socket approval lay out differently but are
/// shown by the same loop; only the sudo one carries an LLM review box.
trait Panel {
    fn pages(&self, cols: usize, rows: usize) -> usize;
    fn screen(&self, review: &Review, footer: &str, page: usize, cols: usize, rows: usize) -> Vec<view::Row>;
}

struct SudoPanel {
    content: Content,
}
impl Panel for SudoPanel {
    fn pages(&self, cols: usize, rows: usize) -> usize {
        view::pages(&self.content, cols, rows)
    }
    fn screen(&self, review: &Review, footer: &str, page: usize, cols: usize, rows: usize) -> Vec<view::Row> {
        view::screen(&self.content, review, footer, page, cols, rows)
    }
}

struct ApprovalPanel {
    asker: String,
    approval: approve::Approval,
}
impl Panel for ApprovalPanel {
    fn pages(&self, cols: usize, rows: usize) -> usize {
        approve::pages(&self.asker, &self.approval, cols, rows)
    }
    fn screen(&self, _review: &Review, footer: &str, page: usize, cols: usize, rows: usize) -> Vec<view::Row> {
        approve::screen(&self.asker, &self.approval, footer, page, cols, rows)
    }
}

/// How a request ended on the screen. A refusal (an Esc, no valid touch, a lost screen, the asker gone, any io error) is
/// an `Err`, which the caller logs with its reason. A timeout is its own answer: it decides nothing, so a client that can
/// wait (pigeond) may ask again later, rather than take it for a refusal.
enum Verdict {
    Approved,
    TimedOut,
}

/// Shows the panel on a screen of its own and waits for the key. `reviewer`: the LLM review child, or `None` when there
/// is none (socket approvals never review). `gone`: readable descriptors that mean the asker left. `tag`: names the
/// request in the log.
#[allow(clippy::too_many_arguments)]
fn present(
    panel: &dyn Panel,
    mut reviewer: Option<KillOnDrop>,
    proofs: Proofs,
    gone: &[RawFd],
    tell_vt: &mut File,
    start: Instant,
    waited: u128,
    tag: &str,
) -> io::Result<Verdict> {
    let (to_sign, certificate) = proofs;
    let mut review = if reviewer.is_some() { Review::Pending } else { Review::None };
    let review_end = Instant::now() + REVIEW_TIMEOUT;

    // The guard needs the console to go back to before this process can break anything.
    tell_vt.write_all(&vt::active()?.to_le_bytes())?;
    let mut console = vt::Console::take()?;
    let mut screen = screen::Screen::take()?;
    let (cols, rows) = screen.grid();
    let total = panel.pages(cols, rows);

    let (mut page, mut last_seen) = (0, total == 1);
    let mut toucher: Option<KillOnDrop> = None;
    let mut signing = serde_json::Value::Null;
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
            screen.draw(&panel.screen(&review, footer, page, cols, rows))?;
            redraw = false;
            if !reported {
                reported = true;
                // For the log only: a driver that reports odd values must not lock everybody out of the screen.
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
            return Ok(Verdict::TimedOut);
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
        let mut fds: Vec<Option<RawFd>> = gone.iter().map(|f| Some(*f)).collect();
        let gone_n = fds.len();
        fds.push(touch_fd.as_ref().map(AsRawFd::as_raw_fd));
        fds.push(Some(console.fd()));
        fds.push(reviewer_fd);
        let ready = poll(&fds, until.saturating_duration_since(now) + Duration::from_millis(1));
        if ready[..gone_n].contains(&true) {
            return Err(io::Error::other("the asker went away"));
        }
        let (touch_ready, console_ready, reviewer_ready) = (ready[gone_n], ready[gone_n + 1], ready[gone_n + 2]);
        // Keys before the touch: an Esc pressed first wins.
        if console_ready {
            let keys = console.keys();
            match keys.as_slice() {
                [0x1b] | [3] => return Err(io::Error::other("refused with the keyboard")),
                b"\x1b[6~" | b"\x1b[B" | b" " => page = (page + 1).min(total - 1),
                b"\x1b[5~" | b"\x1b[A" => page = page.saturating_sub(1),
                _ => continue,
            }
            if page == total - 1 && !last_seen {
                (last_seen, arm_at) = (true, Instant::now() + SETTLE);
            }
            (redraw, deadline) = (true, Instant::now() + TIMEOUT);
            continue;
        }
        if touch_ready {
            let touch = toucher.as_mut().and_then(|t| {
                t.0.wait().ok().filter(|s| s.success())?;
                let mut out = String::new();
                t.0.stdout.take()?.take(8192).read_to_string(&mut out).ok()?;
                serde_json::from_str(&out).ok()
            });
            if let Some(touch) = touch.filter(|_| console.is_ours() && screen.is_master()) {
                let n = &signing["seq"];
                match proof::keep(&signing, &touch, certificate.recv().ok().flatten().as_ref()) {
                    Ok(()) => log(&format!("record {n} signed and counted ({tag})")),
                    Err(e) => log(&format!("record {n} is {e} ({tag})")),
                }
                return Ok(Verdict::Approved);
            }
            screen.draw(&panel.screen(&review, "REFUSED: no valid touch. Is the key plugged in?", page, cols, rows))?;
            std::thread::sleep(Duration::from_millis(1500));
            return Err(io::Error::other("no valid touch"));
        }
        if reviewer_ready {
            let mut out = String::new();
            if let Some(o) = reviewer.as_mut().and_then(|r| r.0.stdout.take()) {
                let _ = o.take(8192).read_to_string(&mut out);
            }
            (reviewer, review, redraw) = (None, advice::from_line(&out), true);
        }
    }
}

/// `Ok(true)` if a sudo request (read from its `/proc` entry) was approved by a touch of this screen.
fn confirm(sudo_pid: i32, guard: RawFd, lock_file: &File, tell_vt: &mut File) -> io::Result<Verdict> {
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
    lock(lock_file, &[sudo.as_raw_fd()], guard)?;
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
    let reviewer = start_review(&caller, &parsed, &facts, &content.warnings);
    let proofs = prepare(&caller, &parsed);
    let panel = SudoPanel { content };
    present(&panel, reviewer, proofs, &[sudo.as_raw_fd(), guard], tell_vt, start, waited, &format!("request {sudo_pid}"))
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

/// Runs `body` in a child that takes the screen, with a guard that gives the session back if the child crashes: whichever
/// of the two survives restores the console. Returns whether the request was approved. `tag` names it in the log.
fn guarded(lock_file: &File, tag: &str, body: impl FnOnce(RawFd, &mut File) -> io::Result<Verdict>) -> io::Result<i32> {
    let (mut vt_read, mut vt_write) = pipe()?;
    let (alive_read, alive_write) = pipe()?;
    // SAFETY: no threads yet in this process; the child starts them only after the fork.
    match unsafe { libc::fork() } {
        -1 => Err(io::Error::last_os_error()),
        0 => {
            drop((vt_read, alive_write));
            let back = vt::active();
            let result = body(alive_read.as_raw_fd(), &mut vt_write);
            if poll(&[Some(alive_read.as_raw_fd())], Duration::ZERO)[0] {
                if let Ok(vt) = back {
                    vt::restore(vt);
                    let _ = lock_file.set_modified(std::time::SystemTime::now());
                }
            }
            match result {
                Ok(Verdict::Approved) => {
                    log(&format!("approved ({tag})"));
                    exit(0)
                }
                Ok(Verdict::TimedOut) => {
                    log(&format!("timed out, nothing decided ({tag})"));
                    exit(3)
                }
                Err(e) => log(&format!("refused: {e} ({tag})")),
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
            // The service keeps the file open for its next request: without this, no sudo gets the screen until it stops.
            let _ = lock_file.unlock();
            // 0 approved, 3 timed out, anything else (a refusal, a crash, a kill) refuses.
            let code = if done == worker && libc::WIFEXITED(status) { libc::WEXITSTATUS(status) } else { 1 };
            if libc::WIFSIGNALED(status) {
                log(&format!("refused: the screen process was killed ({tag})"));
            }
            Ok(code)
        }
    }
}

/// The uid of the process at the other end of the socket, from the kernel, not the payload.
fn peer_uid(conn: &UnixStream) -> io::Result<u32> {
    let mut cred = libc::ucred { pid: 0, uid: 0, gid: 0 };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    // SAFETY: cred and len outlive the call; the fd is valid.
    let r = unsafe {
        libc::getsockopt(conn.as_raw_fd(), libc::SOL_SOCKET, libc::SO_PEERCRED, (&mut cred as *mut libc::ucred).cast(), &mut len)
    };
    if r != 0 { Err(io::Error::last_os_error()) } else { Ok(cred.uid) }
}

/// One length-prefixed frame: four bytes big-endian, then that many bytes. Over the limit is refused, not truncated.
fn read_frame(conn: &mut UnixStream) -> io::Result<Vec<u8>> {
    let mut len = [0u8; 4];
    conn.read_exact(&mut len)?;
    let n = u32::from_be_bytes(len) as usize;
    if n > approve::MAX_PAYLOAD {
        return Err(io::Error::other(format!("frame is {n} bytes, over the {} limit", approve::MAX_PAYLOAD)));
    }
    let mut buf = vec![0u8; n];
    conn.read_exact(&mut buf)?;
    Ok(buf)
}

/// Serves one accepted connection: checks the peer's uid, reads and parses the request, shows it, writes the verdict.
/// A stranger's uid is refused before the frame is read, so a well-behaved client treats a closed connection (a broken
/// pipe on its send, or an empty read) as a refusal, the same as the `refused` line.
fn handle_approval(lock_file: &File, allow: &[(u32, String)], mut conn: UnixStream) {
    let uid = match peer_uid(&conn) {
        Ok(u) => u,
        Err(e) => {
            log(&format!("approve: cannot read the peer's uid: {e}"));
            return;
        }
    };
    let Some(name) = allow.iter().find(|(u, _)| *u == uid).map(|(_, n)| n.clone()) else {
        log(&format!("approve: refused a request from uid {uid}: not on the allowlist"));
        let _ = conn.write_all(b"refused\n");
        return;
    };
    let approval = match read_frame(&mut conn).and_then(|p| approve::parse(&p).map_err(io::Error::other)) {
        Ok(a) => a,
        Err(e) => {
            log(&format!("approve: {name}: bad request: {e}"));
            let _ = conn.write_all(b"refused\n");
            return;
        }
    };
    log(&format!("approve: {name} (uid {uid}) asks: kind={:?}, title={:?}, {} bytes of text", approval.kind, approval.title, approval.text.len()));
    let tag = format!("approve from {name}");
    let fd = conn.as_raw_fd();
    let code = guarded(lock_file, &tag, |guard, vt| {
        let start = Instant::now();
        lock(lock_file, &[fd], guard)?;
        let waited = start.elapsed().as_millis();
        let proofs = prepare_approval(uid, &name, &approval);
        let panel = ApprovalPanel { asker: name.clone(), approval: approval.clone() };
        present(&panel, None, proofs, &[fd, guard], vt, start, waited, &tag)
    })
    .unwrap_or(1);
    // Three answers: approved, nothing decided (timed out, ask again later), or refused.
    let _ = conn.write_all(match code {
        0 => b"approved\n".as_slice(),
        3 => b"timeout\n".as_slice(),
        _ => b"refused\n".as_slice(),
    });
}

/// The approval service: binds the socket and shows one request at a time. Never returns but on a fatal error.
fn serve_approvals(lock_file: &File, allow: &[(u32, String)]) -> i32 {
    // Writing a verdict to a client that has died must not kill the service.
    // SAFETY: setting a signal disposition, before any thread.
    unsafe { libc::signal(libc::SIGPIPE, libc::SIG_IGN) };
    let _ = std::fs::remove_file(APPROVE_SOCK);
    let listener = match UnixListener::bind(APPROVE_SOCK) {
        Ok(l) => l,
        Err(e) => {
            log(&format!("approve: cannot bind {APPROVE_SOCK}: {e}"));
            return 2;
        }
    };
    if let Err(e) = std::fs::set_permissions(APPROVE_SOCK, Permissions::from_mode(0o666)) {
        log(&format!("approve: cannot set the socket mode: {e}"));
        return 2;
    }
    let who: Vec<String> = allow.iter().map(|(u, n)| format!("{n}={u}")).collect();
    log(&format!("approve: listening on {APPROVE_SOCK} for {}", who.join(", ")));
    for conn in listener.incoming() {
        match conn {
            Ok(conn) => handle_approval(lock_file, allow, conn),
            Err(e) => log(&format!("approve: accept failed: {e}")),
        }
    }
    0
}

/// `--approve UID:NAME...` into (uid, name) pairs; a bad item ends the process.
fn approve_allowlist(items: &[&str]) -> Vec<(u32, String)> {
    let mut allow = Vec::new();
    for item in items {
        match item.split_once(':') {
            Some((u, n)) if !n.is_empty() => match u.parse::<u32>() {
                Ok(uid) => allow.push((uid, n.to_string())),
                Err(_) => {
                    eprintln!("better-sudo-confirm --approve: not a uid: {item:?}");
                    exit(2);
                }
            },
            _ => {
                eprintln!("better-sudo-confirm --approve: want UID:NAME, got {item:?}");
                exit(2);
            }
        }
    }
    allow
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
    let argv: Vec<&str> = args.iter().map(String::as_str).collect();
    let mut approve_allow: Option<Vec<(u32, String)>> = None;
    match argv.as_slice() {
        [] => {}
        ["--touch"] => exit(touch::run()),
        ["--review", uid] => exit(i32::from(uid.parse().ok().and_then(review::run).is_none())),
        ["--approve", rest @ ..] => approve_allow = Some(approve_allowlist(rest)),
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
    let Ok(lock_file) = proof::lock_file() else { exit(2) };

    if let Some(allow) = approve_allow {
        exit(serve_approvals(&lock_file, &allow));
    }
    let tag = format!("request {sudo_pid}");
    match guarded(&lock_file, &tag, |guard, vt| confirm(sudo_pid, guard, &lock_file, vt)) {
        Ok(code) => exit(code),
        Err(_) => exit(2),
    }
}
