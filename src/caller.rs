//! Reads the request from the kernel: who called, and what the caller's rights allow on the files involved.
use hardware_sudo::record::Parent;
use hardware_sudo::request::{Facts, Parsed, program_candidates};
use std::ffi::{CString, OsStr};
use std::fs;
use std::io::{self, Read, Write};
use std::os::fd::FromRawFd;
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

const SUDO: &[&str] = &["/usr/lib/cargo/bin/sudo"];
const SECURE_PATH: &str = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:/snap/bin";

pub struct Caller {
    pub uid: u32,
    pub argv: Vec<Vec<u8>>,
    pub cwd: PathBuf,
    pub chain: String,
    pub parents: Vec<Parent>,
}

fn status(pid: i32, key: &str) -> Option<String> {
    let s = fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
    s.lines().find_map(|l| l.strip_prefix(key)).map(|v| v.trim().to_string())
}

fn arguments(pid: i32) -> io::Result<Vec<Vec<u8>>> {
    let mut argv: Vec<Vec<u8>> = fs::read(format!("/proc/{pid}/cmdline"))?.split(|b| *b == 0).map(<[u8]>::to_vec).collect();
    argv.pop(); // every argument ends with a NUL
    Ok(argv)
}

impl Caller {
    pub fn read(sudo: i32) -> io::Result<Caller> {
        let exe = fs::read_link(format!("/proc/{sudo}/exe"))?;
        if !SUDO.iter().any(|s| exe == Path::new(s)) {
            return Err(io::Error::other(format!("called by {}, not by sudo", exe.display())));
        }
        let argv = arguments(sudo)?;
        if argv.is_empty() {
            return Err(io::Error::other("no arguments"));
        }
        let uid = status(sudo, "Uid:").and_then(|v| v.split_whitespace().next()?.parse().ok()).ok_or_else(|| io::Error::other("no uid"))?;
        let (mut chain, mut parents) = (vec![], vec![]);
        let mut pid = sudo;
        while let Some(parent) = status(pid, "PPid:").and_then(|v| v.parse::<i32>().ok()).filter(|p| *p > 1 && parents.len() < 16) {
            // The screen has room for the nearest ones; the log gets them all.
            if chain.len() < 6 {
                chain.push(status(parent, "Name:").unwrap_or_default());
            }
            let exe = fs::read_link(format!("/proc/{parent}/exe")).map(|p| p.into_os_string().into_vec()).unwrap_or_default();
            parents.push(Parent { pid: parent, exe, cmdline: arguments(parent).unwrap_or_default() });
            pid = parent;
        }
        Ok(Caller { uid, argv, cwd: fs::read_link(format!("/proc/{sudo}/cwd"))?, chain: chain.join(" < "), parents })
    }
}

/// Runs `work` in a child with the user's own rights and returns what it wrote.
fn as_user(uid: u32, work: impl FnOnce() -> Vec<u8>) -> Vec<u8> {
    let mut pipe = [0; 2];
    // SAFETY: single-threaded here, so the child may use the allocator; ids are dropped before any file access.
    unsafe {
        let pw = libc::getpwuid(uid);
        if pw.is_null() || libc::pipe2(pipe.as_mut_ptr(), libc::O_CLOEXEC) < 0 {
            return vec![];
        }
        let child = libc::fork();
        if child == 0 {
            if libc::initgroups((*pw).pw_name, (*pw).pw_gid) == 0 && libc::setgid((*pw).pw_gid) == 0 && libc::setuid(uid) == 0 {
                libc::alarm(2); // a hanging file system must not hang the request
                let out = std::panic::catch_unwind(std::panic::AssertUnwindSafe(work)).unwrap_or_default();
                let _ = fs::File::from_raw_fd(pipe[1]).write_all(&out);
            }
            libc::_exit(0);
        }
        libc::close(pipe[1]);
        let mut out = vec![];
        let _ = fs::File::from_raw_fd(pipe[0]).read_to_end(&mut out);
        if child > 0 {
            libc::waitpid(child, std::ptr::null_mut(), 0);
        }
        out
    }
}

/// Whether this process could edit or replace the file: it, or a directory on the way, is its own or writable.
fn changeable(path: &Path, uid: u32) -> bool {
    let writable = |p: &Path| {
        let Ok(m) = fs::symlink_metadata(p) else { return false };
        if m.is_symlink() {
            return m.uid() == uid;
        }
        // SAFETY: a valid C string.
        let w = CString::new(p.as_os_str().as_bytes()).is_ok_and(|c| unsafe { libc::access(c.as_ptr(), libc::W_OK) } == 0);
        // Others' files in a sticky directory such as /tmp cannot be replaced.
        let sticky = m.is_dir() && m.permissions().mode() & 0o1000 != 0 && m.uid() != uid;
        m.uid() == uid || (w && !sticky)
    };
    let real = fs::canonicalize(path).unwrap_or_default();
    path.ancestors().chain(real.ancestors()).filter(|p| !p.as_os_str().is_empty()).any(writable)
}

pub fn facts(caller: &Caller, parsed: &Parsed) -> Facts {
    let uid = caller.uid;
    let cwd = parsed.chdir.as_ref().map_or(caller.cwd.clone(), |d| caller.cwd.join(d));
    let program = parsed.command.first().filter(|_| parsed.action == hardware_sudo::request::Action::Run).and_then(|c| {
        program_candidates(c, &cwd, SECURE_PATH).into_iter().find(|p| fs::metadata(p).is_ok_and(|m| m.is_file()))
    });
    let mut paths: Vec<PathBuf> = vec![program.clone().unwrap_or_default(), cwd.clone()];
    paths.extend(parsed.command.iter().skip(1).take(200).map(|a| cwd.join(OsStr::from_bytes(a))));
    let flags = as_user(uid, || {
        paths
            .iter()
            .enumerate()
            .map(|(i, p)| u8::from(!p.as_os_str().is_empty() && (i < 2 || fs::metadata(p).is_ok_and(|m| m.is_file())) && changeable(p, uid)))
            .collect()
    });
    let flag = |i: usize| flags.get(i) == Some(&1);
    Facts {
        program: program.map(|p| (p, flag(0))),
        cwd_changeable: flag(1),
        changeable_args: paths.iter().enumerate().skip(2).filter(|(i, _)| flag(*i)).map(|(_, p)| p.clone()).collect(),
    }
}

/// The start of a script, read with the user's rights: a file only root can read is never sent anywhere.
pub fn read_script(uid: u32, path: &Path) -> Option<String> {
    let bytes = as_user(uid, || {
        let mut out = vec![];
        if let Ok(f) = fs::OpenOptions::new().read(true).custom_flags(libc::O_NONBLOCK).open(path) {
            if f.metadata().is_ok_and(|m| m.is_file()) {
                let _ = f.take(8192).read_to_end(&mut out);
            }
        }
        out
    });
    String::from_utf8(bytes).ok().filter(|s| !s.is_empty() && !s.contains('\0'))
}

pub fn lossy(args: &[Vec<u8>]) -> Vec<String> {
    args.iter().map(|a| std::ffi::OsString::from_vec(a.clone()).to_string_lossy().into_owned()).collect()
}
