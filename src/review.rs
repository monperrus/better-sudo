//! `--review UID`: gets the LLM's advice. Reads the payload on stdin, prints the checked reply as JSON, or nothing.
//! The user's side gives the token only. The request itself runs as a throwaway system user on root-owned code.
use hardware_sudo::advice;
use hardware_sudo::view::Review;
use std::fs;
use std::io::{Read, Write};
use std::os::unix::net::UnixListener;
use std::process::{Command, Stdio};

pub const COMPLETIONS: &str = "/usr/local/lib/better-sudo/completions/review.py";
const MODEL: &str = "claude-haiku-4.5";
const RUN_DIR: &str = "/run/better-sudo";

fn output(cmd: &mut Command, input: &[u8]) -> Option<Vec<u8>> {
    let mut child = cmd.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::null()).spawn().ok()?;
    child.stdin.take()?.write_all(input).ok()?;
    let mut out = vec![];
    child.stdout.take()?.take(256 * 1024).read_to_end(&mut out).ok()?;
    child.wait().ok()?.success().then_some(out)
}

fn service() -> Command {
    let mut c = Command::new("/usr/bin/systemd-run");
    c.args(["--pipe", "--wait", "--collect", "--quiet", "--expand-environment=no", "-p", "RuntimeMaxSec=10"]);
    c
}

fn token(uid: u32) -> Option<String> {
    // SAFETY: the result is copied before any other call.
    let home = unsafe {
        let pw = libc::getpwuid(uid);
        if pw.is_null() {
            return None;
        }
        std::ffi::CStr::from_ptr((*pw).pw_dir).to_str().ok()?.to_string()
    };
    let run = format!("/run/user/{uid}");
    let out = output(
        service()
            .arg(format!("--uid={uid}"))
            .arg(format!("--setenv=HOME={home}"))
            .arg(format!("--setenv=XDG_RUNTIME_DIR={run}"))
            .arg(format!("--setenv=DBUS_SESSION_BUS_ADDRESS=unix:path={run}/bus"))
            .arg(format!("{home}/.local/bin/inference-db"))
            .args(["resolve", "anthropic-oauth", "--path", "/messages", "--model", ""]),
        b"",
    )?;
    advice::bearer(&String::from_utf8(out).ok()?)
}

/// Removes the sockets of reviews that were killed, and the TPM files of requests that ended early. Called with the lock
/// held, when no review runs.
pub fn clean() {
    for entry in fs::read_dir(RUN_DIR).into_iter().flatten().flatten() {
        let name = entry.file_name();
        if ["token-", "proof-"].iter().any(|p| name.to_string_lossy().starts_with(p)) {
            let _ = fs::remove_file(entry.path());
        }
    }
}

pub fn run(uid: u32) -> Option<()> {
    if !fs::exists(COMPLETIONS).unwrap_or(false) {
        return None;
    }
    let mut payload = vec![];
    std::io::stdin().read_to_end(&mut payload).ok()?;
    let token = token(uid)?;
    let socket = format!("{RUN_DIR}/token-{}.sock", std::process::id());
    let _ = fs::remove_file(&socket);
    let listener = UnixListener::bind(&socket).ok()?;
    std::thread::spawn(move || {
        if let Ok((mut s, _)) = listener.accept() {
            let _ = s.write_all(token.as_bytes());
        }
    });
    let mut cmd = service();
    for p in [
        "DynamicUser=yes", "ProtectHome=yes", "ProtectSystem=strict", "PrivateTmp=yes", "PrivateDevices=yes",
        "NoNewPrivileges=yes", "CapabilityBoundingSet=", "ProtectProc=invisible", "ProtectKernelTunables=yes",
        "RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX", "MemoryMax=512M", "Environment=PYTHONDONTWRITEBYTECODE=1",
    ] {
        cmd.args(["-p", p]);
    }
    let out = output(cmd.arg("-p").arg(format!("LoadCredential=oauth:{socket}")).args(["/usr/bin/python3", COMPLETIONS, "--model", MODEL]), &payload);
    let _ = fs::remove_file(&socket);
    let v: serde_json::Value = serde_json::from_slice(&out?).ok()?;
    let mut review = advice::parse_reply(v["choices"][0]["message"]["content"].as_str()?);
    if let Review::Done { source, .. } = &mut review {
        *source = advice::source(&v);
    }
    println!("{}", advice::to_line(&review)?);
    Some(())
}
