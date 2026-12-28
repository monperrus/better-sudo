//! `better-sudo-log`: checks and shows the signed log of approved sudo commands.
use hardware_sudo::proof;
use serde_json::Value;
use std::path::PathBuf;
use std::process::exit;
use std::{fs, io};

const HELP: &str = "\
better-sudo-log COMMAND: the signed log of approved sudo commands. Run as root.

  verify [--reference FILE]  silent and exit 0 if every record is there, unchanged, with its touch; else one line per
                             problem and exit 1. FILE: a copy of /var/lib/better-sudo/reference.json kept elsewhere
  show [-n N] [--json]       the last N records (default: all)
  init                       starts the log, adds newly enrolled keys to its reference, or starts it anew if the TPM works now
                             and did not before (install.sh calls it)
  end                        removes its counter from the TPM, and its key; the records stay (uninstall.sh calls it)

A record holds the exact command, the YubiKey's signature of it, and the TPM's certificate. The log is
/var/lib/better-sudo/log.jsonl, one JSON object per line. Exit 2: wrong usage, or it could not run.";

fn when(t: u64) -> String {
    let mut out = [0u8; 32];
    // SAFETY: `tm` is filled by localtime_r before use, and strftime writes at most the given length.
    let n = unsafe {
        let mut tm: libc::tm = std::mem::zeroed();
        libc::localtime_r(&(t as libc::time_t), &mut tm);
        libc::strftime(out.as_mut_ptr().cast(), out.len(), c"%Y-%m-%d %H:%M:%S".as_ptr(), &tm)
    };
    String::from_utf8_lossy(&out[..n]).into_owned()
}

fn show(args: &[&str]) -> io::Result<()> {
    let (mut n, mut json, mut i) = (usize::MAX, false, args.iter());
    while let Some(a) = i.next() {
        match *a {
            "--json" => json = true,
            "-n" => n = i.next().and_then(|v| v.parse().ok()).unwrap_or_else(|| usage()),
            _ => usage(),
        }
    }
    let log = fs::read_to_string(proof::LOG)?;
    let lines: Vec<&str> = log.lines().collect();
    for l in &lines[lines.len().saturating_sub(n)..] {
        let v: Value = serde_json::from_str(l).unwrap_or_default();
        let r = &v["request"];
        if json {
            println!("{l}");
        } else {
            let mark = if v["tpm"].is_null() { "  (uncertified)" } else { "" };
            println!("{}  {}  as {}  in {}  {}{mark}", r["seq"], when(r["time"].as_u64().unwrap_or(0)), r["user"].as_str().unwrap_or("?"), r["cwd"], r["argv"]);
        }
    }
    Ok(())
}

fn usage() -> ! {
    eprintln!("{HELP}");
    exit(2)
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    if matches!(args[..], ["-h" | "--help" | "help"]) {
        println!("{HELP}");
        return;
    }
    // SAFETY: plain system calls.
    unsafe {
        libc::umask(0o077);
        if libc::geteuid() != 0 {
            eprintln!("better-sudo-log: needs root");
            exit(2);
        }
        libc::signal(libc::SIGPIPE, libc::SIG_DFL); // `show | head`
    }
    let locked = || proof::lock_file().and_then(|f| f.lock().map(|()| f));
    let result = match args[..] {
        ["verify"] => locked().and_then(|_l| proof::verify(&PathBuf::from(proof::REFERENCE))),
        ["verify", "--reference", file] => locked().and_then(|_l| proof::verify(&PathBuf::from(file))),
        ["show", ref rest @ ..] => show(rest).map(|()| vec![]),
        ["init"] => locked().and_then(|_l| proof::init()).map(|w| {
            w.iter().for_each(|w| eprintln!("better-sudo-log: {w}"));
            vec![]
        }),
        ["end"] => locked().and_then(|_l| proof::end()).map(|k| {
            k.iter().for_each(|k| eprintln!("better-sudo-log: the records are kept in {k}"));
            vec![]
        }),
        _ => usage(),
    };
    match result {
        Ok(problems) => {
            problems.iter().for_each(|p| println!("{p}"));
            exit(i32::from(!problems.is_empty()))
        }
        Err(e) => {
            eprintln!("better-sudo-log: {e}");
            exit(2)
        }
    }
}
