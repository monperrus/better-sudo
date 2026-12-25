//! What sudo was asked to do: its argv as sudo-rs 0.2.13 parses it (`src/sudo/cli/mod.rs`), and rule-based warnings.
//! The argv is always shown verbatim; the parse only feeds the summary lines and the warnings.

use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    Run,
    Shell,
    Login,
    Edit,
    Validate,
    List,
    /// An option this parser does not know: the summary would be a guess.
    Unknown,
}

#[derive(Debug, Clone)]
pub struct Parsed {
    pub action: Action,
    pub user: String,
    pub group: Option<String>,
    pub chdir: Option<String>,
    /// `NAME=value` arguments and `--preserve-env=` lists.
    pub env: Vec<String>,
    pub command: Vec<Vec<u8>>,
}

fn is_env_assignment(arg: &[u8]) -> bool {
    std::str::from_utf8(arg).is_ok_and(|s| {
        s.split_once('=').is_some_and(|(name, _)| name.chars().all(|c| c.is_alphanumeric() || c == '_'))
    })
}

fn basename(path: &[u8]) -> &[u8] {
    path.rsplit(|b| *b == b'/').next().unwrap_or(path)
}

pub fn parse(argv: &[Vec<u8>]) -> Parsed {
    let mut p = Parsed {
        action: Action::Run,
        user: "root".into(),
        group: None,
        chdir: None,
        env: vec![],
        command: vec![],
    };
    let name = argv.first().map(|a| basename(a)).unwrap_or_default();
    let mut edit = name == b"sudoedit" || name == b"sudoedit-rs";
    let (mut shell, mut login, mut validate, mut list, mut unknown) = (false, false, false, false, false);
    let mut i = 1;
    while i < argv.len() {
        let arg = &argv[i];
        i += 1;
        if arg == b"--" {
            p.command = argv[i..].to_vec();
            break;
        }
        // (option, value) pairs of this argument; short flags may be combined.
        let mut found: Vec<(String, Option<String>)> = vec![];
        if let Some(long) = arg.strip_prefix(b"--") {
            let long = String::from_utf8_lossy(long).into_owned();
            let (key, mut value) = match long.split_once('=') {
                Some((k, v)) => (k.to_string(), Some(v.to_string())),
                None => (long, None),
            };
            if value.is_none() && ["chdir", "group", "host", "prompt", "other-user", "user"].contains(&key.as_str()) {
                value = argv.get(i).map(|v| String::from_utf8_lossy(v).into_owned());
                i += 1;
            }
            found.push((key, value));
        } else if arg.len() > 1 && arg[0] == b'-' {
            let shorts = String::from_utf8_lossy(&arg[1..]).into_owned();
            let mut chars = shorts.chars();
            while let Some(c) = chars.next() {
                let key = match c {
                    'D' => "chdir",
                    'g' => "group",
                    'h' => "host",
                    'p' => "prompt",
                    'U' => "other-user",
                    'u' => "user",
                    'A' | 'B' | 'b' | 'H' | 'k' | 'K' | 'n' | 'S' | 'E' => continue,
                    'e' => "edit",
                    'i' => "login",
                    's' => "shell",
                    'v' => "validate",
                    'l' => "list",
                    _ => "?",
                };
                if ["chdir", "group", "host", "prompt", "other-user", "user"].contains(&key) {
                    let rest = chars.as_str();
                    let value = if rest.is_empty() {
                        i += 1;
                        argv.get(i - 1).map(|v| String::from_utf8_lossy(v).into_owned())
                    } else {
                        Some(rest.to_string())
                    };
                    found.push((key.into(), value));
                    break;
                }
                found.push((key.into(), None));
            }
        } else if is_env_assignment(arg) {
            p.env.push(String::from_utf8_lossy(arg).into_owned());
            continue;
        } else {
            p.command = argv[i - 1..].to_vec();
            break;
        }
        for (key, value) in found {
            match (key.as_str(), value) {
                ("user", Some(v)) => p.user = v,
                ("group", Some(v)) => p.group = Some(v),
                ("chdir", Some(v)) => p.chdir = Some(v),
                ("preserve-env", Some(v)) => p.env.push(format!("keep {v}")),
                ("prompt" | "host" | "other-user", Some(_)) => {}
                ("edit", None) => edit = true,
                ("login", None) => login = true,
                ("shell", None) => shell = true,
                ("validate", None) => validate = true,
                ("list", None) => list = true,
                (
                    "askpass" | "bell" | "background" | "set-home" | "remove-timestamp" | "reset-timestamp"
                    | "non-interactive" | "stdin" | "preserve-env" | "help" | "version",
                    None,
                ) => {}
                _ => unknown = true,
            }
        }
    }
    // sudo-rs turns `sudo sudoedit FILE` into an edit.
    if !edit && p.command.first().is_some_and(|c| [&b"sudoedit"[..], b"sudoedit-rs"].contains(&basename(c))) {
        edit = true;
        p.command.remove(0);
    }
    p.action = match () {
        _ if unknown => Action::Unknown,
        _ if validate => Action::Validate,
        _ if list => Action::List,
        _ if edit => Action::Edit,
        _ if login => Action::Login,
        _ if shell => Action::Shell,
        _ => Action::Run,
    };
    p
}

/// What the file system says about the command, gathered with the calling user's rights.
#[derive(Debug, Default, Clone)]
pub struct Facts {
    /// The program sudo will find, and whether the caller could replace or edit it.
    pub program: Option<(PathBuf, bool)>,
    /// Arguments naming a regular file that the caller could replace or edit.
    pub changeable_args: Vec<PathBuf>,
    pub cwd_changeable: bool,
}

/// The program path, looked up as sudo does: `secure_path` for a bare name, else relative to the working directory.
pub fn program_candidates(program: &[u8], cwd: &Path, secure_path: &str) -> Vec<PathBuf> {
    use std::os::unix::ffi::OsStrExt;
    let name = Path::new(std::ffi::OsStr::from_bytes(program));
    if program.contains(&b'/') {
        vec![cwd.join(name)]
    } else {
        secure_path.split(':').filter(|d| !d.is_empty()).map(|d| Path::new(d).join(name)).collect()
    }
}

const SHELLS: &[&str] = &["sh", "bash", "dash", "zsh", "fish", "ksh", "su", "busybox"];
const INTERPRETERS: &[&str] = &["python", "perl", "ruby", "node", "php", "lua", "env", "xargs", "source"];
const BUILDERS: &[&str] = &["make", "ninja", "cmake", "npm", "npx", "pip", "pip3", "cargo", "docker", "ansible-playbook"];
/// Members can become root, or read and write the raw disks. The LLM rated `usermod -aG docker` low.
const ROOT_GROUPS: &[&str] = &["docker", "sudo", "root", "disk", "lxd", "libvirt", "shadow"];
const SENSITIVE: &[(&str, &str)] = &[
    ("/etc/pam.d", "login and sudo rules"),
    ("/etc/sudoers", "sudo rules"),
    ("/etc/shadow", "password file"),
    ("/etc/passwd", "user list"),
    ("/etc/u2f_mappings", "list of YubiKeys accepted by sudo"),
    ("better-sudo", "this trusted screen"),
    ("/etc/ld.so.preload", "code loaded into every program"),
    ("/etc/polkit-1", "pkexec rules"),
    ("/boot", "boot files"),
    ("/dev/sd", "raw disk"),
    ("/dev/nvme", "raw disk"),
    ("/dev/mmcblk", "raw disk"),
    ("/dev/vd", "raw disk"),
    ("/dev/mapper/", "raw disk"),
    ("/dev/dm-", "raw disk"),
];

fn matches_name(name: &str, list: &[&str]) -> bool {
    // python3.14, bash5 ...
    let stem = name.trim_end_matches(|c: char| c.is_ascii_digit() || c == '.' || c == '-');
    list.contains(&name) || list.contains(&stem)
}

pub fn warnings(argv: &[Vec<u8>], p: &Parsed, facts: &Facts) -> Vec<String> {
    let mut out: Vec<String> = vec![];
    let text = p.command.iter().map(|a| String::from_utf8_lossy(a).into_owned()).collect::<Vec<_>>();
    let program = text.first().map(|t| t.rsplit('/').next().unwrap_or(t).to_string()).unwrap_or_default();
    let shell = matches_name(&program, SHELLS);

    if p.action == Action::Unknown {
        out.push("sudo options not understood by this screen: read the arguments themselves".into());
    }
    let bare_shell = shell && !text[1..].iter().any(|a| !a.starts_with('-') || a.contains('c'));
    if (matches!(p.action, Action::Shell | Action::Login) && p.command.is_empty()) || bare_shell || program == "su" {
        out.push("opens a root shell: one touch approves everything typed there, and your other processes can type there too".into());
    }
    if let Some((path, true)) = &facts.program {
        out.push(format!("your own processes can change the program: {}", path.display()));
    }
    let runs_files = shell || matches_name(&program, INTERPRETERS) || matches!(p.action, Action::Shell | Action::Login);
    for path in &facts.changeable_args {
        out.push(if runs_files {
            format!("runs a script your own processes can still change after the touch: {}", path.display())
        } else {
            format!("uses a file your own processes can still change after the touch: {}", path.display())
        });
    }
    if matches_name(&program, BUILDERS) && facts.cwd_changeable {
        out.push(format!("{program} runs code from a directory your own processes can change"));
    }
    let joined = text.join(" ");
    let fetches = ["curl", "wget"].iter().any(|t| joined.contains(t));
    let piped = joined.split('|').skip(1).any(|part| {
        part.split_whitespace().find(|w| *w != "sudo").is_some_and(|w| {
            let w = w.rsplit('/').next().unwrap_or(w);
            matches_name(w, SHELLS) || matches_name(w, INTERPRETERS)
        })
    });
    if fetches && (piped || joined.contains("$(") || joined.contains("<(") || joined.contains('`')) {
        out.push("runs code downloaded from the network".into());
    }
    for (needle, what) in SENSITIVE {
        if joined.contains(needle) {
            out.push(format!("touches {needle}: {what}"));
        }
    }
    if program == "rm" && text[1..].iter().any(|a| a.starts_with("--r") || (a.starts_with('-') && !a.starts_with("--") && a.to_lowercase().contains('r'))) {
        out.push("deletes recursively".into());
    }
    if ["usermod", "gpasswd", "adduser", "addgroup"].contains(&program.as_str()) {
        let mut names = text[1..].iter().flat_map(|a| a.split([',', '=']));
        if let Some(group) = names.find(|g| ROOT_GROUPS.contains(g)) {
            out.push(format!("membership of group {group} gives root"));
        }
    }
    if !p.env.is_empty() {
        out.push(format!("sets or keeps environment variables: {}", p.env.join(", ")));
    }
    if argv.iter().flatten().any(|b| !(0x20..0x7f).contains(b)) {
        out.push("has control or non-ASCII characters, shown highlighted".into());
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn argv(args: &[&str]) -> Vec<Vec<u8>> {
        args.iter().map(|a| a.as_bytes().to_vec()).collect()
    }
    fn warn(args: &[&str], facts: Facts) -> String {
        let a = argv(args);
        warnings(&a, &parse(&a), &facts).join("\n")
    }

    #[test]
    fn option_forms() {
        for (args, action, user, command) in [
            (&["sudo", "ls", "-u", "x"][..], Action::Run, "root", &["ls", "-u", "x"][..]),
            (&["sudo", "-u", "bob", "id"], Action::Run, "bob", &["id"]),
            (&["sudo", "-nubob", "id"], Action::Run, "bob", &["id"]),
            (&["sudo", "--user=bob", "--", "-x"], Action::Run, "bob", &["-x"]),
            (&["sudo", "--user", "bob", "id"], Action::Run, "bob", &["id"]),
            (&["sudo", "-i"], Action::Login, "root", &[]),
            (&["sudo", "-s", "ls"], Action::Shell, "root", &["ls"]),
            (&["sudo", "-e", "/etc/hosts"], Action::Edit, "root", &["/etc/hosts"]),
            (&["/x/sudoedit", "/etc/hosts"], Action::Edit, "root", &["/etc/hosts"]),
            (&["sudo", "sudoedit", "/etc/hosts"], Action::Edit, "root", &["/etc/hosts"]),
            (&["sudo", "-v"], Action::Validate, "root", &[]),
            (&["sudo", "-l"], Action::List, "root", &[]),
            (&["sudo", "-Z", "id"], Action::Unknown, "root", &["id"]),
            (&["sudo", "--wat", "id"], Action::Unknown, "root", &["id"]),
            (&["sudo", "A=b", "id"], Action::Run, "root", &["id"]),
            (&["sudo", "-u"], Action::Unknown, "root", &[]),
            (&["sudo"], Action::Run, "root", &[]),
        ] {
            let p = parse(&argv(args));
            assert_eq!((p.action, p.user.as_str(), &p.command), (action, user, &argv(command)), "{args:?}");
        }
        assert_eq!(parse(&argv(&["sudo", "-D", "/tmp", "id"])).chdir.as_deref(), Some("/tmp"));
        assert_eq!(parse(&argv(&["sudo", "A=b", "id"])).env, ["A=b"]);
    }

    #[test]
    fn no_argv_is_not_a_panic() {
        assert!(warnings(&[], &parse(&[]), &Facts::default()).is_empty());
    }

    #[test]
    fn warns() {
        let none = Facts::default;
        for args in [&["sudo", "-i"][..], &["sudo", "bash"], &["sudo", "/bin/bash", "-l"], &["sudo", "su", "-"]] {
            assert!(warn(args, none()).contains("root shell"), "{args:?}");
        }
        for cmd in ["curl x | sh", "wget -O- x|sudo bash", "sh <(curl x)", "curl x | /usr/bin/python3"] {
            assert!(warn(&["sudo", "sh", "-c", cmd], none()).contains("downloaded"), "{cmd}");
        }
        assert!(warn(&["sudo", "tee", "/etc/pam.d/sudo"], none()).contains("/etc/pam.d"));
        assert!(warn(&["sudo", "dd", "of=/dev/nvme0n1"], none()).contains("raw disk"));
        assert!(warn(&["sudo", "rm", "-fr", "/x"], none()).contains("recursively"));
        assert!(warn(&["sudo", "ls", "a\u{202e}b"], none()).contains("non-ASCII"));
        assert!(warn(&["sudo", "A=b", "id"], none()).contains("A=b"));
        assert!(warn(&["sudo", "usermod", "-aG", "video,docker", "bob"], none()).contains("group docker gives root"));
        let script = Facts { changeable_args: vec!["/home/m/x.py".into()], ..none() };
        assert!(warn(&["sudo", "python3.14", "x.py"], script.clone()).contains("runs a script"));
        assert!(warn(&["sudo", "dpkg", "-i", "x.py"], script).contains("uses a file"));
        let make = Facts { cwd_changeable: true, ..none() };
        assert!(warn(&["sudo", "make", "install"], make).contains("runs code from"));
    }

    #[test]
    fn routine_commands_are_quiet() {
        for args in [&["sudo", "apt", "update"][..], &["sudo", "systemctl", "restart", "cups"], &["sudo", "true"], &["sudo", "rm", "/x"], &["sudo", "usermod", "-aG", "video", "bob"], &["sudo", "bash", "-c", "id"]] {
            assert_eq!(warn(args, Facts::default()), "", "{args:?}");
        }
    }

    #[test]
    fn program_lookup() {
        assert_eq!(program_candidates(b"ls", Path::new("/w"), "/a:/b"), [PathBuf::from("/a/ls"), "/b/ls".into()]);
        assert_eq!(program_candidates(b"./x", Path::new("/w"), "/a"), [PathBuf::from("/w/./x")]);
        assert_eq!(program_candidates(b"/x", Path::new("/w"), "/a"), [PathBuf::from("/x")]);
    }
}
