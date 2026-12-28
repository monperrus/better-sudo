//! What the log keeps of a request, whatever becomes of it: the exact argv, the directory, the target and who asked.
//! Bytes are escaped as in a Rust or Python byte string, so a record reads back exactly and cannot forge a log line.

/// Bytes of record per log line. sudo-rs splits its own lines at about the same length.
const PART: usize = 900;
/// A parent's command line is context, and can be as long as its owner likes. The argv of sudo itself is never cut.
const PARENT: usize = 600;

pub struct Parent {
    pub pid: i32,
    /// Set by the kernel; empty if unreadable. The command line below is whatever the process says it is.
    pub exe: Vec<u8>,
    pub cmdline: Vec<Vec<u8>>,
}

fn quote(bytes: &[u8]) -> String {
    format!("\"{}\"", bytes.escape_ascii())
}

fn list(args: &[Vec<u8>]) -> String {
    format!("[{}]", args.iter().map(|a| quote(a)).collect::<Vec<_>>().join(", "))
}

/// The log lines of one request. `id` is the pid of sudo; the verdict carries it too.
pub fn lines(id: i32, uid: u32, user: &str, cwd: &[u8], argv: &[Vec<u8>], parents: &[Parent]) -> Vec<String> {
    let mut records = vec![format!("uid={uid} user={} cwd={} argv={}", quote(user.as_bytes()), quote(cwd), list(argv))];
    for p in parents {
        let mut cmdline = list(&p.cmdline);
        if cmdline.len() > PARENT {
            cmdline.truncate(PARENT); // ASCII only, so any index is a character boundary
            cmdline.push_str(" [cut]");
        }
        records.push(format!("parent={} exe={} cmdline={cmdline}", p.pid, quote(&p.exe)));
    }
    let mut out = vec![];
    for record in records {
        let parts: Vec<&[u8]> = record.as_bytes().chunks(PART).collect();
        for (i, part) in parts.iter().enumerate() {
            let count = if parts.len() > 1 { format!(" ({}/{})", i + 1, parts.len()) } else { String::new() };
            out.push(format!("request {id}{count}: {}", String::from_utf8_lossy(part)));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn argv(a: &[&[u8]]) -> Vec<Vec<u8>> {
        a.iter().map(|x| x.to_vec()).collect()
    }

    #[test]
    fn one_line_per_record() {
        let parent = Parent { pid: 7, exe: b"/usr/bin/dash".to_vec(), cmdline: argv(&[b"sh", b"-c", b"sudo id"]) };
        assert_eq!(
            lines(9, 1001, "root", b"/home/m", &argv(&[b"sudo", b"-n", b"id"]), &[parent]),
            [
                r#"request 9: uid=1001 user="root" cwd="/home/m" argv=["sudo", "-n", "id"]"#,
                r#"request 9: parent=7 exe="/usr/bin/dash" cmdline=["sh", "-c", "sudo id"]"#,
            ]
        );
    }

    #[test]
    fn nothing_can_forge_a_line_or_an_argument() {
        let l = lines(9, 0, "root", b"/a\nb", &argv(&[b"x\nrequest 9: approved", b"a\", \"b", b"\\n", b"\xff\x1b", b""]), &[]);
        assert_eq!(l, [r#"request 9: uid=0 user="root" cwd="/a\nb" argv=["x\nrequest 9: approved", "a\", \"b", "\\n", "\xff\x1b", ""]"#]);
    }

    #[test]
    fn a_long_argv_is_split_and_whole() {
        let arg: Vec<u8> = (0..100_000u32).map(|i| b'a' + (i % 26) as u8).collect();
        let l = lines(9, 0, "root", b"/", &argv(&[&arg]), &[]);
        assert!(l.iter().all(|x| x.len() < PART + 40));
        assert!(l[0].starts_with(&format!("request 9 (1/{}): ", l.len())));
        let whole: String = l.iter().map(|x| x.split_once(": ").unwrap().1).collect();
        assert!(whole.contains(std::str::from_utf8(&arg).unwrap()));
    }

    #[test]
    fn a_long_parent_is_cut_and_says_so() {
        let parent = Parent { pid: 7, exe: vec![], cmdline: vec![vec![0xff; 5000]] };
        let l = lines(9, 0, "root", b"/", &[], &[parent]);
        assert_eq!(l.len(), 2);
        assert!(l[1].ends_with(" [cut]"));
    }
}
