//! The signed log: what the YubiKey and the TPM sign, and how a log is checked. Pure: no key, TPM or file here.
//!
//! A line is one JSON object `{"request": {...}, "touch": {...}, "tpm": {...} or null}` in serde_json's own form (sorted
//! keys, no spaces), so that the bytes that were signed can be made again from it.
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

pub type Hash = [u8; 32];

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn unhex(s: &str) -> Option<Vec<u8>> {
    if !s.is_ascii() || s.len() % 2 != 0 {
        return None;
    }
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok()).collect()
}

const BASE64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

pub fn base64(bytes: &[u8]) -> String {
    let mut out = String::new();
    for c in bytes.chunks(3) {
        let v = u32::from(c[0]) << 16 | u32::from(*c.get(1).unwrap_or(&0)) << 8 | u32::from(*c.get(2).unwrap_or(&0));
        for i in 0..4 {
            out.push(if i <= c.len() { BASE64[(v >> (18 - 6 * i) & 63) as usize].into() } else { '=' });
        }
    }
    out
}

pub fn unbase64(s: &str) -> Option<Vec<u8>> {
    if s.len() % 4 != 0 {
        return None;
    }
    let body = s.trim_end_matches('=');
    let (mut out, mut acc, mut bits) = (vec![], 0u32, 0);
    for b in body.bytes() {
        acc = acc << 6 | BASE64.iter().position(|x| *x == b)? as u32;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    Some(out)
}

pub fn sha256(parts: &[&[u8]]) -> Hash {
    let mut h = Sha256::new();
    parts.iter().for_each(|p| h.update(p));
    h.finalize().into()
}

/// The `prev` of the first record.
pub fn start() -> Hash {
    sha256(&[b"hardware-sudo log v1\n"])
}

/// Where a new record goes: read from the last line of the log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tail {
    pub seq: u64,
    pub prev: Hash,
    /// The counter value of the last certified record.
    pub certified: Option<u64>,
}

impl Tail {
    pub fn empty() -> Tail {
        Tail { seq: 0, prev: start(), certified: None }
    }

    pub fn after(line: &str) -> Option<Tail> {
        let v: Value = serde_json::from_str(line).ok()?;
        let r = &v["request"];
        let certified = if v["tpm"].is_null() { r["certified"].as_u64() } else { Some(r["n"].as_u64()?) };
        Some(Tail { seq: r["seq"].as_u64()? + 1, prev: sha256(&[line.as_bytes()]), certified })
    }
}

pub struct Asked<'a> {
    pub host: &'a str,
    pub time: u64,
    pub uid: u32,
    pub user: &'a str,
    pub cwd: &'a [u8],
    pub argv: &'a [Vec<u8>],
    pub caller: &'a str,
}

/// Bytes are escaped as in a Rust or Python byte string: every argv reads back exactly.
fn text(bytes: &[u8]) -> String {
    bytes.escape_ascii().to_string()
}

/// `n`: the TPM counter now, or none if the TPM does not answer.
pub fn request(a: &Asked, tail: &Tail, n: Option<u64>, nonce: &Hash) -> Value {
    json!({
        "host": text(a.host.as_bytes()), "time": a.time, "uid": a.uid, "user": text(a.user.as_bytes()), "cwd": text(a.cwd),
        "argv": a.argv.iter().map(|x| text(x)).collect::<Vec<_>>(), "caller": text(a.caller.as_bytes()),
        "seq": tail.seq, "prev": hex(&tail.prev), "n": n, "certified": tail.certified, "nonce": hex(nonce),
    })
}

/// What the YubiKey signs, as the client data hash of a FIDO2 assertion.
pub fn challenge(request: &Value) -> Hash {
    sha256(&[b"hardware-sudo request v1\n", request.to_string().as_bytes()])
}

/// What the TPM certifies, with the counter: the same request. It can do so before the touch: a certificate of a request
/// that was refused is of no use, since a record needs the touch for that very request too.
pub fn sealed(request: &Value) -> Hash {
    sha256(&[b"hardware-sudo record v1\n", request.to_string().as_bytes()])
}

pub fn line(request: &Value, touch: &Value, tpm: Option<&Value>) -> String {
    json!({"request": request, "touch": touch, "tpm": tpm}).to_string()
}

/// The counter value in a `TPMS_ATTEST` of `TPM2_NV_Certify`, if it is about this index and this hash.
pub fn attested(attest: &[u8], index_name: &[u8], about: &Hash) -> Option<u64> {
    fn take<'a>(b: &mut &'a [u8], n: usize) -> Option<&'a [u8]> {
        let (head, rest) = b.split_at_checked(n)?;
        *b = rest;
        Some(head)
    }
    fn sized<'a>(b: &mut &'a [u8]) -> Option<&'a [u8]> {
        let n = take(b, 2)?;
        take(b, usize::from(u16::from_be_bytes([n[0], n[1]])))
    }
    let b = &mut &attest[..];
    // TPM_GENERATED_VALUE: a restricted key signs nothing from outside that starts so. Then TPM_ST_ATTEST_NV.
    if take(b, 6)? != [0xff, b'T', b'C', b'G', 0x80, 0x14] {
        return None;
    }
    sized(b)?; // the signer's name: the signature itself is checked against the pinned key
    if sized(b)? != about {
        return None;
    }
    take(b, 17 + 8)?; // clock, firmware
    let (name, offset, value) = (sized(b)?, take(b, 2)?, sized(b)?);
    (name == index_name && offset == [0, 0] && b.is_empty()).then(|| value.try_into().ok().map(u64::from_be_bytes))?
}

/// The two signature checks, done by programs outside.
pub trait Verifier {
    fn touch(&self, challenge: &Hash, touch: &Value) -> bool;
    /// The certificate's signature, and that it is about `about`: the counter value.
    fn counter(&self, about: &Hash, tpm: &Value) -> Option<u64>;
}

/// Every problem of a log, first one first. `first`: the counter value when the log was set up; `now`: the value a fresh
/// certificate gives, `None` if the TPM gives none.
pub fn problems(log: &str, first: Option<u64>, now: Option<u64>, v: &dyn Verifier) -> Vec<String> {
    let mut out = vec![];
    let (mut tail, mut next) = (Tail::empty(), first);
    if !log.is_empty() && !log.ends_with('\n') {
        out.push("the last line is cut".into());
    }
    for (i, l) in log.lines().enumerate() {
        let mut bad = |what: &str| out.push(format!("record {i}: {what}"));
        let Some((record, after)) = serde_json::from_str::<Value>(l).ok().zip(Tail::after(l)) else {
            bad("not a record");
            // Nothing after it can be tied to what was before.
            return out;
        };
        let r = &record["request"];
        if record.to_string() != l {
            bad("not in the form that was signed");
        }
        if r["seq"].as_u64() != Some(tail.seq) || r["prev"].as_str() != Some(&hex(&tail.prev)) {
            bad("does not follow the record before it: something was edited, removed, added or moved");
        }
        if r["certified"].as_u64() != tail.certified {
            bad("names another last certified record");
        }
        if !v.touch(&challenge(r), &record["touch"]) {
            bad("no valid touch for this command");
        }
        if record["tpm"].is_null() {
            bad("uncertified: the TPM did not answer");
        } else {
            let n = r["n"].as_u64();
            if n.is_none() || v.counter(&sealed(r), &record["tpm"]) != n {
                bad("no valid TPM certificate");
            }
            if n != next {
                bad(&format!("counter is {}, expected {}: records are missing", show(n), show(next)));
            }
            next = n.and_then(|n| n.checked_add(1));
        }
        tail = after;
    }
    // Equal to the last one: a crash before the increment. The next request makes it up.
    if first.is_none() {
        out.push("the log was set up without a TPM: a cut end cannot be seen".into());
    } else if now.is_none() {
        out.push("the TPM does not certify its counter: a cut end cannot be seen".into());
    } else if now != next && (tail.certified.is_none() || now != tail.certified) {
        out.push(format!("the TPM counter is {}, expected {}: records are missing at the end", show(now), show(next)));
    }
    out
}

fn show(n: Option<u64>) -> String {
    n.map_or("none".into(), |n| n.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Stands in for both keys: a "signature" is the hash itself.
    struct Fake;
    impl Verifier for Fake {
        fn touch(&self, c: &Hash, t: &Value) -> bool {
            t["sig"].as_str() == Some(&hex(c))
        }
        fn counter(&self, about: &Hash, t: &Value) -> Option<u64> {
            (t["sig"].as_str() == Some(&hex(about))).then(|| t["n"].as_u64())?
        }
    }

    fn add(log: &mut String, argv: &[&[u8]], n: Option<u64>) {
        let tail = log.lines().last().map_or(Tail::empty(), |l| Tail::after(l).unwrap());
        let argv: Vec<Vec<u8>> = argv.iter().map(|a| a.to_vec()).collect();
        let asked = Asked { host: "h", time: 1, uid: 1001, user: "root", cwd: b"/\xff", argv: &argv, caller: "sh < foot" };
        let r = request(&asked, &tail, n, &[7; 32]);
        let touch = json!({"sig": hex(&challenge(&r))});
        let tpm = n.map(|n| json!({"n": n, "sig": hex(&sealed(&r))}));
        log.push_str(&line(&r, &touch, tpm.as_ref()));
        log.push('\n');
    }

    fn good() -> String {
        let mut log = String::new();
        for n in 5..9 {
            add(&mut log, &[b"sudo", format!("cmd{n}").as_bytes()], Some(n));
        }
        log
    }

    fn check(log: &str, now: u64) -> Vec<String> {
        problems(log, Some(5), Some(now), &Fake)
    }

    #[test]
    fn a_good_log_has_no_problem() {
        assert_eq!(check(&good(), 9), [""; 0]);
        assert_eq!(check("", 5), [""; 0]);
        assert_eq!(check(&good(), 8), [""; 0], "a crash before the increment");
    }

    #[test]
    fn every_change_is_found() {
        let log = good();
        let l: Vec<&str> = log.lines().collect();
        let join = |x: &[&str]| x.iter().map(|s| format!("{s}\n")).collect::<String>();
        let edited = l[1].replace("cmd6", "cmdX");
        let spaced = l[1].replacen(':', ": ", 1);
        let moved = {
            let (mut a, b): (Value, Value) = (serde_json::from_str(l[3]).unwrap(), serde_json::from_str(l[2]).unwrap());
            a["touch"] = b["touch"].clone();
            a.to_string()
        };
        let cases: [(&str, String, u64); 10] = [
            ("edited", join(&[l[0], &edited, l[2], l[3]]), 9),
            ("edited at the end", join(&[l[0], l[1], l[2], &l[3].replace("cmd8", "cmdX")]), 9),
            ("another form", join(&[l[0], &spaced, l[2], l[3]]), 9),
            ("deleted", join(&[l[0], l[2], l[3]]), 9),
            ("deleted at the start", join(&[l[1], l[2], l[3]]), 9),
            ("reordered", join(&[l[0], l[2], l[1], l[3]]), 9),
            ("cut", join(&l[..3]), 9),
            ("all gone", String::new(), 9),
            ("half a line", log[..log.len() - 9].into(), 9),
            ("a touch from another record", join(&[l[0], l[1], l[2], &moved]), 9),
        ];
        for (name, log, now) in cases {
            assert!(!check(&log, now).is_empty(), "{name}");
        }
        assert!(!problems(&log, Some(5), None, &Fake).is_empty(), "no TPM");
        assert!(!problems(&log, Some(4), Some(9), &Fake).is_empty(), "another start");
    }

    #[test]
    fn without_the_tpm_a_record_says_so_and_the_next_one_goes_on() {
        let mut log = String::new();
        add(&mut log, &[b"a"], Some(5));
        add(&mut log, &[b"b"], None);
        add(&mut log, &[b"c"], None);
        add(&mut log, &[b"d"], Some(6));
        let p = check(&log, 7);
        assert_eq!(p.len(), 2, "{p:?}");
        assert!(p.iter().all(|x| x.contains("uncertified")));
        let cut: String = log.lines().enumerate().filter(|(i, _)| *i != 2).map(|(_, l)| format!("{l}\n")).collect();
        assert!(check(&cut, 7).iter().any(|x| x.contains("does not follow")), "an uncertified record is protected by the next");
    }

    #[test]
    fn any_argv_is_kept_whole() {
        let mut log = String::new();
        add(&mut log, &[b"x\n{\"request\"", b"\xff\x1b\\", b"", &vec![b'A'; 100_000]], Some(5));
        assert_eq!(log.lines().count(), 1);
        assert!(log.contains(&"A".repeat(100_000)) && log.contains(r"\\xff\\x1b\\\\"), "{}", &log[..200]);
        assert_eq!(check(&log, 6), [""; 0]);
    }

    #[test]
    fn encodings_match_known_values() {
        for (raw, b64) in [(&b""[..], ""), (b"f", "Zg=="), (b"fo", "Zm8="), (b"foo", "Zm9v"), (b"\xff\xfe\xfd\xfc", "//79/A==")] {
            assert_eq!(base64(raw), b64);
            assert_eq!(unbase64(b64).unwrap(), raw);
        }
        assert_eq!(unhex("00ff").unwrap(), [0, 255]);
        assert!(unhex("0g").is_none() && unhex("0").is_none() && unbase64("Zg=").is_none() && unbase64("Z*==").is_none());
        // sha256("abc"), FIPS 180-2
        assert_eq!(hex(&sha256(&[b"a", b"bc"])), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    }

    #[test]
    fn attestation_of_a_real_tpm_format() {
        // From tpm2_nvcertify against swtpm: qualification sha256("a"), counter 1.
        let a = unhex("ff54434780140022000b1f4d63187e68f9fe1cb7ebb6c310feaa1074883dbf852f0e093fcaf9d34353f50020ca978112ca1bbdcafac231b39a23dc4da786eff8147c4e72b9807785afee48bb00000000000004d4bd3923b51a4fbb0e0111de87772dbf0c400022000b4f3d7c1f0f19f19005540b58fe39aae6152c14c19f09a6d0f5b09ebe0e47a3ad000000080000000000000001").unwrap();
        let name = unhex("000b4f3d7c1f0f19f19005540b58fe39aae6152c14c19f09a6d0f5b09ebe0e47a3ad").unwrap();
        let about = sha256(&[b"a"]);
        assert_eq!(attested(&a, &name, &about), Some(1));
        assert_eq!(attested(&a, &name, &sha256(&[b"b"])), None, "about something else");
        assert_eq!(attested(&a, &name[1..], &about), None, "another index");
        for i in 0..a.len() {
            assert_eq!(attested(&a[..i], &name, &about), None, "cut at {i}");
        }
    }
}
