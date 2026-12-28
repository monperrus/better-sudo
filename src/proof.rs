//! The proof of each approval: the YubiKey signs the request, the TPM certifies and counts it, and a file keeps both.
//! The cryptography is done by `fido2-assert`, `tpm2-tools` and `openssl`, all root's. Callers hold the lock of `lock_file`.
use crate::signed::{self, Asked, Hash, Tail, Verifier};
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

pub const DIR: &str = "/var/lib/better-sudo";
pub const LOG: &str = "/var/lib/better-sudo/log.jsonl";
pub const REFERENCE: &str = "/var/lib/better-sudo/reference.json";
const AUTH: &str = "/var/lib/better-sudo/tpm-auth";
const RUN: &str = "/run/better-sudo";
/// The pam_u2f line that sudo had: it names the enrolled keys and the origin. polkit's dialogs still use it.
const PAM: &str = "/etc/pam.d/better-sudo-touch";
const TPM: &str = "/dev/tpmrm0";
const INDEX: &str = "0x1500020";
/// The log's TPM key, encrypted by the TPM. Not kept in the TPM: its few slots for that can all be taken.
const KEY_PUBLIC: &str = "/var/lib/better-sudo/tpm-key.pub";
const KEY_PRIVATE: &str = "/var/lib/better-sudo/tpm-key.priv";
/// The same key, loaded: good until the next boot, which also empties /run.
const KEY: &str = "/run/better-sudo/tpm-key.ctx";

fn fail<T>(why: impl Into<String>) -> io::Result<T> {
    Err(io::Error::other(why.into()))
}

/// One request at a time, and no reading while one is being written.
pub fn lock_file() -> io::Result<File> {
    let _ = DirBuilder::new().mode(0o700).create(RUN);
    OpenOptions::new().create(true).truncate(false).write(true).mode(0o600).open(format!("{RUN}/lock"))
}

/// Runs a program of the system; its output if it succeeds. It stays in our process group, so it ends with us.
fn run(program: &str, args: &[&str], input: &str, seconds: Option<u32>) -> Option<Vec<u8>> {
    let mut c = match seconds {
        Some(s) => {
            let mut c = Command::new("/usr/bin/timeout");
            c.args(["--foreground", "-s", "KILL", &s.to_string(), program]);
            c
        }
        None => Command::new(program),
    };
    let mut child = c.args(args).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::null()).spawn().ok()?;
    let _ = child.stdin.take()?.write_all(input.as_bytes());
    let mut out = vec![];
    child.stdout.take()?.read_to_end(&mut out).ok()?;
    child.wait().ok()?.success().then_some(out)
}

pub fn random() -> io::Result<Hash> {
    let mut b = [0; 32];
    File::open("/dev/urandom")?.read_exact(&mut b)?;
    Ok(b)
}

/// A file for the programs above, gone when dropped.
struct Temp(PathBuf);
impl Temp {
    fn new(name: &str, content: &[u8]) -> io::Result<Temp> {
        let t = Temp(Path::new(RUN).join(format!("proof-{}-{name}", std::process::id())));
        let _ = fs::remove_file(&t.0);
        OpenOptions::new().create_new(true).write(true).mode(0o600).open(&t.0)?.write_all(content)?;
        Ok(t)
    }
    fn path(&self) -> &str {
        self.0.to_str().unwrap_or_default()
    }
}
impl Drop for Temp {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

// ---- the YubiKey

pub struct Enrolled {
    pub origin: String,
    /// Credential id and public key, both in base64.
    pub keys: Vec<(String, String)>,
}

/// The keys enrolled for root. Only plain touch keys of type es256, which is what `pamu2fcfg` makes.
pub fn parse_enrolled(pam: &str, mappings: &dyn Fn(&str) -> Option<String>) -> Option<Enrolled> {
    let words: Vec<&str> = pam.lines().filter(|l| !l.starts_with('#')).flat_map(str::split_whitespace).collect();
    let option = |name: &str| words.iter().find_map(|w| w.strip_prefix(name));
    let text = mappings(option("authfile=")?)?;
    let line = text.lines().find_map(|l| l.strip_prefix("root:"))?;
    let keys = line.trim().split(':').filter_map(|k| {
        let [id, key, "es256", "+presence"] = k.split(',').collect::<Vec<_>>()[..] else { return None };
        (signed::unbase64(key)?.len() == 64 && signed::unbase64(id).is_some()).then(|| (id.to_string(), key.to_string()))
    });
    Some(Enrolled { origin: option("origin=")?.into(), keys: keys.collect() })
}

pub fn enrolled() -> Option<Enrolled> {
    parse_enrolled(&fs::read_to_string(PAM).ok()?, &|p| fs::read_to_string(p).ok())
}

const FIDO: &str = "/usr/bin/fido2-assert";

fn assertion(option: &[&str], device: &str, origin: &str, id: &str, challenge: &Hash) -> Option<(String, String)> {
    let input = format!("{}\n{origin}\n{id}\n", signed::base64(challenge));
    let out = String::from_utf8(run(FIDO, &[&["-G"], option, &[device]].concat(), &input, None)?).ok()?;
    let mut lines = out.lines().skip(2).map(str::to_string);
    Some((lines.next()?, lines.next()?))
}

/// Waits for the touch. What comes back was checked against the challenge, the enrolled key and the touch flag.
pub fn touch(challenge: &Hash) -> Option<Value> {
    let e = enrolled()?;
    let list = String::from_utf8(run("/usr/bin/fido2-token", &["-L"], "", Some(5))?).ok()?;
    let devices: Vec<&str> = list.lines().filter_map(|l| l.split_once(": ").map(|x| x.0)).collect();
    let pairs: Vec<(&str, &(String, String))> = devices.iter().flat_map(|d| e.keys.iter().map(move |k| (*d, k))).collect();
    let (device, (id, key)) = match pairs[..] {
        [one] => one,
        // Which key is plugged in? It answers a question of no meaning without a touch.
        _ => {
            let probe = random().ok()?;
            *pairs.iter().find(|(d, k)| assertion(&["-t", "up=false"], d, &e.origin, &k.0, &probe).is_some())?
        }
    };
    let (authdata, sig) = assertion(&["-p"], device, &e.origin, id, challenge)?;
    let touch = json!({"key": key, "authdata": authdata, "sig": sig});
    check_touch(challenge, &touch, &e.origin).then_some(touch)
}

fn pem(der: &[u8]) -> String {
    format!("-----BEGIN PUBLIC KEY-----\n{}\n-----END PUBLIC KEY-----\n", signed::base64(der))
}

/// `-p`: the signed data says that the key was touched. Without it a signature made without a touch would pass.
fn check_touch(challenge: &Hash, touch: &Value, origin: &str) -> bool {
    let field = |n: &str| touch[n].as_str().filter(|s| signed::unbase64(s).is_some());
    let (Some(key), Some(authdata), Some(sig)) = (field("key"), field("authdata"), field("sig")) else { return false };
    // SubjectPublicKeyInfo of an uncompressed P-256 point.
    let mut der = signed::unhex("3059301306072a8648ce3d020106082a8648ce3d03010703420004").unwrap_or_default();
    der.extend(signed::unbase64(key).unwrap_or_default());
    let Ok(file) = Temp::new("key", pem(&der).as_bytes()) else { return false };
    let input = format!("{}\n{origin}\n{authdata}\n{sig}\n", signed::base64(challenge));
    run(FIDO, &["-V", "-p", file.path(), "es256"], &input, Some(5)).is_some()
}

// ---- the TPM

fn tpm(tool: &str, args: &[&str]) -> Option<Vec<u8>> {
    // Set by the caller of `main`'s clean environment only; the tools would otherwise look for a daemon on D-Bus.
    let mut all = vec![format!("TPM2TOOLS_TCTI=device:{TPM}"), format!("/usr/bin/tpm2_{tool}")];
    all.extend(args.iter().map(|a| a.to_string()));
    run("/usr/bin/env", &all.iter().map(String::as_str).collect::<Vec<_>>(), "", Some(8)) // 50 ms, but seconds on a busy machine
}

fn auth() -> String {
    format!("file:{AUTH}")
}

fn counter() -> Option<u64> {
    if !Path::new(AUTH).exists() {
        return None; // set up without a TPM
    }
    let v = tpm("nvread", &["-C", INDEX, "-P", &auth(), "-s", "8", INDEX])?;
    v.try_into().ok().map(u64::from_be_bytes)
}

/// The key's parent comes from a fixed seed: the TPM makes the same one each time.
fn load_key() -> Option<()> {
    let parent = Temp::new("parent", b"").ok()?;
    tpm("createprimary", &["-Q", "-C", "o", "-G", "ecc256", "-c", parent.path()])?;
    let _ = fs::remove_file(KEY);
    tpm("load", &["-Q", "-C", parent.path(), "-u", KEY_PUBLIC, "-r", KEY_PRIVATE, "-c", KEY]).map(|_| ())
}

fn increment() -> bool {
    tpm("nvincrement", &["-Q", "-C", INDEX, "-P", &auth(), INDEX]).is_some()
}

fn certify(about: &Hash) -> Option<Value> {
    if !Path::new(AUTH).exists() {
        return None;
    }
    let once = || {
        let (sig, attest) = (Temp::new("sig", b"").ok()?, Temp::new("attest", b"").ok()?);
        tpm("nvcertify", &["-Q", "-C", KEY, "-P", &auth(), "-c", INDEX, "-p", &auth(), "-g", "sha256", "-f", "plain", "-o", sig.path(),
            "--attestation", attest.path(), "-q", &signed::hex(about), "--size", "8", "--offset", "0", INDEX])?;
        let read = |t: &Temp| fs::read(&t.0).ok().filter(|b| !b.is_empty()).map(|b| signed::base64(&b));
        Some(json!({"sig": read(&sig)?, "attest": read(&attest)?}))
    };
    let loaded = Path::new(KEY).exists();
    // The first time after a boot, or if the TPM has forgotten the loaded key.
    loaded.then(once).flatten().or_else(|| load_key().and_then(|()| once()))
}

/// Makes the key and the counter. Undoes its own part when it fails.
fn set_up_tpm() -> io::Result<Value> {
    if !Path::new(TPM).exists() {
        return fail(format!("no {TPM}"));
    }
    // tpm2-tools takes a secret of up to 32 characters.
    let secret = signed::hex(&random()?[..16]);
    for f in [AUTH, KEY_PUBLIC, KEY_PRIVATE, KEY] {
        let _ = fs::remove_file(f);
    }
    OpenOptions::new().create_new(true).write(true).mode(0o600).open(AUTH)?.write_all(secret.as_bytes())?;
    let parent = Temp::new("parent", b"")?;
    let need = |what: &str, r: Option<Vec<u8>>| r.map(|_| ()).ok_or_else(|| io::Error::other(format!("tpm2_{what} failed")));
    // A child key, made with random numbers. A primary key comes from a fixed seed: any process that may talk to the TPM
    // could make the same one, with a secret of its own.
    let made = need("createprimary", tpm("createprimary", &["-Q", "-C", "o", "-G", "ecc256", "-c", parent.path()]))
        .and_then(|()| need("create", tpm("create", &["-Q", "-C", parent.path(), "-G", "ecc256:ecdsa-sha256:null", "-p", &auth(), "-u", KEY_PUBLIC, "-r", KEY_PRIVATE,
            "-a", "fixedtpm|fixedparent|sensitivedataorigin|userwithauth|restricted|sign|noda"])))
        // tpm2_create sets its own umask: the group could read the file.
        .and_then(|()| [KEY_PUBLIC, KEY_PRIVATE].iter().try_for_each(|f| fs::set_permissions(f, fs::Permissions::from_mode(0o600))))
        .and_then(|()| load_key().ok_or_else(|| io::Error::other("tpm2_load failed")))
        .and_then(|()| need("nvdefine", tpm("nvdefine", &["-Q", INDEX, "-C", "o", "-s", "8", "-a", "nt=counter|authread|authwrite|no_da", "-p", &auth()])));
    if let Err(e) = made {
        forget_key(); // not the index: it may be somebody else's
        return Err(e);
    }
    // Used once, all of it: what does not work here would only show in the first record.
    let tried = || -> Option<Value> {
        let out = Temp::new("pem", b"").ok()?;
        increment().then_some(())?; // a counter has no value before
        tpm("readpublic", &["-Q", "-c", KEY, "-f", "pem", "-o", out.path()])?;
        let public = String::from_utf8(tpm("nvreadpublic", &[INDEX])?).ok()?;
        let name = public.lines().find_map(|l| l.trim().strip_prefix("name: "))?.trim().to_string();
        let (pem, first, fresh) = (fs::read_to_string(&out.0).ok()?, counter()?, random().ok()?);
        let pinned = Pinned { origin: String::new(), keys: BTreeSet::new(), index: signed::unhex(&name)?, pem: Some(Temp::new("tpm-key", pem.as_bytes()).ok()?) };
        (pinned.counter(&fresh, &certify(&fresh)?)? == first).then(|| json!({"key": pem, "index": name, "first": first}))
    };
    let tried = tried();
    if tried.is_none() {
        forget_tpm();
    }
    tried.ok_or_else(|| io::Error::other("the TPM key and counter do not work"))
}

fn forget_key() {
    for f in [KEY, KEY_PUBLIC, KEY_PRIVATE, AUTH] {
        let _ = fs::remove_file(f);
    }
}

fn forget_tpm() {
    tpm("nvundefine", &["-Q", "-C", "o", INDEX]);
    forget_key();
}

// ---- the log

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

/// The log, ready to append to, and where the next record goes.
fn open_log() -> io::Result<(File, Tail)> {
    let _ = DirBuilder::new().mode(0o700).create(DIR);
    let mut f = OpenOptions::new().create(true).truncate(false).read(true).write(true).mode(0o600).open(LOG)?;
    let (mut start, mut text) = (f.seek(SeekFrom::End(0))?, vec![]);
    // Back from the end until the text holds the whole last line.
    while start > 0 && text.iter().rev().skip(1).all(|b| *b != b'\n') {
        let step = start.min(65536);
        start -= step;
        f.seek(SeekFrom::Start(start))?;
        let mut more = vec![0; step as usize];
        f.read_exact(&mut more)?;
        more.append(&mut text);
        text = more;
    }
    // A power cut in the middle of a write: that sudo never ran, and the counter did not move.
    if text.last().is_some_and(|b| *b != b'\n') {
        let keep = text.iter().rposition(|b| *b == b'\n').map_or(0, |i| i + 1);
        f.set_len(start + keep as u64)?;
        f.sync_all()?;
        return open_log();
    }
    f.seek(SeekFrom::End(0))?;
    let Some(last) = text.strip_suffix(b"\n") else { return Ok((f, Tail::empty())) };
    let last = &last[last.iter().rposition(|b| *b == b'\n').map_or(0, |i| i + 1)..];
    // A line that is no record: `verify` reports it, and the next record still names it.
    let broken = || Tail { seq: 0, prev: signed::sha256(&[last]), certified: None };
    Ok((f, std::str::from_utf8(last).ok().and_then(Tail::after).unwrap_or_else(broken)))
}

/// The request to sign, fixed before the touch.
pub fn request(asked: &Asked) -> io::Result<Value> {
    let tail = open_log().map_or(Tail::empty(), |x| x.1);
    let mut n = counter();
    // The last record was written but not counted: a crash in between.
    if n.is_some() && n == tail.certified {
        n = if increment() { counter() } else { None };
    }
    Ok(signed::request(&Asked { time: now(), ..*asked }, &tail, n, &random()?))
}

/// The TPM's certificate for a request. Up to 2 s on a slow TPM, so it is asked for while the person reads.
pub fn certificate(request: &Value) -> Option<Value> {
    request["n"].as_u64().and_then(|_| certify(&signed::sealed(request)))
}

/// Keeps the approved request, on disk before this returns. The error says what is missing; it is no reason to refuse:
/// a full disk or a broken TPM must not lock everybody out. `verify` reports it.
pub fn keep(request: &Value, touch: &Value, tpm: Option<&Value>) -> io::Result<()> {
    let line = signed::line(request, touch, tpm) + "\n";
    let written = open_log().and_then(|(mut f, _)| {
        let end = f.stream_position()?;
        f.write_all(line.as_bytes()).and_then(|()| f.sync_all()).inspect_err(|_| {
            let _ = f.set_len(end);
        })
    });
    // An uncertified record leaves its number to the next one. One that was not written uses it up, so that the gap shows.
    let counted = (tpm.is_none() && written.is_ok()) || increment();
    written.map_err(|e| io::Error::other(format!("not written: {e}")))?;
    if tpm.is_none() {
        return fail("uncertified: the TPM did not answer");
    }
    if counted { Ok(()) } else { fail("the TPM did not count it") }
}

struct Pinned {
    origin: String,
    keys: BTreeSet<String>,
    index: Vec<u8>,
    pem: Option<Temp>,
}

impl Verifier for Pinned {
    fn touch(&self, challenge: &Hash, touch: &Value) -> bool {
        touch["key"].as_str().is_some_and(|k| self.keys.contains(k)) && check_touch(challenge, touch, &self.origin)
    }

    fn counter(&self, about: &Hash, tpm: &Value) -> Option<u64> {
        let (sig, attest) = (signed::unbase64(tpm["sig"].as_str()?)?, signed::unbase64(tpm["attest"].as_str()?)?);
        let n = signed::attested(&attest, &self.index, about)?;
        let (sig, attest) = (Temp::new("sig", &sig).ok()?, Temp::new("attest", &attest).ok()?);
        run("/usr/bin/openssl", &["dgst", "-sha256", "-verify", self.pem.as_ref()?.path(), "-signature", sig.path(), attest.path()], "", Some(5))?;
        Some(n)
    }
}

/// What is wrong with the log. Empty: every record is there, unchanged, with its touch.
pub fn verify(reference: &Path) -> io::Result<Vec<String>> {
    let r: Value = serde_json::from_slice(&fs::read(reference)?)?;
    let log = String::from_utf8_lossy(&fs::read(LOG).or_else(|e| if e.kind() == io::ErrorKind::NotFound { Ok(vec![]) } else { Err(e) })?).into_owned();
    let t = &r["tpm"];
    let pinned = Pinned {
        origin: r["origin"].as_str().unwrap_or_default().into(),
        keys: r["keys"].as_array().into_iter().flatten().filter_map(|k| k.as_str().map(str::to_string)).collect(),
        index: t["index"].as_str().and_then(signed::unhex).unwrap_or_default(),
        pem: t["key"].as_str().map(|k| Temp::new("tpm-key", k.as_bytes())).transpose()?,
    };
    // A question nobody could have asked before: no old answer fits.
    let fresh = random()?;
    let now = certify(&fresh).and_then(|c| pinned.counter(&fresh, &c));
    Ok(signed::problems(&log, t["first"].as_u64(), now, &pinned))
}

/// Starts the log, or, if there is one, adds newly enrolled keys to its reference. A log that was set up without a TPM ends
/// as soon as the TPM works, and a new one starts. Returns what the person should know, if anything.
pub fn init() -> io::Result<Option<String>> {
    let e = enrolled().filter(|e| !e.keys.is_empty());
    let Some(e) = e else { return fail(format!("{PAM}: no origin=, or no plain es256 key for root in its authfile=")) };
    let _ = DirBuilder::new().mode(0o700).create(DIR);
    let mut keys: BTreeSet<String> = e.keys.into_iter().map(|k| k.1).collect();
    let mut warning = None;
    let tpm = if let Ok(old) = fs::read(REFERENCE) {
        let old: Value = serde_json::from_slice(&old)?;
        if old["origin"].as_str() != Some(&e.origin) {
            return fail(format!("{REFERENCE} is for another origin: `better-sudo-log end` first"));
        }
        keys.extend(old["keys"].as_array().into_iter().flatten().filter_map(|k| k.as_str().map(str::to_string)));
        if old["tpm"].is_null() {
            match set_up_tpm() {
                Ok(new) => {
                    warning = retire()?.map(|k| format!("the TPM works now, so a new log starts; the old records are kept in {k}"));
                    new
                }
                Err(e) => {
                    warning = Some(uncertified(&e));
                    Value::Null
                }
            }
        } else {
            old["tpm"].clone()
        }
    } else {
        if Path::new(LOG).exists() {
            fs::rename(LOG, format!("{LOG}.{}", now()))?;
        }
        set_up_tpm().unwrap_or_else(|e| {
            warning = Some(uncertified(&e));
            Value::Null
        })
    };
    let new = format!("{REFERENCE}.new");
    let _ = fs::remove_file(&new);
    let mut f = OpenOptions::new().create_new(true).write(true).mode(0o600).open(&new)?;
    f.write_all(json!({"origin": e.origin, "keys": keys, "tpm": tpm}).to_string().as_bytes())?;
    f.sync_all()?;
    fs::rename(&new, REFERENCE)?;
    Ok(warning)
}

fn uncertified(e: &io::Error) -> String {
    format!("WARNING: {e}: records will be uncertified, and a cut end cannot be seen")
}

/// Removes the counter from the TPM, and the key. The records stay, under a new name, which is returned.
pub fn end() -> io::Result<Option<String>> {
    if Path::new(AUTH).exists() {
        forget_tpm();
    }
    let kept = retire()?;
    let _ = fs::remove_dir(DIR); // only if empty
    Ok(kept)
}

fn retire() -> io::Result<Option<String>> {
    let used = fs::metadata(LOG).is_ok_and(|m| m.len() > 0);
    let kept = format!("{DIR}/ended-{}", now());
    if used {
        DirBuilder::new().mode(0o700).create(&kept)?;
    }
    for f in [LOG, REFERENCE] {
        if used && Path::new(f).exists() {
            fs::rename(f, format!("{kept}/{}", f.rsplit('/').next().unwrap_or_default()))?;
        } else {
            let _ = fs::remove_file(f);
        }
    }
    Ok(used.then_some(kept))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enrolled_keys_come_from_the_pam_line() {
        let key = signed::base64(&[1; 64]);
        let map = format!("alice:QQ==,{key},es256,+presence\nroot:Qg==,{key},es256,+presence:Qw==,{key},es256,+presence+pin:RA==,{key},eddsa,+presence\n");
        let read = |p: &str| (p == "/etc/m").then(|| map.clone());
        let e = parse_enrolled("# origin=no\nauth required pam_u2f.so authfile=/etc/m origin=pam://h userpresence=1\n", &read).unwrap();
        assert_eq!((e.origin.as_str(), e.keys), ("pam://h", vec![("Qg==".to_string(), key)]), "root's, touch only, es256 only");
        assert!(parse_enrolled("auth required pam_u2f.so authfile=/etc/m\n", &read).is_none(), "no origin");
        assert!(parse_enrolled("auth required pam_u2f.so origin=x authfile=/other\n", &read).is_none());
    }
}
