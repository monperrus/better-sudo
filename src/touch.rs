//! `--touch`: asks for the key to sign the challenge on stdin. Prints the checked signature; exit 0 means it is valid.
use hardware_sudo::{proof, signed};

pub fn run() -> i32 {
    let mut line = String::new();
    let _ = std::io::stdin().read_line(&mut line);
    let Some(challenge) = signed::unhex(line.trim()).and_then(|c| c.try_into().ok()) else { return 2 };
    let Some(touch) = proof::touch(&challenge) else { return 1 };
    println!("{touch}");
    0
}
