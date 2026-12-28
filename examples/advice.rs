//! Prints the LLM payload for a command (`advice sudo id`), or with `--parse` checks a reply on stdin.
use hardware_sudo::{advice, request};

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args == ["--parse"] {
        let reply: serde_json::Value = serde_json::from_reader(std::io::stdin()).unwrap_or_default();
        println!("{:?}", advice::parse_reply(reply["choices"][0]["message"]["content"].as_str().unwrap_or("")));
        return;
    }
    let argv: Vec<Vec<u8>> = args.iter().map(|a| a.clone().into_bytes()).collect();
    let parsed = request::parse(&argv);
    let warnings = request::warnings(&argv, &parsed, &request::Facts::default());
    println!("{}", advice::payload(&args, "/home/user", &parsed.user, &warnings, None));
}
