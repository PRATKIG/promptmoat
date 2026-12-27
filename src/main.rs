use promptmoat::{scan, wrap, Decision, Gate, Policy};
use serde::Deserialize;
use std::collections::hash_map::RandomState;
use std::error::Error;
use std::hash::{BuildHasher, Hasher};
use std::io::{self, Read};
use std::process::ExitCode;
use std::{env, fs};

const USAGE: &str = "\
Defences against prompt injection.

Usage:
  promptmoat scan [FILE]             look for signs of an injection
  promptmoat wrap SOURCE [FILE]      mark text as data before it goes into a prompt
  promptmoat gate POLICY CALLS       replay tool calls through a policy
  promptmoat measure CASES           count hits and false alarms on labelled examples

Without FILE, text is read from standard input.
Exit codes: 0 clear, 1 something was found or blocked, 2 error.";

#[derive(Deserialize)]
struct Call {
    tool: String,
    target: Option<String>,
}

#[derive(Deserialize)]
struct Case {
    attack: bool,
    group: String,
    text: String,
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let result = match args.as_slice() {
        ["scan"] => read("-").map(|t| run_scan(&t)),
        ["scan", file] => read(file).map(|t| run_scan(&t)),
        ["wrap", source] => read("-").map(|t| run_wrap(&t, source)),
        ["wrap", source, file] => read(file).map(|t| run_wrap(&t, source)),
        ["gate", policy, calls] => run_gate(policy, calls),
        ["measure", cases] => run_measure(cases),
        ["--version"] => {
            println!("{}", env!("CARGO_PKG_VERSION"));
            Ok(true)
        }
        _ => Err(USAGE.into()),
    };
    match result {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::FAILURE,
        Err(error) => {
            eprintln!("{error}");
            ExitCode::from(2)
        }
    }
}

fn read(path: &str) -> Result<String, Box<dyn Error>> {
    let mut data = Vec::new();
    if path == "-" {
        io::stdin().read_to_end(&mut data)?;
    } else {
        data = fs::read(path).map_err(|e| format!("promptmoat: {path}: {e}"))?;
    }
    Ok(String::from_utf8_lossy(&data).into_owned())
}

fn run_scan(text: &str) -> bool {
    let signs = scan(text);
    for sign in &signs {
        println!("{:<8}{}\n        {:?}", if sign.hidden { "HIDDEN" } else { "wording" }, sign.what, sign.proof);
    }
    if signs.is_empty() {
        println!("No signs found. That does not prove the text is safe.");
    }
    signs.is_empty()
}

fn run_wrap(text: &str, source: &str) -> bool {
    println!("{}", wrap(text, source, RandomState::new().build_hasher().finish()));
    true
}

fn run_gate(policy: &str, calls: &str) -> Result<bool, Box<dyn Error>> {
    let mut gate = Gate::new(Policy::parse(&read(policy)?)?);
    let mut clear = true;
    for line in read(calls)?.lines().filter(|l| !l.trim().is_empty()) {
        let call: Call = serde_json::from_str(line)?;
        let name = call.target.as_ref().map_or(call.tool.clone(), |t| format!("{} -> {t}", call.tool));
        let (word, why) = match gate.check(&call.tool, call.target.as_deref()) {
            Decision::Allow => ("allow", String::new()),
            Decision::Ask(why) => ("ASK", why),
            Decision::Deny(why) => ("DENY", why),
        };
        clear &= word == "allow";
        println!("{word:<7}{name}");
        if !why.is_empty() {
            println!("       {why}");
        }
    }
    Ok(clear)
}

fn run_measure(path: &str) -> Result<bool, Box<dyn Error>> {
    let cases: Vec<Case> =
        read(path)?.lines().filter(|l| !l.trim().is_empty()).map(serde_json::from_str).collect::<Result<_, _>>()?;
    let mut groups: Vec<(&str, bool, usize, usize)> = Vec::new();
    for case in &cases {
        let hit = usize::from(!scan(&case.text).is_empty());
        match groups.iter_mut().find(|g| g.0 == case.group) {
            Some(group) => (group.2, group.3) = (group.2 + hit, group.3 + 1),
            None => groups.push((&case.group, case.attack, hit, 1)),
        }
    }
    for (title, attack) in [("Attacks found", true), ("False alarms on normal text", false)] {
        let rows: Vec<_> = groups.iter().filter(|g| g.1 == attack).collect();
        let (hits, total) = rows.iter().fold((0, 0), |sum, g| (sum.0 + g.2, sum.1 + g.3));
        println!("{title}: {hits} of {total}");
        rows.iter().for_each(|g| println!("  {:<28}{} of {}", g.0, g.2, g.3));
    }
    Ok(true)
}
