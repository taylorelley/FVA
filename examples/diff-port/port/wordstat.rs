//! wordstat: the Rust port for the fva diff example (issue #2).
//!
//! PLANTED DIVERGENCE: words are split on spaces and newlines only, so a
//! tab inside a line is not a separator here, unlike the legacy
//! isspace() rule. The corpus case `tabs` catches it; every other case
//! is equal after the declared normalisers.
use std::io::Read;
use std::time::{SystemTime, UNIX_EPOCH};

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let quiet = args.first().is_some_and(|a| a == "-q");
    if let Some(a) = args.first() {
        if !quiet {
            eprintln!("wordstat: unknown option {a}");
            std::process::exit(2);
        }
    }
    if !quiet {
        let now = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
        println!("wordstat run at {now} pid {}", std::process::id());
    }
    let mut input = Vec::new();
    std::io::stdin().read_to_end(&mut input).expect("stdin");
    let (mut lines, mut words, mut letters, mut in_word) = (0u64, 0u64, 0u64, false);
    for &b in &input {
        if b == b'\n' {
            lines += 1;
        }
        if b == b' ' || b == b'\n' {
            in_word = false;
        } else {
            letters += 1;
            if !in_word {
                words += 1;
                in_word = true;
            }
        }
    }
    println!("lines {lines}\nwords {words}\nchars {}", input.len());
    let mean = if words > 0 { letters as f64 / words as f64 } else { 0.0 };
    // Four decimal places; the legacy build prints six (%.6f). The
    // float-digits normaliser compares both at four places.
    println!("mean {mean:.4}");
}
