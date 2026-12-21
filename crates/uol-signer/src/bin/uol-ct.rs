//! `uol-ct`: the timing test of every operation `uol-signer` does with a secret.
//!
//!     uol-ct [--measurements N] [--seed S] [--target NAME]... [--check]
//!
//! Prints one JSON object per target. With `--check` it exits 1 when a target
//! meant to be constant time shows a leak (|t| > 10), or when the leaky control
//! does not, since then the run measured nothing. Run it on a quiet machine, in
//! release mode: timing a debug build times the debug build.

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut n = 100_000usize;
    let mut seed = 1u64;
    let mut check = false;
    let mut only: Vec<String> = Vec::new();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--measurements" => {
                i += 1;
                n = args.get(i).and_then(|v| v.parse().ok()).unwrap_or_else(|| usage());
            }
            "--seed" => {
                i += 1;
                seed = args.get(i).and_then(|v| v.parse().ok()).unwrap_or_else(|| usage());
            }
            "--target" => {
                i += 1;
                only.push(args.get(i).cloned().unwrap_or_else(|| usage()));
            }
            "--check" => check = true,
            _ => usage(),
        }
        i += 1;
    }
    let mut failed = Vec::new();
    for target in uol_signer::ct::targets() {
        if !only.is_empty() && !only.iter().any(|t| t == target) {
            continue;
        }
        let report = uol_signer::ct::measure(target, n, seed).expect("known target");
        println!("{}", report.to_json());
        let leak = report.verdict() == "leak";
        if uol_signer::ct::expected_constant_time(target) && leak {
            failed.push(format!("{} leaks (t = {:.1})", target, report.max_t));
        }
        if target == "control-leaky-compare" && !leak {
            failed.push("the leaky control was not seen: this run measured nothing".to_string());
        }
    }
    if check && !failed.is_empty() {
        for f in &failed {
            eprintln!("uol-ct: {}", f);
        }
        std::process::exit(1);
    }
}

fn usage() -> ! {
    eprintln!("usage: uol-ct [--measurements N] [--seed S] [--target NAME]... [--check]");
    eprintln!("targets: {}", uol_signer::ct::targets().join(", "));
    std::process::exit(2);
}
