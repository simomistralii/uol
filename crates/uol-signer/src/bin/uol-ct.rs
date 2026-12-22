//! `uol-ct`: the timing test of every operation `uol-signer` does with a secret.
//!
//!     uol-ct [--measurements N] [--seed S] [--target NAME]... [--check]
//!
//! Prints one JSON object per target. With `--check` it exits 1 when a target
//! meant to be constant time shows a leak (|t| > 10, and above twice its A/A
//! control where it has one), or when the leaky control does not, since then
//! the run measured nothing. Run it on a quiet machine, in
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
    let mut done: Vec<uol_signer::ct::Report> = Vec::new();
    let wanted = |t: &str| only.is_empty() || only.iter().any(|o| o == t);
    for target in uol_signer::ct::targets() {
        let needed_as_control = uol_signer::ct::targets()
            .iter()
            .any(|t| wanted(t) && uol_signer::ct::control_of(t) == Some(target));
        if !wanted(target) && !needed_as_control {
            continue;
        }
        let report = uol_signer::ct::measure(target, n, seed).expect("known target");
        let control = uol_signer::ct::control_of(target).and_then(|c| done.iter().find(|r| r.name == c));
        let mut line = report.to_json();
        line["verdict"] = serde_json::json!(uol_signer::ct::judged(&report, control));
        if let Some(c) = control {
            line["control_t"] = serde_json::json!((c.max_t * 100.0).round() / 100.0);
        }
        println!("{}", line);
        if line["verdict"] == "inconclusive" {
            eprintln!(
                "uol-ct: {} is inconclusive in this run: its control reached |t| {:.1}, so a leak smaller than that noise would not be seen",
                target,
                control.map(|c| c.max_t.abs()).unwrap_or(0.0)
            );
        }
        if uol_signer::ct::expected_constant_time(target) && uol_signer::ct::leaks(&report, control) {
            failed.push(format!("{} leaks (t = {:.1})", target, report.max_t));
        }
        if target == "control-leaky-compare" && report.verdict() != "leak" {
            failed.push("the leaky control was not seen: this run measured nothing".to_string());
        }
        done.push(report);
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
