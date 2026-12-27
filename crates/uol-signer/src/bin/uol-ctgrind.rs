//! `uol-ctgrind`: the ctgrind-style check of every operation `uol-signer` does
//! with a secret, to run under Valgrind's memcheck.
//!
//!     valgrind --tool=memcheck --error-exitcode=99 uol-ctgrind --target NAME
//!     uol-ctgrind --list
//!
//! Each target marks its secret bytes undefined, runs the operation once, and
//! marks its public results defined; memcheck then reports every branch and
//! every address that depended on the secret. `tools/ctgrind.py` runs every
//! target and judges the reports. With `--require-valgrind` the binary exits 3
//! when it is not under Valgrind, so a run that checked nothing cannot pass.

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut only: Vec<String> = Vec::new();
    let mut require = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--target" => {
                i += 1;
                only.push(args.get(i).cloned().unwrap_or_else(|| usage()));
            }
            "--list" => {
                for t in uol_signer::ctgrind::targets() {
                    let kind = if uol_signer::ctgrind::must_leak(t) {
                        "must be reported"
                    } else if uol_signer::ctgrind::expected_to_branch(t) {
                        "branches by design"
                    } else {
                        "must not be reported"
                    };
                    println!("{}\t{}", t, kind);
                }
                return;
            }
            "--require-valgrind" => require = true,
            _ => usage(),
        }
        i += 1;
    }
    if !uol_signer::ctgrind::supported() {
        eprintln!(
            "uol-ctgrind: only x86-64 Linux is supported: the Valgrind client requests are issued with that \
             target's instruction sequence, and on another target they would silently do nothing"
        );
        std::process::exit(2);
    }
    let depth = uol_signer::ctgrind::running_on_valgrind();
    if require && depth == 0 {
        eprintln!("uol-ctgrind: not running under Valgrind, so nothing would be checked");
        std::process::exit(3);
    }
    let targets: Vec<&str> = if only.is_empty() {
        uol_signer::ctgrind::targets()
    } else {
        only.iter().map(|s| s.as_str()).collect()
    };
    for t in targets {
        if uol_signer::ctgrind::run(t).is_none() {
            eprintln!("uol-ctgrind: unknown target {:?}", t);
            usage();
        }
        println!("uol-ctgrind: ran {} (valgrind depth {})", t, depth);
    }
}

fn usage() -> ! {
    eprintln!("usage: uol-ctgrind [--target NAME]... [--require-valgrind] | --list");
    eprintln!("targets: {}", uol_signer::ctgrind::targets().join(", "));
    std::process::exit(2);
}
