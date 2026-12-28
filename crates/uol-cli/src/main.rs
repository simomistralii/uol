use std::path::{Path, PathBuf};
mod dap;
mod debugger;
mod lsp;

use std::process::ExitCode;

use serde_json::json;
use uol_core::sidecar::Backend;
use uol_core::{analyze, detect_language, interp::Interp, nodes, sidecar::Sidecar};

const USAGE: &str = "\
uol - Universal One Language (Phase 1)

  uol run <file.uol>      [--nodes nodes.toml] [--sidecar PATH] [--lang auto|en|fr|ar] [--json]
  uol check <file.uol>    parse and run the semantic checks, execute nothing
  uol ast <file.uol>      print the canonical AST as JSON
  uol describe <file.uol> print the AI-facing description of the program
  uol explorer <file.uol> [--out PATH]   an explorerlab config that reads only the nodes the program declares
  uol tokens <file.uol>   print the token stream (proves the lexer is language-blind)
  uol keywords            print the keyword table in every supported language
  uol doctor              [--nodes nodes.toml] say whether secret memory is locked, ask each node what it is
  uol audit verify <file> recompute a hash-chained audit log and report the first break
  uol certify <file.uol> [--out proof.json]   certify the arithmetic fragment with pcc-lab
  uol verify <proof.json> [--source file.uol] re-check a certificate independently
  uol build <file.uol> --target js [--out PATH]   compile a program with no chain to JavaScript
  uol build <file.uol> --target wasm              compile a program with no chain to a WASM module
  uol build <file.uol> --target c [--out PATH]    compile a program with no chain to C
  uol build <file.uol> --target rust [--out PATH] compile a program with no chain to Rust
  uol build <file.uol> --target java [--out PATH] compile a program with no chain to Java (a JVM target; not Kotlin)
  uol build <file.uol> --target oci --out DIR|FILE.tar   build it with rustc into a static Linux executable in an OCI image
  uol build <module.uol> --target js --exports    compile a module whose functions a host imports
  uol sbom [--out PATH]  write a deterministic SBOM (CycloneDX JSON)
  uol attest sign <file> --key-file <seed>   sign a file (audit log, SBOM) with Ed25519 and ML-DSA-65
  uol attest verify <file> --trust <keys.txt> [--strict-pqc]   check <file>.sig against trusted keys
  uol frost deal --chain btc-regtest --threshold K --count N --dir DIR   a new K-of-N Taproot key, one share file each
  uol frost check <share.json|group.json>   check a share against the group's commitment
  uol frost finalize <group.json> <tx.psbt> [--out PATH]   finish a PSBT whose shares were combined
  uol psbt combine <a.psbt> <b.psbt> ... --out PATH   merge copies signed in parallel (BIP-174 combiner)
  uol frost dkg begin --chain btc-regtest --threshold K --count N --id I --dir DIR   a key with no dealer: step 1
  uol frost dkg round2 --dir DIR <round1 files of the others>   step 2: shares, encrypted to each participant
  uol frost dkg finish --dir DIR <round2 files addressed to you>   step 3: this participant's share file
  uol frost nonce <share.json> <tx.psbt> [--out PATH]   round 1: add this signer's nonce commitments
  uol frost sign <share.json> <tx.psbt> [--out PATH]    round 2: add this signer's share; the last one finalises
  uol version

Flags that exist as refusals, not features: --fuzz.
--strict-pqc (uol pkg verify|install, uol attest verify) refuses a signature without a trusted ML-DSA-65 key.
--locale en|fr|ar adds, under a refusal, what it means in French or Arabic.
--require-proof refuses a program without a current certificate.
--airgap is real: it refuses every node call.
--require-locked-memory (or UOL_REQUIRE_MLOCK=1) refuses to sign unless seeds and shares are in locked memory.
Exit codes: 0 ok, 1 program error, 2 usage error.";

// every freed block is wiped before it goes back to the allocator, so a
// recovery phrase or a seed held by the program leaves no copy in the heap
#[global_allocator]
static ALLOC: uol_signer::memory::ZeroOnFree = uol_signer::memory::ZeroOnFree::system();

fn main() -> ExitCode {
    // no core file and no other process reading this one's memory (Linux)
    uol_signer::memory::harden();
    // Everything runs on a thread with a stack sized for the deepest program the
    // parser and the interpreter accept (UOL-PARSE-013, UOL-RUN-016), so a deep
    // program is refused with a code in a debug build as in a release one,
    // instead of aborting on the main thread's smaller stack.
    match std::thread::Builder::new()
        .name("uol".to_string())
        .stack_size(uol_core::interp::STACK_BYTES)
        .spawn(real_main)
    {
        Ok(handle) => handle.join().unwrap_or_else(|_| ExitCode::from(1)),
        // a machine that will not reserve the stack still runs the program, on
        // this thread: the limits hold, only the deepest programs may not fit
        Err(_) => real_main(),
    }
}

fn real_main() -> ExitCode {
    let raw: Vec<String> = std::env::args().skip(1).collect();
    // --locale en|fr|ar can stand anywhere: it changes how a refusal is
    // explained, never what the program does, so it is taken out here
    let (args, locale) = match take_locale(raw) {
        Ok(pair) => pair,
        Err(e) => {
            eprintln!("{}", e);
            return ExitCode::from(2);
        }
    };
    if args.is_empty() {
        eprintln!("{}", USAGE);
        return ExitCode::from(2);
    }
    let cmd = args[0].clone();
    let rest = &args[1..];
    let result = match cmd.as_str() {
        "run" => cmd_run(rest),
        "agents" => cmd_agents(rest),
        "check" => cmd_check(rest),
        "ast" => cmd_ast(rest),
        "describe" => cmd_describe(rest),
        "explorer" => cmd_explorer(rest),
        "tokens" => cmd_tokens(rest),
        "keywords" => cmd_keywords(),
        "doctor" => cmd_doctor(rest),
        "audit" => cmd_audit(rest),
        "attest" => cmd_attest(rest),
        "frost" => cmd_frost(rest),
        "psbt" => cmd_psbt(rest),
        "sbom" => cmd_sbom(rest),
        "build" => cmd_build(rest),
        "fmt" => cmd_fmt(rest),
        "pkg" => cmd_pkg(rest),
        "lsp" => cmd_lsp(),
        "dap" => cmd_dap(rest),
        "dbg" => cmd_dbg(rest),
        "certify" => cmd_certify(rest),
        "verify" => cmd_verify(rest),
        "version" | "--version" | "-V" => {
            println!("uol {}", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        "help" | "--help" | "-h" => {
            println!("{}", USAGE);
            Ok(())
        }
        other => {
            eprintln!("unknown command {:?}\n\n{}", other, USAGE);
            return ExitCode::from(2);
        }
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("{}", err);
            if let Some(line) = uol_core::locale::annotate(&err, &locale) {
                eprintln!("{}", line);
            }
            ExitCode::from(1)
        }
    }
}

/// Remove `--locale X` or `--locale=X` from the arguments and return the locale.
fn take_locale(raw: Vec<String>) -> Result<(Vec<String>, String), String> {
    let mut out = Vec::with_capacity(raw.len());
    let mut locale = "en".to_string();
    let mut it = raw.into_iter();
    while let Some(a) = it.next() {
        let value = if a == "--locale" {
            Some(it.next().ok_or("--locale needs a value: en, fr or ar")?)
        } else {
            a.strip_prefix("--locale=").map(|v| v.to_string())
        };
        match value {
            Some(v) => {
                if !uol_core::locale::LOCALES.contains(&v.as_str()) {
                    return Err(format!("--locale {:?} is not one of: {}", v, uol_core::locale::LOCALES.join(", ")));
                }
                locale = v;
            }
            None => out.push(a),
        }
    }
    Ok((out, locale))
}

fn flag_value(args: &[String], name: &str) -> Option<String> {
    let mut i = 0;
    while i < args.len() {
        if args[i] == name && i + 1 < args.len() {
            return Some(args[i + 1].clone());
        }
        if let Some(rest) = args[i].strip_prefix(&format!("{}=", name)) {
            return Some(rest.to_string());
        }
        i += 1;
    }
    None
}

fn has_flag(args: &[String], name: &str) -> bool {
    args.iter().any(|a| a == name)
}

fn positional(args: &[String]) -> Option<String> {
    let mut i = 0;
    while i < args.len() {
        let a = &args[i];
        if a.starts_with("--") {
            i += 2;
            continue;
        }
        return Some(a.clone());
    }
    None
}

fn read_source(args: &[String]) -> Result<String, String> {
    let path = positional(args).ok_or_else(|| format!("no source file given\n\n{}", USAGE))?;
    std::fs::read_to_string(&path).map_err(|e| format!("{}: {}", path, e))
}

fn load_nodes(args: &[String]) -> Result<Vec<nodes::NodeConfig>, String> {
    match flag_value(args, "--nodes") {
        Some(path) => {
            let src = std::fs::read_to_string(&path).map_err(|e| format!("{}: {}", path, e))?;
            nodes::parse(&src).map_err(|d| d.to_string())
        }
        None => Ok(Vec::new()),
    }
}

fn sidecar_path(args: &[String]) -> Result<PathBuf, String> {
    if let Some(p) = flag_value(args, "--sidecar") {
        return Ok(PathBuf::from(p));
    }
    if let Ok(p) = std::env::var("UOL_SIDECAR") {
        return Ok(PathBuf::from(p));
    }
    let mut candidates: Vec<PathBuf> = Vec::new();
    if let Ok(exe) = std::env::current_exe() {
        let mut dir = exe.parent().map(Path::to_path_buf);
        for _ in 0..4 {
            if let Some(d) = dir.clone() {
                candidates.push(d.join("sidecar/uol_sidecar.py"));
                dir = d.parent().map(Path::to_path_buf);
            }
        }
    }
    candidates.push(PathBuf::from("sidecar/uol_sidecar.py"));
    for c in candidates {
        if c.exists() {
            return Ok(c);
        }
    }
    Err("could not find sidecar/uol_sidecar.py; pass --sidecar PATH or set UOL_SIDECAR".to_string())
}

/// Flags the specification names that this build does not implement. They are
/// refused loudly rather than ignored: a flag that silently does nothing is a
/// lie about what the program just did.
/// A diagnostic as one JSON object, so `--json` means JSON on the failure path
/// too. A tool that parses `uol run --json` should not have to parse prose.
fn diagnostic_json(d: &uol_core::diag::Diagnostic) -> String {
    serde_json::to_string_pretty(&json!({
        "ok": false,
        "error": {
            "code": d.code,
            "message": d.message,
            "line": d.line,
            "column": d.col,
            "hint": d.hint,
        }
    }))
    .unwrap_or_else(|_| "{\"ok\": false}".to_string())
}

fn refuse_unimplemented_flags(args: &[String]) -> Result<(), String> {
    for (flag, why) in [
        ("--strict-pqc", "it applies to `uol pkg verify`, `uol pkg install` and `uol attest verify`, which then refuse a signature without a trusted ML-DSA key; transactions use the curves their chains define"),
        ("--fuzz", "the fuzzer is not implemented"),
        ("--require-proof", "PCC certificates are not implemented yet (Phase 3)"),
    ] {
        if args.iter().any(|a| a == flag || a.starts_with(&format!("{}=", flag))) {
            return Err(format!(
                "{}: documented refusal, not a feature of this build - {}",
                flag, why
            ));
        }
    }
    Ok(())
}

fn proof_path_for(source: &str) -> String {
    format!("{}.proof.json", source)
}

/// Send the canonical AST to the sidecar and get a pcc-lab certificate back.
fn certify_source(src: &str, name: &str, sidecar: &str) -> Result<serde_json::Value, String> {
    let (program, _) = analyze(src).map_err(|d| d.to_string())?;
    let mut backend = Sidecar::spawn(std::path::Path::new(sidecar)).map_err(|d| d.to_string())?;
    let params = json!({
        "program": program.to_json(),
        "source": src,
        "name": name,
    });
    backend.call("pcc.certify", params).map_err(|d| d.to_string())
}

fn cmd_lsp() -> Result<(), String> {
    lsp::run()
}

/// `uol dap`: the debugger of `uol dbg --break`, driven by an editor over the
/// Debug Adapter Protocol on stdio (deviations section 137).
fn cmd_dap(args: &[String]) -> Result<(), String> {
    if let Some(extra) = args.first() {
        return Err(format!(
            "usage: uol dap (it takes no arguments, got {:?}); the program, stopOnEntry, noDebug and nodes come in the launch request",
            extra
        ));
    }
    let inbox = dap::Threaded::spawn(std::io::stdin());
    dap::serve(Box::new(inbox), Box::new(std::io::stdout()), Box::new(DapFiles))
}

/// What `uol dap` launches: the file the editor names, its nodes, and the
/// sidecar, started at the program's first call to it, so a program with no
/// chain runs with no Python process.
struct DapFiles;

impl dap::Launcher for DapFiles {
    fn load(&mut self, program: &str, args: &serde_json::Value) -> Result<dap::Loaded, String> {
        let source = std::fs::read_to_string(program).map_err(|e| format!("{}: {}", program, e))?;
        let nodes = match args.get("nodes").and_then(|n| n.as_str()) {
            Some(path) => {
                let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {}", path, e))?;
                nodes::parse(&text).map_err(|d| d.to_string())?
            }
            None => Vec::new(),
        };
        Ok(dap::Loaded { source, backend: Box::new(LazySidecar(None)), nodes })
    }
}

struct LazySidecar(Option<Sidecar>);

impl Backend for LazySidecar {
    fn call(&mut self, method: &str, params: serde_json::Value) -> uol_core::diag::Result<serde_json::Value> {
        if self.0.is_none() {
            let path = sidecar_path(&[]).map_err(|e| uol_core::diag::Diagnostic::new("UOL-RPC-001", e, 0, 0))?;
            self.0 = Some(Sidecar::spawn(&path)?);
        }
        match self.0.as_mut() {
            Some(sidecar) => sidecar.call(method, params),
            None => Err(uol_core::diag::Diagnostic::new("UOL-RPC-001", "the sidecar did not start".to_string(), 0, 0)),
        }
    }
}

/// `uol pkg`: sign, verify and install a package.
///
/// The rule this command enforces: nothing is installed that has not been
/// verified against a public key the caller already trusts. `install` verifies
/// first and copies afterwards, and there is no flag that skips it.
fn cmd_pkg(args: &[String]) -> Result<(), String> {
    let strict_pqc = args.iter().any(|a| a == "--strict-pqc");
    refuse_unimplemented_flags(&args.iter().filter(|a| *a != "--strict-pqc").cloned().collect::<Vec<_>>())?;
    let action = positional(args).ok_or_else(|| {
        "usage: uol pkg sign <dir> --key-file <seed> --name N --version V --entry F [--registry local]
       uol pkg verify <dir> --trust <keys.txt> [--strict-pqc]
       uol pkg install <dir> --trust <keys.txt> --store <dir> [--strict-pqc]".to_string()
    })?;
    let dir = args
        .iter()
        .skip_while(|a| *a != &action)
        .nth(1)
        .cloned()
        .ok_or_else(|| format!("usage: uol pkg {} <dir> ...", action))?;
    let sidecar = sidecar_path(args)?;
    let mut backend = Sidecar::spawn(std::path::Path::new(&sidecar)).map_err(|d| d.to_string())?;
    match action.as_str() {
        "sign" => {
            let key_file = flag_value(args, "--key-file").ok_or("uol pkg sign needs --key-file <hex seed file>")?;
            let seed = std::fs::read_to_string(&key_file)
                .map_err(|e| format!("{}: {}", key_file, e))?
                .trim()
                .to_string();
            let name = flag_value(args, "--name").ok_or("uol pkg sign needs --name")?;
            let version = flag_value(args, "--version").ok_or("uol pkg sign needs --version")?;
            let entry = flag_value(args, "--entry").ok_or("uol pkg sign needs --entry")?;
            let registry = flag_value(args, "--registry").unwrap_or_else(|| "local".to_string());
            let out = backend
                .call(
                    "pkg.sign",
                    json!({"dir": dir, "seed": seed, "name": name, "version": version, "entry": entry, "registry": registry}),
                )
                .map_err(|d| d.to_string())?;
            println!(
                "signed: {} {} ({} file(s)) with {}",
                out["name"].as_str().unwrap_or("?"),
                out["version"].as_str().unwrap_or("?"),
                out["files"].as_u64().unwrap_or(0),
                out["public_key"].as_str().unwrap_or("?")
            );
            println!("manifest sha256: {}", out["manifest_sha256"].as_str().unwrap_or("?"));
            println!("signed with Ed25519 and ML-DSA-65 (FIPS 204); trust line for users:");
            println!("{}", out["trust_line"].as_str().unwrap_or("?"));
            Ok(())
        }
        "verify" | "install" => {
            let trust = flag_value(args, "--trust")
                .ok_or("uol pkg verify needs --trust <file of trusted public keys>")?;
            let out = backend
                .call("pkg.verify", json!({"dir": dir, "trust": trust, "strict_pqc": strict_pqc}))
                .map_err(|d| d.to_string())?;
            println!(
                "verified: {} {} ({} file(s)), signed by {}",
                out["name"].as_str().unwrap_or("?"),
                out["version"].as_str().unwrap_or("?"),
                out["files"].as_u64().unwrap_or(0),
                out["public_key"].as_str().unwrap_or("?")
            );
            println!(
                "post-quantum: {}",
                match out["post_quantum"].as_str().unwrap_or("none") {
                    "verified" => "ML-DSA-65 signature verified against the trusted key",
                    "unanchored" => "ML-DSA-65 signature valid, but the trust file names no ML-DSA key for this signer",
                    _ => "none (Ed25519 only)",
                }
            );
            if action == "install" {
                let store = flag_value(args, "--store").ok_or("uol pkg install needs --store <dir>")?;
                let target = std::path::Path::new(&store).join(out["name"].as_str().unwrap_or("package"));
                std::fs::create_dir_all(&target).map_err(|e| format!("{}: {}", store, e))?;
                for entry in std::fs::read_dir(&dir).map_err(|e| format!("{}: {}", dir, e))? {
                    let entry = entry.map_err(|e| e.to_string())?;
                    if entry.path().is_file() {
                        let name = entry.file_name();
                        std::fs::copy(entry.path(), target.join(name)).map_err(|e| e.to_string())?;
                    }
                }
                println!("installed into {}", target.display());
            }
            Ok(())
        }
        other => Err(format!(
            "UOL-PKG-010: unknown pkg action {:?}; this build has sign, verify and install",
            other
        )),
    }
}

/// `uol fmt`: print the program in canonical form.
///
/// The property that makes this safe is checked on every run: the formatted
/// text is parsed again and must produce the same canonical AST (line numbers
/// aside, since formatting moves code). A formatter that changes meaning is a
/// bug, and this refuses to write the file when it happens.
/// `uol build`: a program with no chain and no key, compiled to a target you can
/// run. What it cannot compile it refuses by code; it never drops a call.
fn cmd_build(args: &[String]) -> Result<(), String> {
    let source = positional(args).ok_or_else(|| {
        "usage: uol build <file.uol> --target js|wasm|c|rust|java|oci [--out PATH]".to_string()
    })?;
    let target = flag_value(args, "--target").unwrap_or_else(|| "js".to_string());
    // A target either runs in CI or refuses by name with the reason. Kotlin and
    // Swift are named here rather than left to fall through as "unknown": they
    // are wanted, and the honest answer is that there is no toolchain for them
    // in this environment, so a backend would be code nobody has executed.
    // Java is a JVM target that runs here (javac and java); it is not Kotlin.
    // OCI is the Rust target linked by rustc and packed as a container image.
    match target.as_str() {
        "js" | "wasm" | "c" | "rust" | "java" | "oci" => {}
        "kotlin" => {
            return Err(
                "UOL-CODEGEN-030: --target kotlin is not implemented: there is no Kotlin toolchain \
                 in this environment, so a Kotlin backend could not be run here and would be a \
                 claim rather than a feature. Targets that run in CI: js, wasm, c, rust, java (a JVM target, not Kotlin), oci"
                    .to_string(),
            )
        }
        "swift" => {
            return Err(
                "UOL-CODEGEN-031: --target swift is not implemented: there is no Swift toolchain \
                 in this environment, so a Swift backend could not be run here and would be a \
                 claim rather than a feature. Targets that run in CI: js, wasm, c, rust, java, oci"
                    .to_string(),
            )
        }
        other => {
            return Err(format!(
                "UOL-CODEGEN-000: unknown target {:?}; known: js, wasm, c, rust, java, oci, and named refusals: kotlin, swift",
                other
            ))
        }
    }
    let src = std::fs::read_to_string(&source).map_err(|e| format!("{}: {}", source, e))?;
    let (program, report) = analyze(&src).map_err(|d| d.to_string())?;
    if target == "wasm" {
        let module = uol_core::codegen_wasm::compile(&program, &report.mode).map_err(|d| d.to_string())?;
        let path = flag_value(args, "--out").ok_or_else(|| {
            "UOL-CODEGEN-014: --target wasm writes a binary, so it needs --out PATH".to_string()
        })?;
        std::fs::write(&path, &module).map_err(|e| format!("{}: {}", path, e))?;
        eprintln!("wrote {} ({} bytes)", path, module.len());
        return Ok(());
    }
    if has_flag(args, "--exports") && target != "js" {
        return Err(format!(
            "UOL-BIND-006: --exports is for --target js only; {:?} exports a program, not functions",
            target
        ));
    }
    if target == "oci" {
        let rust = uol_core::codegen_rust::compile(&program, &report.mode).map_err(|d| d.to_string())?;
        let path = flag_value(args, "--out").ok_or_else(|| {
            "UOL-CODEGEN-014: --target oci writes an image layout, so it needs --out DIR (or --out FILE.tar)"
                .to_string()
        })?;
        return build_oci(&path, src.as_bytes(), &rust);
    }
    let module = if target == "c" {
        uol_core::codegen_c::compile(&program, &report.mode).map_err(|d| d.to_string())?
    } else if target == "rust" {
        uol_core::codegen_rust::compile(&program, &report.mode).map_err(|d| d.to_string())?
    } else if target == "java" {
        uol_core::codegen_java::compile(&program, &report.mode).map_err(|d| d.to_string())?
    } else if has_flag(args, "--exports") {
        uol_core::codegen_js::compile_exports(&program, &report.mode).map_err(|d| d.to_string())?
    } else {
        uol_core::codegen_js::compile(&program, &report.mode).map_err(|d| d.to_string())?
    };
    match flag_value(args, "--out") {
        Some(path) => {
            std::fs::write(&path, &module).map_err(|e| format!("{}: {}", path, e))?;
            eprintln!("wrote {}", path);
        }
        None => print!("{}", module),
    }
    Ok(())
}

/// The refusal of the OCI target when the machine cannot make the image: no
/// rustc, a host it does not build for, a link that fails, an executable that
/// is not static, or an --out it will not write over.
fn oci_refusal(message: impl std::fmt::Display) -> String {
    format!("UOL-CODEGEN-038: {}", message)
}

/// `--target oci`: the Rust target's file, linked by the local rustc into a
/// static Linux executable, packed into an OCI image layout (`uol_core::oci`).
///
/// The executable is linked with glibc's static C library (`+crt-static` on
/// the host's own target, which needs no other target installed), with no
/// symbols and no debug information, under a fixed crate name and file name,
/// and with the build directory remapped, so the same program and the same
/// rustc give the same bytes in any directory and on any machine. It is
/// refused, not packed, if it still asks for a dynamic loader: the image holds
/// nothing else.
fn build_oci(out: &str, source: &[u8], rust: &str) -> Result<(), String> {
    use std::process::Command;
    let epoch = match std::env::var("SOURCE_DATE_EPOCH") {
        Ok(text) => match text.trim().parse::<u64>() {
            Ok(n) if n <= uol_core::oci::MAX_EPOCH => n,
            _ => {
                return Err(oci_refusal(format!(
                    "SOURCE_DATE_EPOCH is {:?}, which is not a number of seconds from 0 to {}",
                    text,
                    uol_core::oci::MAX_EPOCH
                )))
            }
        },
        Err(_) => 0,
    };
    let to_tar = out.ends_with(".tar");
    let out_path = std::path::Path::new(out);
    if !to_tar && out_path.exists() {
        let empty = std::fs::read_dir(out_path)
            .map_err(|_| oci_refusal(format!("--out {} exists and is not a directory", out)))?
            .next()
            .is_none();
        if !empty {
            return Err(oci_refusal(format!(
                "--out {} already holds files; the image layout is written into a new or empty directory",
                out
            )));
        }
    }
    let version = Command::new("rustc").arg("-vV").output().map_err(|e| {
        oci_refusal(format!(
            "--target oci links the program with rustc, and rustc could not be run ({}); \
             install a Rust toolchain (rustup.rs) and put rustc on PATH",
            e
        ))
    })?;
    if !version.status.success() {
        return Err(oci_refusal("rustc -vV failed; --target oci needs a working rustc"));
    }
    let version = String::from_utf8_lossy(&version.stdout).to_string();
    let rustc_line = version.lines().next().unwrap_or("").trim().to_string();
    let host = version
        .lines()
        .find_map(|l| l.strip_prefix("host: "))
        .unwrap_or("")
        .trim()
        .to_string();
    let architecture = uol_core::oci::architecture(&host).ok_or_else(|| {
        oci_refusal(format!(
            "rustc builds for {:?}, and --target oci builds a Linux image on the host's own target, \
             x86_64 or aarch64 Linux; a cross toolchain is not used",
            host
        ))
    })?;
    // A fresh directory of our own, removed whatever happens.
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let work = std::env::temp_dir().join(format!("uol-oci-{}-{}", std::process::id(), nanos));
    std::fs::create_dir(&work).map_err(|e| oci_refusal(format!("{}: {}", work.display(), e)))?;
    struct Cleanup(std::path::PathBuf);
    impl Drop for Cleanup {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    let _cleanup = Cleanup(work.clone());
    let main = work.join("main.rs");
    let exe = work.join("uol-program");
    std::fs::write(&main, rust).map_err(|e| oci_refusal(format!("{}: {}", main.display(), e)))?;
    let linked = Command::new("rustc")
        .current_dir(&work)
        .args(["--edition", "2021", "-O", "--crate-name", "uol_program"])
        .args(["-C", "target-feature=+crt-static", "-C", "strip=symbols", "-C", "debuginfo=0"])
        .arg(format!("--remap-path-prefix={}=/uol", work.display()))
        .arg("-o")
        .arg(&exe)
        .arg(&main)
        .output()
        .map_err(|e| oci_refusal(format!("rustc could not be run: {}", e)))?;
    if !linked.status.success() {
        let stderr = String::from_utf8_lossy(&linked.stderr);
        let tail: Vec<&str> = stderr.lines().rev().take(20).collect();
        let tail: Vec<&str> = tail.into_iter().rev().collect();
        return Err(oci_refusal(format!(
            "rustc could not link a static executable (on glibc this needs its static library, \
             libc.a: libc6-dev on Debian and Ubuntu, glibc-static on Fedora):\n{}",
            tail.join("\n")
        )));
    }
    let executable = std::fs::read(&exe).map_err(|e| oci_refusal(format!("{}: {}", exe.display(), e)))?;
    match uol_core::oci::needs_interpreter(&executable) {
        Ok(false) => {}
        Ok(true) => {
            return Err(oci_refusal(
                "rustc linked an executable that needs a dynamic loader; the image holds the program \
                 alone, so it would not start",
            ))
        }
        Err(e) => return Err(oci_refusal(format!("rustc wrote something this cannot pack: {}", e))),
    }
    let digest = uol_core::oci::sha256_hex(source);
    let info = uol_core::oci::ImageInfo {
        architecture: architecture.to_string(),
        epoch,
        uol_version: env!("CARGO_PKG_VERSION").to_string(),
        program_sha256: digest,
        rustc: rustc_line,
    };
    let layout = uol_core::oci::layout(&executable, &info).map_err(oci_refusal)?;
    if to_tar {
        let whole = uol_core::oci::layout_tar(&layout, epoch).map_err(oci_refusal)?;
        std::fs::write(out_path, &whole).map_err(|e| format!("{}: {}", out, e))?;
    } else {
        std::fs::create_dir_all(out_path.join("blobs").join("sha256")).map_err(|e| format!("{}: {}", out, e))?;
        for (name, data) in &layout.files {
            let path = out_path.join(name);
            std::fs::write(&path, data).map_err(|e| format!("{}: {}", path.display(), e))?;
        }
    }
    eprintln!(
        "wrote {} (manifest {}, a static linux/{} executable of {} bytes at /{})",
        out,
        layout.manifest_digest,
        architecture,
        executable.len(),
        uol_core::oci::PROGRAM_PATH
    );
    Ok(())
}

fn cmd_fmt(args: &[String]) -> Result<(), String> {
    refuse_unimplemented_flags(args)?;
    let source = positional(args).ok_or_else(|| "usage: uol fmt <file.uol> [--check | --write]".to_string())?;
    let src = std::fs::read_to_string(&source).map_err(|e| format!("{}: {}", source, e))?;
    let program = uol_core::parser::parse(&src).map_err(|d| d.to_string())?;
    let (_, comments, uses) = uol_core::lexer::lex_with_surfaces(&src).map_err(|d| d.to_string())?;
    // Each construct keeps the language its author wrote it in, unless the
    // caller asked for the English surface explicitly.
    let translate = flag_value(args, "--lang").as_deref() == Some("en");
    let surfaces = if translate {
        uol_core::print::Surfaces::empty()
    } else {
        uol_core::print::Surfaces::new(&uses)
    };
    let formatted = uol_core::print::program_with(&program, &comments, &surfaces);
    let reparsed = uol_core::parser::parse(&formatted)
        .map_err(|d| format!("UOL-FMT-001: the formatter produced text that does not parse: {}", d))?;
    // Two properties, both checked on every run: the program means the same
    // thing, and every comment survived in the same relative place.
    let (_, after) = uol_core::lexer::lex_with_comments(&formatted).map_err(|d| d.to_string())?;
    let kept: Vec<(String, bool)> = comments.iter().map(|c| (c.text.clone(), c.trailing)).collect();
    let back: Vec<(String, bool)> = after.iter().map(|c| (c.text.clone(), c.trailing)).collect();
    if kept != back {
        if std::env::var("UOL_FMT_DEBUG").is_ok() {
            eprintln!("--- comments before ---\n{:?}\n--- after ---\n{:?}", kept, back);
            eprintln!("{}", formatted);
        }
        return Err(format!(
            "UOL-FMT-003: formatting would lose or move a comment ({} before, {} after); refusing to write",
            kept.len(),
            back.len()
        ));
    }
    // Compare the canonical JSON, not the structs: the structs carry line
    // numbers, and formatting is allowed to move code to different lines.
    if reparsed.to_json() != program.to_json() {
        if std::env::var("UOL_FMT_DEBUG").is_ok() {
            eprintln!("{}", formatted);
            eprintln!("--- before ---\n{}", program.to_canonical_string());
            eprintln!("--- after ----\n{}", reparsed.to_canonical_string());
        }
        return Err("UOL-FMT-001: the formatter changed the program; refusing to write".to_string());
    }
    let check = args.iter().any(|a| a == "--check");
    let write = args.iter().any(|a| a == "--write");
    if check {
        if formatted == src {
            println!("{}: already canonical", source);
            return Ok(());
        }
        return Err(format!("UOL-FMT-002: {} is not canonical (run: uol fmt {} --write)", source, source));
    }
    if write {
        std::fs::write(&source, &formatted).map_err(|e| format!("{}: {}", source, e))?;
        println!("{}: formatted", source);
        return Ok(());
    }
    print!("{}", formatted);
    Ok(())
}

/// `uol dbg`: run the program and print what every binding did, in order.
///
/// This is a trace, not a debugger: there are no breakpoints and no pause. What
/// it gives is the sequence of bindings with their lines, which is what answers
/// "why is this variable that value" without editing the program.
fn cmd_dbg(args: &[String]) -> Result<(), String> {
    refuse_unimplemented_flags(args)?;
    let source = positional(args).ok_or_else(|| "usage: uol dbg <file.uol> [--break LINE ...] [--nodes nodes.toml]".to_string())?;
    let src = std::fs::read_to_string(&source).map_err(|e| format!("{}: {}", source, e))?;
    let (program, _) = uol_core::analyze(&src).map_err(|d| d.to_string())?;
    let config = match flag_value(args, "--nodes") {
        Some(path) => {
            let text = std::fs::read_to_string(&path).map_err(|e| format!("{}: {}", path, e))?;
            uol_core::nodes::parse(&text).map_err(|d| d.to_string())?
        }
        None => Vec::new(),
    };
    // --break N, as many times as wanted: stop before line N and take
    // commands from standard input; without one, `uol dbg` prints its trace
    let mut breaks = Vec::new();
    for (i, a) in args.iter().enumerate() {
        let value = if a == "--break" {
            args.get(i + 1).cloned()
        } else {
            a.strip_prefix("--break=").map(|v| v.to_string())
        };
        if let Some(v) = value {
            breaks.push(v.parse::<usize>().map_err(|_| format!("--break takes a line number, got {:?}", v))?);
        }
    }
    let sidecar = sidecar_path(args)?;
    let mut backend = Sidecar::spawn(std::path::Path::new(&sidecar)).map_err(|d| d.to_string())?;
    let mut interp = uol_core::interp::Interp::new(&mut backend, &config);
    if !breaks.is_empty() {
        interp.debugger = Some(Box::new(debugger::Console::new(breaks)));
        let result = interp.run(&program);
        for line in interp.unshown_output() {
            println!("out: {}", line);
        }
        return match result {
            Ok(()) => {
                println!("(the program ended)");
                Ok(())
            }
            Err(d) if d.code == "UOL-DBG-001" => {
                println!("(stopped at line {})", d.line);
                Ok(())
            }
            Err(d) => Err(d.to_string()),
        };
    }
    interp.trace = Some(Vec::new());
    interp.run(&program).map_err(|d| d.to_string())?;
    for line in interp.trace.clone().unwrap_or_default() {
        println!("{}", line);
    }
    for line in &interp.output {
        println!("out: {}", line);
    }
    // the lifecycle record: every agent run, how it ended, and what it cost
    for run in &interp.lifecycle {
        let what = run_label(&run.name, run.phase, run.action.as_deref());
        match (&run.code, &run.message) {
            (Some(code), Some(message)) => println!(
                "{}: {} after {} steps ({code}: {message})",
                what, run.status, run.steps
            ),
            _ => println!("{}: {} after {} steps", what, run.status, run.steps),
        }
    }
    Ok(())
}

fn cmd_certify(args: &[String]) -> Result<(), String> {
    refuse_unimplemented_flags(args)?;
    let source = positional(args).ok_or_else(|| "usage: uol certify <file.uol> [--out proof.json]".to_string())?;
    let src = std::fs::read_to_string(&source).map_err(|e| format!("{}: {}", source, e))?;
    let sidecar = sidecar_path(args)?;
    let out = certify_source(&src, &source, sidecar.to_string_lossy().as_ref())?;
    let ok = out.get("ok").and_then(|v| v.as_bool()).unwrap_or(false);
    if !ok {
        let failures = out.get("failures").cloned().unwrap_or(json!([]));
        return Err(format!("certification failed: {}", failures));
    }
    let path = flag_value(args, "--out").unwrap_or_else(|| proof_path_for(&source));
    let mut proof = out.clone();
    proof["source_name"] = json!(source);
    std::fs::write(&path, serde_json::to_string_pretty(&proof).unwrap())
        .map_err(|e| format!("{}: {}", path, e))?;
    println!(
        "certified: {} claims, pcc {}, proof written to {}",
        out.get("claims").and_then(|v| v.as_u64()).unwrap_or(0),
        out.get("tool").and_then(|v| v.as_str()).unwrap_or("pcc"),
        path
    );
    println!("note: demonstration-grade - this checks the arithmetic fragment (integers, comparisons, assert, if/else, inlined pure calls, loops with an invariant and a variant), not the whole language");
    Ok(())
}

fn cmd_verify(args: &[String]) -> Result<(), String> {
    refuse_unimplemented_flags(args)?;
    let proof_file = positional(args).ok_or_else(|| "usage: uol verify <proof.json> [--source file.uol]".to_string())?;
    let proof_text = std::fs::read_to_string(&proof_file).map_err(|e| format!("{}: {}", proof_file, e))?;
    let proof: serde_json::Value =
        serde_json::from_str(&proof_text).map_err(|e| format!("{}: not JSON: {}", proof_file, e))?;
    let source = flag_value(args, "--source")
        .or_else(|| proof.get("source_name").and_then(|v| v.as_str()).map(|s| s.to_string()))
        .ok_or_else(|| "no source: pass --source file.uol or use a proof written by uol certify".to_string())?;
    let src = std::fs::read_to_string(&source).map_err(|e| format!("{}: {}", source, e))?;
    let sidecar = sidecar_path(args)?;
    let mut backend = Sidecar::spawn(std::path::Path::new(&sidecar)).map_err(|d| d.to_string())?;
    let params = json!({"source": src, "proof": proof});
    let out = backend.call("pcc.verify", params).map_err(|d| d.to_string())?;
    let ok = out.get("ok").and_then(|v| v.as_bool()).unwrap_or(false);
    let reason = out.get("reason").and_then(|v| v.as_str()).unwrap_or("");
    if ok {
        println!("verified: {} ({} claims re-checked)", source, out.get("claims").and_then(|v| v.as_u64()).unwrap_or(0));
        Ok(())
    } else {
        Err(format!("UOL-PROOF-003: the certificate does not verify: {}", reason))
    }
}

fn cmd_sbom(args: &[String]) -> Result<(), String> {
    let out = flag_value(args, "--out").unwrap_or_else(|| "SBOM.json".to_string());
    let script = std::path::Path::new("scripts/sbom.py");
    if !script.exists() {
        return Err("run uol sbom from the repository root (scripts/sbom.py)".to_string());
    }
    let status = std::process::Command::new("python3")
        .arg(script)
        .arg(&out)
        .status()
        .map_err(|e| format!("could not run scripts/sbom.py: {}", e))?;
    if !status.success() {
        return Err("scripts/sbom.py failed".to_string());
    }
    Ok(())
}

/// Append every agent run to a file, one JSON object per line, as it happened.
///
/// This is the whole of persistence: a terminal record - what the agent was, how
/// it ended, what it cost, what it printed and what it returned. It is written
/// after the run, and nothing reads it back into a running program: resuming a
/// half-finished agent is not something this build can do, and pretending
/// otherwise would be the sort of claim this project refuses.
fn write_agent_record(path: &str, runs: &[uol_core::interp::AgentRun]) -> Result<(), String> {
    use std::io::Write;
    let mut file = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .map_err(|e| format!("UOL-AGENT-008: the agent record cannot be written: {}: {}", path, e))?;
    for (index, run) in runs.iter().enumerate() {
        let record = json!({
            "index": index,
            "agent": run.name,
            "phase": run.phase,
            "action": run.action,
            "status": run.status,
            "steps": run.steps,
            "code": run.code,
            "message": run.message,
            "output": run.output,
            "value": run.value,
        });
        writeln!(file, "{}", record)
            .map_err(|e| format!("UOL-AGENT-008: the agent record cannot be written: {}: {}", path, e))?;
    }
    Ok(())
}

/// How a record line names a run: `agent a` for a spawn, `agent a plan` for a
/// proposal, `agent a act 2/3 tip` for one step of a plan, `agent a schedule
/// round 2/3` for a turn, `agent a message to b` (or `program message to b`)
/// for a message.
fn run_label(name: &str, phase: &str, action: Option<&str>) -> String {
    match (phase, action) {
        ("message", Some(action)) if name == "program" => format!("program message {}", action),
        ("message", Some(action)) => format!("agent {} message {}", name, action),
        ("schedule", Some(action)) => format!("agent {} schedule {}", name, action),
        ("plan", _) => format!("agent {} plan", name),
        ("act", Some(action)) => format!("agent {} act {}", name, action),
        ("act", None) => format!("agent {} act", name),
        _ => format!("agent {}", name),
    }
}

/// Print an agent record file: the runs it holds, in the order they happened.
fn cmd_agents(args: &[String]) -> Result<(), String> {
    let path = flag_value(args, "--record")
        .ok_or_else(|| "UOL-AGENT-008: uol agents needs --record FILE".to_string())?;
    let text = std::fs::read_to_string(&path)
        .map_err(|e| format!("UOL-AGENT-008: the agent record cannot be read: {}: {}", path, e))?;
    let mut records: Vec<serde_json::Value> = Vec::new();
    for (number, line) in text.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        let record: serde_json::Value = serde_json::from_str(line).map_err(|e| {
            format!("UOL-AGENT-008: {} line {} is not an agent record: {}", path, number + 1, e)
        })?;
        records.push(record);
    }
    if has_flag(args, "--json") {
        println!("{}", serde_json::to_string_pretty(&json!({ "agents": records })).unwrap());
        return Ok(());
    }
    for record in &records {
        let name = record["agent"].as_str().unwrap_or("?");
        // a record written before plans existed has no phase: it was a spawn
        let what = run_label(name, record["phase"].as_str().unwrap_or("spawn"), record["action"].as_str());
        let status = record["status"].as_str().unwrap_or("?");
        let steps = record["steps"].as_i64().unwrap_or(0);
        match (record["code"].as_str(), record["message"].as_str()) {
            (Some(code), Some(message)) => {
                println!("{}: {} after {} steps ({}: {})", what, status, steps, code, message)
            }
            _ => println!("{}: {} after {} steps", what, status, steps),
        }
        if let Some(value) = record["value"].as_str() {
            if !value.is_empty() && value != "null" {
                println!("  value: {}", value);
            }
        }
        for line in record["output"].as_array().cloned().unwrap_or_default() {
            if let Some(line) = line.as_str() {
                println!("  out: {}", line);
            }
        }
    }
    Ok(())
}

fn cmd_run(args: &[String]) -> Result<(), String> {
    // --require-proof is no longer a blanket refusal: it now checks a real
    // certificate before the program runs.
    let require_proof = args.iter().any(|a| a == "--require-proof");
    refuse_unimplemented_flags(&args.iter().filter(|a| *a != "--require-proof").cloned().collect::<Vec<_>>())?;
    if require_proof {
        let source = positional(args).ok_or_else(|| "no source file given".to_string())?;
        let proof_file = flag_value(args, "--proof").unwrap_or_else(|| proof_path_for(&source));
        if !std::path::Path::new(&proof_file).exists() {
            return Err(format!(
                "UOL-PROOF-003: --require-proof was given but there is no certificate at {} (run: uol certify {})",
                proof_file, source
            ));
        }
        let proof_text = std::fs::read_to_string(&proof_file).map_err(|e| format!("{}: {}", proof_file, e))?;
        let proof: serde_json::Value =
            serde_json::from_str(&proof_text).map_err(|e| format!("{}: {}", proof_file, e))?;
        let src = std::fs::read_to_string(&source).map_err(|e| format!("{}: {}", source, e))?;
        let sidecar = sidecar_path(args)?;
        let mut backend = Sidecar::spawn(std::path::Path::new(&sidecar)).map_err(|d| d.to_string())?;
        let out = backend
            .call("pcc.verify", json!({"source": src, "proof": proof}))
            .map_err(|d| d.to_string())?;
        if !out.get("ok").and_then(|v| v.as_bool()).unwrap_or(false) {
            return Err(format!(
                "UOL-PROOF-003: refusing to run: the certificate does not verify ({})",
                out.get("reason").and_then(|v| v.as_str()).unwrap_or("unknown")
            ));
        }
    }
    if has_flag(args, "--airgap") {
        std::env::set_var("UOL_AIRGAP", "1");
    }
    if has_flag(args, "--require-locked-memory") {
        std::env::set_var(uol_signer::locked::REQUIRE_ENV, "1");
    }
    let src = read_source(args)?;
    let config = load_nodes(args)?;
    let (program, _report) = analyze(&src).map_err(|d| d.to_string())?;
    if program.mode.as_deref() == Some("sign") {
        require_locked_memory()?;
    }
    let language = flag_value(args, "--lang").unwrap_or_else(|| "auto".to_string());
    let detected = if language == "auto" { detect_language(&src) } else { language.as_str() };
    let path = sidecar_path(args)?;
    if let Some(log) = flag_value(args, "--audit-log") {
        std::env::set_var("UOL_AUDIT_LOG", log);
    }
    let mut backend = Sidecar::spawn(&path).map_err(|d| d.to_string())?;
    let script = backend.script().to_string();
    let mut interp = Interp::new(&mut backend, &config);
    interp.read_only = has_flag(args, "--read-only");
    if let Some(steps) = flag_value(args, "--agent-steps") {
        interp.agent_steps = Some(steps.parse::<usize>().map_err(|_| {
            "UOL-AGENT-009: --agent-steps needs a number of steps".to_string()
        })?);
    }
    let outcome = interp.run(&program);
    if let Some(record) = flag_value(args, "--agent-record") {
        write_agent_record(&record, &interp.lifecycle)?;
    }
    if has_flag(args, "--json") {
        if let Err(d) = &outcome {
            println!("{}", diagnostic_json(d));
            return Err(d.to_string());
        }
        let agents: Vec<serde_json::Value> = interp
            .lifecycle
            .iter()
            .map(|run| {
                json!({
                    "agent": run.name,
                    "phase": run.phase,
                    "action": run.action,
                    "status": run.status,
                    "steps": run.steps,
                    "code": run.code,
                    "message": run.message,
                })
            })
            .collect();
        let payload = json!({
            "ok": true,
            "language": detected,
            "sidecar": script,
            "output": interp.output,
            "agents": agents,
            "locked_memory": uol_signer::locked::status().to_json(),
        });
        println!("{}", serde_json::to_string_pretty(&payload).unwrap());
    } else {
        // A program that prints and then fails has printed. The lines come out
        // before the diagnostic, because a compiled target writes as it goes and
        // the interpreter is not allowed to be a different language.
        for line in &interp.output {
            println!("{}", line);
        }
        outcome.map_err(|d| d.to_string())?;
    }
    Ok(())
}

fn cmd_check(args: &[String]) -> Result<(), String> {
    let src = read_source(args)?;
    let (program, report) = match analyze(&src) {
        Ok(pair) => pair,
        Err(d) => {
            if has_flag(args, "--json") {
                println!("{}", diagnostic_json(&d));
            }
            return Err(d.to_string());
        }
    };
    if has_flag(args, "--json") {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "ok": true,
                "language": detect_language(&src),
                "mode": report.mode,
                "statements": program.body.len(),
                "nodes": report.nodes,
                "functions": report.functions,
                "capabilities": capabilities_json(&report),
                "warnings": report.warnings,
            }))
            .unwrap()
        );
    } else {
        println!(
            "ok: mode {}, {} statements, {} node(s), {} function(s), language {}",
            report.mode,
            program.body.len(),
            report.nodes.len(),
            report.functions.len(),
            detect_language(&src)
        );
    }
    Ok(())
}

/// Each unit's capabilities as JSON: the program's own statements, then each
/// function and agent, with what it declares (`null`: not written, so the mode
/// alone bounds it) and what it needs, each need with the calls that reach it.
fn capabilities_json(report: &uol_core::sema::Report) -> serde_json::Value {
    serde_json::Value::Array(
        report
            .capabilities
            .iter()
            .map(|unit| {
                let needs: serde_json::Map<String, serde_json::Value> =
                    unit.inferred.iter().map(|(cap, via)| (cap.clone(), json!(via))).collect();
                json!({
                    "kind": unit.kind,
                    "name": unit.name,
                    "line": unit.line,
                    "declared": unit.declared,
                    "mode": unit.mode,
                    "needs": needs,
                    "zone": if unit.secure_zone { json!("secure") } else { serde_json::Value::Null },
                })
            })
            .collect(),
    )
}

fn cmd_ast(args: &[String]) -> Result<(), String> {
    let src = read_source(args)?;
    let (program, _) = analyze(&src).map_err(|d| d.to_string())?;
    println!("{}", program.to_canonical_string());
    Ok(())
}

fn cmd_describe(args: &[String]) -> Result<(), String> {
    let src = read_source(args)?;
    let (program, report) = analyze(&src).map_err(|d| d.to_string())?;
    println!("# UOL program description (machine-readable intent)");
    println!();
    println!("language: {}", detect_language(&src));
    println!("mode: {}", report.mode);
    println!(
        "nodes: {}",
        if report.nodes.is_empty() { "(none declared)".to_string() } else { report.nodes.join(", ") }
    );
    println!(
        "functions: {}",
        if report.functions.is_empty() { "(none)".to_string() } else { report.functions.join(", ") }
    );
    println!();
    // what each unit may do: a reviewer, or a model, reads this rather than
    // the whole program (deviations section 134)
    println!("## capabilities (declared / needed, and the calls that need each)");
    for unit in &report.capabilities {
        let who = match unit.kind {
            "program" => "program".to_string(),
            kind => format!("{} {}", kind, unit.name),
        };
        let declared = match &unit.declared {
            None => format!("nothing (mode {} bounds it)", unit.mode),
            Some(list) if list.is_empty() => "none".to_string(),
            Some(list) => list.join(", "),
        };
        let needed = if unit.inferred.is_empty() {
            "none".to_string()
        } else {
            unit.inferred.iter().map(|(cap, via)| format!("{} ({})", cap, via)).collect::<Vec<_>>().join(", ")
        };
        let zone = if unit.secure_zone { " [zone secure]" } else { "" };
        println!("{}{}: declared {}; needs {}", who, zone, declared, needed);
    }
    println!();
    println!("## canonical AST");
    println!("{}", serde_json::to_string(&program.to_json()).unwrap());
    Ok(())
}

/// `uol explorer`: an explorerlab configuration that reads exactly the nodes the
/// program declares. explorerlab holds no key; the file holds no credential.
fn cmd_explorer(args: &[String]) -> Result<(), String> {
    use sha2::{Digest, Sha256};
    let source = positional(args).ok_or_else(|| "usage: uol explorer <file.uol> [--out PATH]".to_string())?;
    let src = std::fs::read_to_string(&source).map_err(|e| format!("{}: {}", source, e))?;
    let (program, _report) = analyze(&src).map_err(|d| d.to_string())?;
    let digest: String = Sha256::digest(src.as_bytes()).iter().map(|b| format!("{:02x}", b)).collect();
    let name = std::path::Path::new(&source).file_name().and_then(|n| n.to_str()).unwrap_or(&source).to_string();
    let config = uol_core::explorer::config(&program, &name, &digest).map_err(|d| d.to_string())?;
    let text = serde_json::to_string_pretty(&config).unwrap() + "\n";
    match flag_value(args, "--out") {
        Some(path) => {
            std::fs::write(&path, &text).map_err(|e| format!("{}: {}", path, e))?;
            eprintln!("wrote {}: explorerlab serve --config {}", path, path);
        }
        None => print!("{}", text),
    }
    Ok(())
}

fn cmd_tokens(args: &[String]) -> Result<(), String> {
    let src = read_source(args)?;
    let toks = uol_core::lexer::lex(&src).map_err(|d| d.to_string())?;
    for t in toks {
        println!("{}:{}  {:?}", t.line, t.col, t.tok);
    }
    Ok(())
}

fn cmd_keywords() -> Result<(), String> {
    println!("canonical keyword   surface forms (en / fr / ar)");
    for (canon, forms) in uol_core::keyword::keyword_table() {
        println!("{:<18}  {}", canon, forms.join("  "));
    }
    println!();
    println!("canonical builtin   surface forms");
    for (canon, forms) in uol_core::keyword::builtin_table() {
        println!("{:<18}  {}", canon, forms.join("  "));
    }
    println!();
    println!("dotted type         surface forms (sugar: uol fmt prints the canonical form)");
    for (canon, forms) in uol_core::keyword::dotted_type_table() {
        let mut forms = forms.clone();
        if canon == "NODE" {
            forms.push("(every spelling of node)");
        }
        println!("{:<18}  {}", canon, forms.join("  "));
    }
    for (ty, method, forms) in uol_core::keyword::dotted_method_table() {
        println!("{:<18}  {}", format!("{}.{}", ty, method), forms.join("  "));
    }
    Ok(())
}

fn cmd_audit(args: &[String]) -> Result<(), String> {
    let sub = args.first().cloned().unwrap_or_default();
    if sub != "verify" {
        return Err("usage: uol audit verify <file.jsonl>".to_string());
    }
    let path = args.get(1).cloned().ok_or_else(|| "usage: uol audit verify <file.jsonl>".to_string())?;
    let text = std::fs::read_to_string(&path).map_err(|e| format!("{}: {}", path, e))?;
    let mut prev = "0".repeat(64);
    let mut count = 0usize;
    let mut kinds: std::collections::BTreeMap<String, usize> = std::collections::BTreeMap::new();
    for (index, line) in text.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        let mut value: serde_json::Value =
            serde_json::from_str(line).map_err(|e| format!("line {}: not JSON: {}", index + 1, e))?;
        let claimed = value
            .get("hash")
            .and_then(|h| h.as_str())
            .ok_or_else(|| format!("line {}: no hash", index + 1))?
            .to_string();
        let entry_prev = value.get("prev").and_then(|p| p.as_str()).unwrap_or("").to_string();
        if entry_prev != prev {
            return Err(format!(
                "line {}: chain broken - entry points at {} but the previous entry hashes to {}",
                index + 1,
                &entry_prev[..16.min(entry_prev.len())],
                &prev[..16]
            ));
        }
        if let Some(obj) = value.as_object_mut() {
            obj.remove("hash");
        }
        // serde_json's default map is sorted by key and compact, which is the
        // same canonical form the writer used
        let canonical = serde_json::to_string(&value).map_err(|e| e.to_string())?;
        use sha2::{Digest, Sha256};
        let mut hasher = Sha256::new();
        hasher.update(prev.as_bytes());
        hasher.update(canonical.as_bytes());
        let computed = hasher.finalize().iter().map(|b| format!("{:02x}", b)).collect::<String>();
        if computed != claimed {
            return Err(format!("line {}: entry was modified (hash mismatch)", index + 1));
        }
        let kind = value.get("kind").and_then(|k| k.as_str()).unwrap_or("?").to_string();
        *kinds.entry(kind).or_insert(0) += 1;
        prev = claimed;
        count += 1;
    }
    println!("ok: {} entries, chain intact, head {}", count, &prev[..16]);
    for (kind, n) in kinds {
        println!("  {}: {}", kind, n);
    }
    Ok(())
}

/// `uol attest`: a detached Ed25519 + ML-DSA-65 signature over a file, for the
/// records a build or a run leaves (the audit log, the SBOM).
fn cmd_attest(args: &[String]) -> Result<(), String> {
    let usage = "usage: uol attest sign <file> --key-file <seed>\n       uol attest verify <file> --trust <keys.txt> [--strict-pqc]";
    let sub = args.first().cloned().ok_or_else(|| usage.to_string())?;
    let path = args.get(1).cloned().ok_or_else(|| usage.to_string())?;
    let sidecar = sidecar_path(args)?;
    let mut backend = Sidecar::spawn(std::path::Path::new(&sidecar)).map_err(|d| d.to_string())?;
    match sub.as_str() {
        "sign" => {
            let key_file = flag_value(args, "--key-file").ok_or("uol attest sign needs --key-file <hex seed file>")?;
            let seed = std::fs::read_to_string(&key_file).map_err(|e| format!("{}: {}", key_file, e))?;
            let out = backend
                .call("attest.sign", json!({"path": path, "seed": seed.trim()}))
                .map_err(|d| d.to_string())?;
            println!("signed: {} (sha256 {})", out["signed"].as_str().unwrap_or("?"), out["sha256"].as_str().unwrap_or("?"));
            println!("signed with Ed25519 and ML-DSA-65 (FIPS 204); trust line for readers:");
            println!("{}", out["trust_line"].as_str().unwrap_or("?"));
            Ok(())
        }
        "verify" => {
            let trust = flag_value(args, "--trust").ok_or("uol attest verify needs --trust <file of trusted keys>")?;
            let strict = args.iter().any(|a| a == "--strict-pqc");
            let out = backend
                .call("attest.verify", json!({"path": path, "trust": trust, "strict_pqc": strict}))
                .map_err(|d| d.to_string())?;
            println!(
                "verified: {} (sha256 {}), signed by {}",
                path,
                out["sha256"].as_str().unwrap_or("?"),
                out["public_key"].as_str().unwrap_or("?")
            );
            println!(
                "post-quantum: {}",
                if out["post_quantum"] == "verified" {
                    "ML-DSA-65 signature verified against the trusted key"
                } else {
                    "ML-DSA-65 signature valid, but the trust file names no ML-DSA key for this signer"
                }
            );
            Ok(())
        }
        _ => Err(usage.to_string()),
    }
}

/// `uol frost`: a K-of-N Taproot key (FROST, RFC 9591) and the two signing
/// rounds, each on the machine that holds the share. No node is asked anything.
fn cmd_frost(args: &[String]) -> Result<(), String> {
    let usage = "usage: uol frost deal --chain btc-regtest --threshold K --count N --dir DIR\n       \
                 uol frost check <share.json|group.json>\n       \
                 uol frost dkg begin|round2|finish --dir DIR ...\n       \
                 uol frost finalize <group.json> <tx.psbt> [--out PATH]\n       \
                 uol frost nonce <share.json> <tx.psbt> [--out PATH]\n       \
                 uol frost sign <share.json> <tx.psbt> [--out PATH]";
    let sub = args.first().cloned().ok_or_else(|| usage.to_string())?;
    let sidecar = sidecar_path(args)?;
    let mut backend = Sidecar::spawn(std::path::Path::new(&sidecar)).map_err(|d| d.to_string())?;
    let number = |name: &str| -> Result<u64, String> {
        flag_value(args, name)
            .ok_or_else(|| format!("uol frost needs {} <number>", name))?
            .parse::<u64>()
            .map_err(|_| format!("{} is a whole number", name))
    };
    match sub.as_str() {
        "deal" => {
            let chain = flag_value(args, "--chain").ok_or("uol frost deal needs --chain (btc-regtest, btc-testnet, ...)")?;
            let dir = flag_value(args, "--dir").ok_or("uol frost deal needs --dir <new directory>")?;
            let params = json!({"chain": chain, "threshold": number("--threshold")?, "count": number("--count")?, "dir": dir});
            let out = backend.call("frost.deal", params).map_err(|d| d.to_string())?;
            println!(
                "a {}-of-{} FROST key on {}: {}",
                out["threshold"], out["count"], out["chain"].as_str().unwrap_or("?"), out["address"].as_str().unwrap_or("?")
            );
            println!("group key (for psbt's \"frost\"): {}", out["group_key"].as_str().unwrap_or("?"));
            println!("public file: {}", out["group"].as_str().unwrap_or("?"));
            for f in out["shares"].as_array().into_iter().flatten() {
                println!("share (secret, give it to one signer, then delete it here): {}", f.as_str().unwrap_or("?"));
            }
            Ok(())
        }
        "dkg" => {
            let step = args.get(1).cloned().ok_or_else(|| usage.to_string())?;
            let dir = flag_value(args, "--dir").ok_or("uol frost dkg needs --dir <this participant's directory>")?;
            // the files are every argument after the step that is not a flag or a flag's value
            let mut files = Vec::new();
            let mut i = 2;
            while i < args.len() {
                if args[i].starts_with("--") {
                    i += if args[i].contains('=') { 1 } else { 2 };
                    continue;
                }
                files.push(args[i].clone());
                i += 1;
            }
            match step.as_str() {
                "begin" => {
                    let chain = flag_value(args, "--chain").ok_or("uol frost dkg begin needs --chain")?;
                    let params = json!({"chain": chain, "threshold": number("--threshold")?, "count": number("--count")?,
                                        "identifier": number("--id")?, "dir": dir});
                    let out = backend.call("frost.dkg.begin", params).map_err(|d| d.to_string())?;
                    println!("participant {} of a {}-of-{} key on {}: step 1 done", out["identifier"], out["threshold"],
                             out["count"], out["chain"].as_str().unwrap_or("?"));
                    println!("send this public file to every other participant: {}", out["round1"].as_str().unwrap_or("?"));
                    println!("keep {} private: it holds this participant's secret until the key is made", dir);
                    Ok(())
                }
                "round2" => {
                    let out = backend.call("frost.dkg.round2", json!({"dir": dir, "files": files})).map_err(|d| d.to_string())?;
                    println!("participant {}: every proof of knowledge verifies; step 2 done", out["identifier"]);
                    println!("fingerprint of the round-1 files: {}", out["fingerprint"].as_str().unwrap_or("?"));
                    println!("compare it with every other participant by a channel you trust before you use the key");
                    for f in out["round2"].as_array().into_iter().flatten() {
                        println!("send to its recipient only (encrypted to them): {}", f.as_str().unwrap_or("?"));
                    }
                    Ok(())
                }
                "finish" => {
                    let out = backend.call("frost.dkg.finish", json!({"dir": dir, "files": files})).map_err(|d| d.to_string())?;
                    println!("participant {}: every share checked against its sender's commitment", out["identifier"]);
                    println!("a {}-of-{} FROST key on {}: {}", out["threshold"], out["count"],
                             out["chain"].as_str().unwrap_or("?"), out["address"].as_str().unwrap_or("?"));
                    println!("group key (for psbt's \"frost\"): {}", out["group_key"].as_str().unwrap_or("?"));
                    println!("fingerprint: {} (the same on every machine, or do not use this key)",
                             out["fingerprint"].as_str().unwrap_or("?"));
                    println!("share (secret, this participant's only): {}", out["share"].as_str().unwrap_or("?"));
                    Ok(())
                }
                _ => Err(usage.to_string()),
            }
        }
        "finalize" => {
            let group = args.get(1).cloned().ok_or_else(|| usage.to_string())?;
            let file = args.get(2).cloned().ok_or_else(|| usage.to_string())?;
            let text = std::fs::read_to_string(&file).map_err(|e| format!("{}: {}", file, e))?;
            let data: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(&group).map_err(|e| format!("{}: {}", group, e))?)
                .map_err(|_| format!("{} is not a UOL FROST group file", group))?;
            let chain = data["chain"].as_str().ok_or_else(|| format!("{} names no chain", group))?.to_string();
            let out = backend
                .call("frost.finalize", json!({"group": group, "chain": chain, "psbt": text.trim()}))
                .map_err(|d| d.to_string())?;
            let dest = flag_value(args, "--out").unwrap_or(file);
            std::fs::write(&dest, format!("{}\n", out["psbt"].as_str().unwrap_or(""))).map_err(|e| format!("{}: {}", dest, e))?;
            println!("complete: every share checked, the BIP-340 signature verifies; psbt written to {}", dest);
            println!("raw transaction: {}", out["raw_tx"].as_str().unwrap_or("?"));
            Ok(())
        }
        "check" => {
            let path = args.get(1).cloned().ok_or_else(|| usage.to_string())?;
            let out = backend.call("frost.check", json!({"path": path})).map_err(|d| d.to_string())?;
            let who = match out.get("identifier") {
                Some(i) => format!("share {} of", i),
                None => "the public file of".to_string(),
            };
            println!(
                "consistent: {} a {}-of-{} key on {}, {}",
                who, out["threshold"], out["count"], out["chain"].as_str().unwrap_or("?"), out["address"].as_str().unwrap_or("?")
            );
            Ok(())
        }
        "nonce" | "sign" => {
            let share = args.get(1).cloned().ok_or_else(|| usage.to_string())?;
            let file = args.get(2).cloned().ok_or_else(|| usage.to_string())?;
            let text = std::fs::read_to_string(&file).map_err(|e| format!("{}: {}", file, e))?;
            let data: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(&share).map_err(|e| format!("{}: {}", share, e))?)
                .map_err(|_| format!("{} is not a UOL FROST share file", share))?;
            let chain = data["chain"].as_str().ok_or_else(|| format!("{} names no chain", share))?.to_string();
            let params = json!({"round": sub, "share": share, "chain": chain, "psbt": text.trim()});
            let out = backend.call("frost.round", params).map_err(|d| d.to_string())?;
            let dest = flag_value(args, "--out").unwrap_or(file);
            std::fs::write(&dest, format!("{}\n", out["psbt"].as_str().unwrap_or(""))).map_err(|e| format!("{}: {}", dest, e))?;
            let signers: Vec<String> = out["signers"].as_array().into_iter().flatten().map(|v| v.to_string()).collect();
            println!("signer {}: {} on {}", out["identifier"], if sub == "nonce" { "commitments added" } else { "share added" }, chain);
            println!("signing set so far: {} (needs {})", signers.join(", "), data["threshold"]);
            println!("fee {} sats; outputs:", out["fee"].as_str().unwrap_or("?"));
            for o in out["outputs"].as_array().into_iter().flatten() {
                println!(
                    "  {} {} sats{}",
                    o["address"].as_str().unwrap_or("?"),
                    o["value"].as_str().unwrap_or("?"),
                    if o["change"] == true { " (change)" } else { "" }
                );
            }
            println!("psbt written to {}", dest);
            if out["complete"] == true {
                println!("complete: every share checked, the BIP-340 signature verifies");
                println!("raw transaction: {}", out["raw_tx"].as_str().unwrap_or("?"));
            } else if sub == "sign" {
                let waiting: Vec<String> = out["waiting_for"].as_array().into_iter().flatten().map(|v| v.to_string()).collect();
                println!("waiting for the shares of: {}", waiting.join(", "));
            }
            Ok(())
        }
        _ => Err(usage.to_string()),
    }
}

/// The positional arguments after the first `skip`, leaving out flags and their values.
fn positionals_after(args: &[String], skip: usize) -> Vec<String> {
    let mut out = Vec::new();
    let mut i = skip;
    while i < args.len() {
        if args[i].starts_with("--") {
            i += if args[i].contains('=') { 1 } else { 2 };
            continue;
        }
        out.push(args[i].clone());
        i += 1;
    }
    out
}

/// `uol psbt combine`: the copies of one PSBT that signers filled in parallel,
/// merged into one (BIP-174's combiner). No key and no node.
fn cmd_psbt(args: &[String]) -> Result<(), String> {
    let usage = "usage: uol psbt combine <a.psbt> <b.psbt> ... --out PATH";
    if args.first().map(String::as_str) != Some("combine") {
        return Err(usage.to_string());
    }
    let dest = flag_value(args, "--out").ok_or("uol psbt combine needs --out <path for the combined PSBT>")?;
    let files = positionals_after(args, 1);
    let mut texts = Vec::new();
    for f in &files {
        texts.push(std::fs::read_to_string(f).map_err(|e| format!("{}: {}", f, e))?.trim().to_string());
    }
    let sidecar = sidecar_path(args)?;
    let mut backend = Sidecar::spawn(std::path::Path::new(&sidecar)).map_err(|d| d.to_string())?;
    let out = backend.call("psbt.combine", json!({"psbts": texts})).map_err(|d| d.to_string())?;
    std::fs::write(&dest, format!("{}\n", out["psbt"].as_str().unwrap_or(""))).map_err(|e| format!("{}: {}", dest, e))?;
    println!("combined {} copies of one PSBT ({} inputs) into {}", out["copies"], out["inputs"], dest);
    if out["complete"] == true {
        println!("complete: every MuSig2 partial signature checked, the signature verifies");
        println!("raw transaction: {}", out["raw_tx"].as_str().unwrap_or("?"));
    }
    Ok(())
}

/// With `--require-locked-memory` or `UOL_REQUIRE_MLOCK=1`, a program that
/// signs does not start unless the memory for seeds and shares is locked.
fn require_locked_memory() -> Result<(), String> {
    if !uol_signer::locked::required() {
        return Ok(());
    }
    let st = uol_signer::locked::status();
    if st.locked {
        return Ok(());
    }
    Err(format!(
        "{}: refusing to start signing: locked memory is required, and the memory for seeds and shares could not be locked ({})\n  hint: raise the locked-memory limit (ulimit -l, or LimitMEMLOCK= in a systemd unit), or run without --require-locked-memory",
        uol_signer::locked::REFUSAL,
        st.detail
    ))
}

fn cmd_doctor(args: &[String]) -> Result<(), String> {
    // this process first: whether the secrets the signer keeps stay out of swap
    println!("{}", uol_signer::locked::status().line());
    let config = load_nodes(args)?;
    if config.is_empty() {
        return Err("no nodes configured; pass --nodes nodes.toml".to_string());
    }
    let path = sidecar_path(args)?;
    let mut backend = Sidecar::spawn(&path).map_err(|d| d.to_string())?;
    for n in &config {
        let mut urls = n.urls.clone();
        urls.extend(n.fallback.iter().cloned());
        let params = json!({"urls": urls, "timeout": 3.0});
        match backend.call("node.probe", params) {
            Ok(v) => println!("{} [{}] {}", n.name, n.chain, v),
            Err(d) => println!("{} [{}] unreachable: {}", n.name, n.chain, d),
        }
    }
    Ok(())
}
