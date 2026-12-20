use std::path::{Path, PathBuf};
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
  uol tokens <file.uol>   print the token stream (proves the lexer is language-blind)
  uol keywords            print the keyword table in every supported language
  uol doctor              [--nodes nodes.toml] ask each configured node what it is
  uol version

Exit codes: 0 ok, 1 program error, 2 usage error.";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() {
        eprintln!("{}", USAGE);
        return ExitCode::from(2);
    }
    let cmd = args[0].clone();
    let rest = &args[1..];
    let result = match cmd.as_str() {
        "run" => cmd_run(rest),
        "check" => cmd_check(rest),
        "ast" => cmd_ast(rest),
        "describe" => cmd_describe(rest),
        "tokens" => cmd_tokens(rest),
        "keywords" => cmd_keywords(),
        "doctor" => cmd_doctor(rest),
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
            ExitCode::from(1)
        }
    }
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

fn cmd_run(args: &[String]) -> Result<(), String> {
    let src = read_source(args)?;
    let config = load_nodes(args)?;
    let (program, _report) = analyze(&src).map_err(|d| d.to_string())?;
    let language = flag_value(args, "--lang").unwrap_or_else(|| "auto".to_string());
    let detected = if language == "auto" { detect_language(&src) } else { language.as_str() };
    let path = sidecar_path(args)?;
    let mut backend = Sidecar::spawn(&path).map_err(|d| d.to_string())?;
    let script = backend.script().to_string();
    let mut interp = Interp::new(&mut backend, &config);
    interp.run(&program).map_err(|d| d.to_string())?;
    if has_flag(args, "--json") {
        let payload = json!({
            "ok": true,
            "language": detected,
            "sidecar": script,
            "output": interp.output,
        });
        println!("{}", serde_json::to_string_pretty(&payload).unwrap());
    } else {
        for line in &interp.output {
            println!("{}", line);
        }
    }
    Ok(())
}

fn cmd_check(args: &[String]) -> Result<(), String> {
    let src = read_source(args)?;
    let (program, report) = analyze(&src).map_err(|d| d.to_string())?;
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
    println!("## canonical AST");
    println!("{}", serde_json::to_string(&program.to_json()).unwrap());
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
    Ok(())
}

fn cmd_doctor(args: &[String]) -> Result<(), String> {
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
