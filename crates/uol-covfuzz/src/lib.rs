//! The targets of the coverage-guided fuzzer: UOL's own readers of input it did
//! not write. Each one takes a byte string and must either read it or refuse it
//! with an error value; a panic, an abort, a stack overflow, an allocation past
//! the limit or a run past the time limit is a finding.
//!
//! This library is compiled with LLVM's SanitizerCoverage (tools/covfuzz.py adds
//! the flags), as are uol-core, uol-signer and uol-abi; the loop in `main.rs`
//! is not, so the coverage it reads is the targets' and not its own.

use std::path::Path;

use serde_json::{json, Value as J};

// The language server is part of the `uol` binary, which has no library; its
// one file is compiled here too, so a whole session of messages can be fed to
// it. `run` (stdio) is not used here.
#[allow(dead_code)]
#[path = "../../uol-cli/src/lsp.rs"]
mod lsp;

// The debug adapter likewise (deviations section 137): a whole session of
// framed requests, read by the language server's reader, runs a fixed program.
#[allow(dead_code)]
#[path = "../../uol-cli/src/dap.rs"]
mod dap;

/// One reader of untrusted input.
pub struct Target {
    pub name: &'static str,
    /// what the input is, in a few words
    pub about: &'static str,
    pub run: fn(&[u8]),
    /// valid samples, read from the repository at `root`
    pub seeds: fn(&Path) -> Vec<Vec<u8>>,
    /// tokens of the input's grammar the mutator inserts whole
    pub dict: fn() -> Vec<Vec<u8>>,
    /// inputs are kept to this length
    pub max_len: usize,
    /// the stack the target runs on: the one its real caller gives it
    pub stack: usize,
}

/// The stack `uol` runs everything on (its main thread spawns one this size).
const UOL_STACK: usize = uol_core::interp::STACK_BYTES;
/// The stack of a process's main thread on Linux: uol-signer reads requests there.
const MAIN_STACK: usize = 8 << 20;

pub fn targets() -> Vec<Target> {
    vec![
        Target { name: "parse", about: "UOL source text: lexer and parser", run: run_parse, seeds: uol_sources, dict: uol_dict, max_len: 8192, stack: UOL_STACK },
        Target { name: "analyze", about: "UOL source text: parser, standard agents, checks", run: run_analyze, seeds: uol_sources, dict: uol_dict, max_len: 8192, stack: UOL_STACK },
        Target { name: "fmt", about: "UOL source text through `uol fmt`: the printed program parses back to the same program", run: run_fmt, seeds: uol_sources, dict: uol_dict, max_len: 8192, stack: UOL_STACK },
        Target { name: "lsp", about: "a language server session: framed JSON-RPC messages", run: run_lsp, seeds: lsp_seeds, dict: lsp_dict, max_len: 16384, stack: UOL_STACK },
        Target { name: "dap", about: "a debug adapter session: framed DAP requests driving a fixed program", run: run_dap, seeds: dap_seeds, dict: dap_dict, max_len: 16384, stack: UOL_STACK },
        Target { name: "abi", about: "the C ABI: a module's source, or a call's JSON arguments", run: run_abi, seeds: abi_seeds, dict: json_dict, max_len: 8192, stack: MAIN_STACK },
        Target { name: "address", about: "an address literal for a chain (Bech32, Base58Check, EIP-55, Solana)", run: run_address, seeds: address_seeds, dict: address_dict, max_len: 512, stack: MAIN_STACK },
        Target { name: "nodes", about: "a nodes.toml file", run: run_nodes, seeds: nodes_seeds, dict: nodes_dict, max_len: 4096, stack: UOL_STACK },
        Target { name: "signer-text", about: "a derivation path, hex, a BIP-39 phrase or a SLIP-39 share", run: run_signer_text, seeds: signer_text_seeds, dict: signer_dict, max_len: 2048, stack: MAIN_STACK },
        Target { name: "slip39", about: "a set of SLIP-39 shares to combine", run: run_slip39, seeds: slip39_seeds, dict: signer_dict, max_len: 4096, stack: MAIN_STACK },
        Target { name: "signer", about: "one request line of uol-signer's protocol", run: run_signer, seeds: signer_seeds, dict: signer_dict, max_len: 4096, stack: MAIN_STACK },
        Target { name: "pqbox", about: "a post-quantum box to open, or a vault key to seal to", run: run_pqbox, seeds: pqbox_seeds, dict: json_dict, max_len: 8192, stack: MAIN_STACK },
        Target { name: "beacon", about: "a beacon node's light client bootstrap and updates (JSON)", run: run_beacon, seeds: beacon_seeds, dict: json_dict, max_len: 1 << 18, stack: MAIN_STACK },
    ]
}

fn text(data: &[u8]) -> std::borrow::Cow<'_, str> {
    String::from_utf8_lossy(data)
}

// ------------------------------------------------------------------ seeds

/// Every file under `dir` (recursively) whose name ends with one of `exts`.
fn files(root: &Path, dir: &str, exts: &[&str]) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    let mut stack = vec![root.join(dir)];
    let mut paths = Vec::new();
    while let Some(d) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&d) else { continue };
        for e in entries.flatten() {
            let p = e.path();
            if p.is_dir() {
                stack.push(p);
            } else if exts.iter().any(|x| p.to_string_lossy().ends_with(x)) {
                paths.push(p);
            }
        }
    }
    paths.sort();
    for p in paths {
        if let Ok(b) = std::fs::read(&p) {
            out.push(b);
        }
    }
    out
}

fn uol_sources(root: &Path) -> Vec<Vec<u8>> {
    let mut out = files(root, "examples", &[".uol"]);
    out.extend(files(root, "crates/uol-core/src/stdlib", &[".uol"]));
    out.extend(files(root, "fuzz/cases", &[".uol"]));
    out
}

fn uol_dict() -> Vec<Vec<u8>> {
    let mut out: Vec<Vec<u8>> = Vec::new();
    for (canon, surfaces) in uol_core::keyword::keyword_table().into_iter().chain(uol_core::keyword::builtin_table()) {
        out.push(canon.as_bytes().to_vec());
        for s in surfaces {
            out.push(s.as_bytes().to_vec());
        }
    }
    // the dotted constructors (issue #6), sugar the parser rewrites
    for (_, surfaces) in uol_core::keyword::dotted_type_table() {
        for s in surfaces {
            out.push(s.as_bytes().to_vec());
        }
    }
    for (_, _, surfaces) in uol_core::keyword::dotted_method_table() {
        for s in surfaces {
            out.push(s.as_bytes().to_vec());
        }
    }
    // the declared types that check their contents (deviations sections 132, 136)
    for s in [": Address[btc-regtest]", ": Address[eth-sepolia]", "Address[", ": ChainId", ": Signature", ": FeeRate", ": Amount"] {
        out.push(s.as_bytes().to_vec());
    }
    for s in [".rpc(", ".hardware()", ".seed_file(", ".deterministic(", ".software_export("] {
        out.push(s.as_bytes().to_vec());
    }
    for p in [
        "(", ")", "[", "]", "{", "}", ",", ":", ".", "->", "=", "==", "!=", "<", "<=", ">", ">=", "+", "-", "*", "/", "%",
        "\"", "\"\"", "'", "//", "/*", "*/", "\n", "\n  ", "#", "@", "@test-only", "0x", "1e309", "9223372036854775807",
        "-9223372036854775808", "0.5", "\\u{", "\\n", "end\n", " then\n", " do\n", "mode audit\n", "mode sign\n", "mode read\n",
    ] {
        out.push(p.as_bytes().to_vec());
    }
    out
}

fn json_dict() -> Vec<Vec<u8>> {
    ["{", "}", "[", "]", ",", ":", "\"", "null", "true", "false", "0", "-1", "1e309", "-0", "1.5", "18446744073709551616",
     "\"0x\"", "\\u0000", "\\ud800", "[[[[[[[[", "{\"\":"]
        .iter()
        .map(|s| s.as_bytes().to_vec())
        .collect()
}

// ------------------------------------------------------------------ UOL source

fn run_parse(data: &[u8]) {
    let src = text(data);
    let _ = uol_core::parser::parse(&src);
    let _ = uol_core::lexer::lex_with_surfaces(&src);
}

fn run_analyze(data: &[u8]) {
    let src = text(data);
    let _ = uol_core::detect_language(&src);
    if let Ok((program, report)) = uol_core::analyze(&src) {
        // what `uol check` and `uol describe` print of a program that passed
        let _ = program.to_json();
        let _ = report.mode;
    }
}

/// `uol fmt`'s properties (docs/deviations.md, "uol fmt"), checked on every
/// source that parses: the printed text parses back to the same program, no
/// comment is lost or reordered, and printing the printed text changes nothing.
///
/// A comment that followed code on a statement's second or later line is
/// documented to be refused (`UOL-FMT-003`: the printer keeps a trailing comment
/// on a statement's first line only), so here only the comments' text and order
/// must survive, not where each one stood.
fn run_fmt(data: &[u8]) {
    let src = text(data);
    let Ok(program) = uol_core::parser::parse(&src) else { return };
    let Ok((_, comments, uses)) = uol_core::lexer::lex_with_surfaces(&src) else { return };
    for surfaces in [uol_core::print::Surfaces::new(&uses), uol_core::print::Surfaces::empty()] {
        let formatted = uol_core::print::program_with(&program, &comments, &surfaces);
        let reparsed = match uol_core::parser::parse(&formatted) {
            Ok(p) => p,
            Err(d) => panic!("UOL-FMT-001: the formatter produced text that does not parse: {}", d),
        };
        assert!(reparsed.to_json() == program.to_json(), "UOL-FMT-001: the formatter changed the program");
        let (_, after, uses_after) = uol_core::lexer::lex_with_surfaces(&formatted).expect("the formatted text lexes");
        let kept: Vec<&str> = comments.iter().map(|c| c.text.as_str()).collect();
        let back: Vec<&str> = after.iter().map(|c| c.text.as_str()).collect();
        assert!(kept == back, "UOL-FMT-003: formatting lost or reordered a comment");
        let moved = comments.iter().zip(&after).any(|(a, b)| a.trailing != b.trailing);
        if !moved && !mixes_languages_on_a_line(&uses) {
            let again = uol_core::print::program_with(&reparsed, &after, &uol_core::print::Surfaces::new(&uses_after));
            assert!(again == formatted, "formatting the formatted text changed it: printing is not idempotent");
        }
    }
}

/// Whether a line holds keywords written in two human languages. The printer
/// picks a block's closing keyword from the languages on its header's line
/// (`if x == 1 alors` ... `fin`), and on such a line that is a guess that the
/// second formatting can make differently once statements are on lines of
/// their own: a documented limit (docs/deviations.md section 131), so the
/// idempotence check leaves these sources out.
fn mixes_languages_on_a_line(uses: &[uol_core::lexer::KeywordUse]) -> bool {
    let english: std::collections::HashMap<&str, &str> = uol_core::keyword::keyword_table()
        .into_iter()
        .chain(uol_core::keyword::builtin_table())
        .filter_map(|(canon, forms)| forms.first().map(|f| (canon, *f)))
        .collect();
    let mut by_line: std::collections::HashMap<usize, (bool, bool)> = std::collections::HashMap::new();
    for u in uses {
        let e = by_line.entry(u.line).or_default();
        if english.get(u.canonical).map(|f| *f == u.surface).unwrap_or(true) {
            e.0 = true;
        } else {
            e.1 = true;
        }
    }
    by_line.values().any(|(en, other)| *en && *other)
}

// ------------------------------------------------------------------ language server

fn frame(body: &J) -> Vec<u8> {
    let b = body.to_string();
    let mut out = format!("Content-Length: {}\r\n\r\n", b.len()).into_bytes();
    out.extend_from_slice(b.as_bytes());
    out
}

fn lsp_seeds(root: &Path) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    let sources = files(root, "examples", &[".uol"]);
    for (i, src) in sources.iter().take(12).enumerate() {
        let text = String::from_utf8_lossy(src).to_string();
        let uri = format!("file:///w/{}.uol", i);
        let locale = ["en", "fr", "ar-MA"][i % 3];
        let mut session = Vec::new();
        session.extend(frame(&json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"locale": locale}})));
        session.extend(frame(&json!({"jsonrpc": "2.0", "method": "initialized", "params": {}})));
        session.extend(frame(&json!({"jsonrpc": "2.0", "method": "textDocument/didOpen",
            "params": {"textDocument": {"uri": uri, "text": text}}})));
        session.extend(frame(&json!({"jsonrpc": "2.0", "id": 2, "method": "textDocument/hover",
            "params": {"textDocument": {"uri": uri}, "position": {"line": i % 7, "character": i % 5}}})));
        session.extend(frame(&json!({"jsonrpc": "2.0", "id": 3, "method": "textDocument/formatting",
            "params": {"textDocument": {"uri": uri}}})));
        session.extend(frame(&json!({"jsonrpc": "2.0", "method": "textDocument/didChange",
            "params": {"textDocument": {"uri": uri}, "contentChanges": [{"text": "let x = 1\nprint(x)\n"}]}})));
        session.extend(frame(&json!({"jsonrpc": "2.0", "id": 4, "method": "uol/language", "params": {"textDocument": {"uri": uri}}})));
        session.extend(frame(&json!({"jsonrpc": "2.0", "id": 5, "method": "shutdown"})));
        session.extend(frame(&json!({"jsonrpc": "2.0", "method": "exit"})));
        out.push(session);
    }
    out
}

fn lsp_dict() -> Vec<Vec<u8>> {
    let mut out = json_dict();
    for s in ["Content-Length: ", "content-length:", "\r\n\r\n", "\r\n", "textDocument/hover", "textDocument/didOpen",
              "textDocument/didChange", "textDocument/formatting", "uol/language", "initialize", "\"position\"",
              "\"line\"", "\"character\"", "4294967296", "\"locale\""] {
        out.push(s.as_bytes().to_vec());
    }
    out.extend(uol_dict());
    out
}

fn run_lsp(data: &[u8]) {
    let mut input = data;
    let mut out = Vec::new();
    let _ = lsp::serve(&mut input, &mut out);
}

// ------------------------------------------------------------------ DAP

/// The program every fuzzed debug session launches, whatever path it names:
/// a function, a loop, a secret, and a refusal at its end, so stops, scopes,
/// the scrubbing and the exception stop are all reachable. It calls no node.
const DAP_PROGRAM: &str = "mode audit\nfn square(n: int) -> int\n  let r = n * n\n  return r\nend\nlet total = 0\nfor i in range(1, 4) do\n  total = total + square(i)\nend\nsecure {\n  @secret let s = \"a secret that is long\"\n  print(s)\n}\nprint(total)\nprint(10 / (total - 14))\n";

struct NoNode;

impl uol_core::sidecar::Backend for NoNode {
    fn call(&mut self, method: &str, _params: J) -> uol_core::diag::Result<J> {
        Err(uol_core::diag::Diagnostic::new("UOL-BIND-005", format!("{} needs the sidecar", method), 1, 1))
    }
}

struct FixedProgram;

impl dap::Launcher for FixedProgram {
    fn load(&mut self, _program: &str, _args: &J) -> Result<dap::Loaded, String> {
        Ok(dap::Loaded { source: DAP_PROGRAM.to_string(), backend: Box::new(NoNode), nodes: Vec::new() })
    }
}

fn dap_request(seq: i64, command: &str, arguments: J) -> Vec<u8> {
    frame(&json!({"seq": seq, "type": "request", "command": command, "arguments": arguments}))
}

fn dap_seeds(_root: &Path) -> Vec<Vec<u8>> {
    let scripts: Vec<Vec<(&str, J)>> = vec![
        vec![("continue", json!({"threadId": 1})), ("stackTrace", json!({"threadId": 1})), ("scopes", json!({"frameId": 0})),
             ("variables", json!({"variablesReference": 1})), ("variables", json!({"variablesReference": 2})),
             ("stepIn", json!({"threadId": 1})), ("stackTrace", json!({"threadId": 1, "startFrame": 1, "levels": 1})),
             ("evaluate", json!({"expression": "n", "context": "hover"})), ("stepOut", json!({"threadId": 1})),
             ("next", json!({"threadId": 1})), ("continue", json!({"threadId": 1})), ("stackTrace", json!({})),
             ("continue", json!({})), ("disconnect", json!({}))],
        vec![("next", json!({})), ("next", json!({})), ("evaluate", json!({"expression": "total + 1"})),
             ("pause", json!({})), ("setBreakpoints", json!({"source": {"path": "/elsewhere.uol"}, "breakpoints": [{"line": 2}]})),
             ("terminate", json!({})), ("disconnect", json!({}))],
        vec![("continue", json!({})), ("evaluate", json!({"expression": "s"})), ("continue", json!({})),
             ("scopes", json!({"frameId": 0})), ("variables", json!({"variablesReference": 1})), ("continue", json!({})),
             ("threads", json!({})), ("frobnicate", json!({})), ("disconnect", json!({}))],
    ];
    let mut out = Vec::new();
    for (i, script) in scripts.into_iter().enumerate() {
        let mut session = Vec::new();
        let locale = ["en-US", "fr", "ar"][i % 3];
        session.extend(dap_request(1, "initialize", json!({"adapterID": "uol", "locale": locale})));
        session.extend(dap_request(2, "launch", json!({"program": "p.uol", "stopOnEntry": i != 2})));
        session.extend(dap_request(3, "setBreakpoints", json!({"source": {"path": "p.uol"},
            "breakpoints": [{"line": 8}, {"line": 4}, {"line": 12}, {"line": 9}]})));
        session.extend(dap_request(4, "configurationDone", json!({})));
        for (k, (command, args)) in script.into_iter().enumerate() {
            session.extend(dap_request(5 + k as i64, command, args));
        }
        out.push(session);
    }
    let mut plain = Vec::new();
    plain.extend(dap_request(1, "initialize", json!({})));
    plain.extend(dap_request(2, "launch", json!({"program": "p.uol", "noDebug": true})));
    plain.extend(dap_request(3, "configurationDone", json!({})));
    plain.extend(dap_request(4, "disconnect", json!({})));
    out.push(plain);
    out
}

fn dap_dict() -> Vec<Vec<u8>> {
    let mut out = json_dict();
    for s in ["Content-Length: ", "\r\n\r\n", "\"request\"", "\"seq\"", "\"command\"", "\"arguments\"", "initialize",
              "launch", "setBreakpoints", "setExceptionBreakpoints", "configurationDone", "threads", "stackTrace", "scopes",
              "variables", "evaluate", "continue", "next", "stepIn", "stepOut", "pause", "terminate", "disconnect", "attach",
              "\"program\"", "\"stopOnEntry\"", "\"noDebug\"", "\"breakpoints\"", "\"line\"", "\"lines\"",
              "\"source\"", "\"path\"", "\"frameId\"", "\"variablesReference\"", "\"expression\"", "\"startFrame\"",
              "\"levels\"", "\"locale\""] {
        out.push(s.as_bytes().to_vec());
    }
    out
}

fn run_dap(data: &[u8]) {
    let inbox = dap::Inline { input: std::io::Cursor::new(data.to_vec()) };
    let _ = dap::serve(Box::new(inbox), Box::new(std::io::sink()), Box::new(FixedProgram));
}

// ------------------------------------------------------------------ C ABI

const MODULE: &str = include_str!("../../../examples/bindings.uol");

/// The example module, loaded once: the ABI's calls are fuzzed against it.
fn module() -> (usize, Vec<String>) {
    use std::sync::OnceLock;
    static M: OnceLock<(usize, Vec<String>)> = OnceLock::new();
    M.get_or_init(|| unsafe {
        let m = uol_abi::uol_module_new(MODULE.as_ptr() as *const std::os::raw::c_char, MODULE.len());
        assert!(!m.is_null(), "examples/bindings.uol loads");
        let p = uol_abi::uol_module_functions(m);
        let list: J = serde_json::from_str(std::ffi::CStr::from_ptr(p).to_str().unwrap()).unwrap();
        uol_abi::uol_string_free(p);
        let names = list["functions"].as_array().unwrap().iter().map(|f| f["name"].as_str().unwrap().to_string()).collect();
        (m as usize, names)
    })
    .clone()
}

fn abi_seeds(root: &Path) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    for args in ["[2, 3]", "[\"ana\"]", "[[1, 2, 3]]", "[-1]", "[0]", "[[1.5, 2]]", "[{\"a\": [null, true]}]", "[]"] {
        for sel in 0..8u8 {
            let mut v = vec![sel * 2];
            v.extend_from_slice(args.as_bytes());
            out.push(v);
        }
    }
    for src in files(root, "examples", &[".uol"]).into_iter().take(20) {
        let mut v = vec![1u8];
        v.extend(src);
        out.push(v);
    }
    out
}

fn run_abi(data: &[u8]) {
    let Some((&sel, rest)) = data.split_first() else { return };
    unsafe {
        if sel & 1 == 1 {
            // a module's source, as a host hands it to uol_module_new
            let m = uol_abi::uol_module_new(rest.as_ptr() as *const std::os::raw::c_char, rest.len());
            if m.is_null() {
                let e = uol_abi::uol_last_error();
                uol_abi::uol_string_free(e);
                return;
            }
            uol_abi::uol_string_free(uol_abi::uol_module_functions(m));
            uol_abi::uol_string_free(uol_abi::uol_module_mode(m));
            uol_abi::uol_module_free(m);
        } else {
            let (m, names) = module();
            let name = &names[(sel as usize >> 1) % names.len()];
            let (Ok(c_name), Ok(c_args)) = (std::ffi::CString::new(name.as_str()), std::ffi::CString::new(rest)) else { return };
            let p = uol_abi::uol_module_call(m as *mut uol_abi::Module, c_name.as_ptr(), c_args.as_ptr());
            uol_abi::uol_string_free(p);
        }
    }
}

// ------------------------------------------------------------------ addresses

const CHAINS: &[&str] = &[
    "btc", "btc-testnet", "btc-regtest", "ltc", "ltc-testnet", "ltc-regtest", "doge", "doge-testnet", "doge-regtest",
    "eth", "bnb", "polygon", "arbitrum", "optimism", "base", "avalanche", "sol", "btc-signet", "eth-sepolia", "xyz",
];

const KNOWN: &[&str] = &[
    "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq",
    "0x70997970C51812dc3A010C7d01b50e0d17dc79C8",
    "1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN2",
    "4Nd1mBQtrMJVYVfKf2PJy9NZUZdTAsp7D4xWLs4gDB4T",
];

/// Every word of the repository's examples and tests that is a valid address of
/// some chain, prefixed by that chain's index: the seeds are checked, not typed.
fn address_seeds(root: &Path) -> Vec<Vec<u8>> {
    let mut words: Vec<String> = KNOWN.iter().map(|s| s.to_string()).collect();
    let mut sources = files(root, "examples", &[".uol"]);
    sources.extend(files(root, "tests", &["test_address.py", "test_tx_safety.py", "test_e2e.py"]));
    for f in sources {
        for w in String::from_utf8_lossy(&f).split(|c: char| !c.is_ascii_alphanumeric()) {
            if (25..=90).contains(&w.len()) {
                words.push(w.to_string());
            }
        }
    }
    words.sort();
    words.dedup();
    let mut out = Vec::new();
    for w in &words {
        for (i, chain) in CHAINS.iter().enumerate() {
            if matches!(uol_core::address::validate(chain, w, false), Ok(Some(_))) {
                let mut v = vec![i as u8];
                v.extend_from_slice(w.as_bytes());
                out.push(v);
            }
        }
    }
    out
}

fn address_dict() -> Vec<Vec<u8>> {
    ["bc1", "tb1", "bcrt1", "ltc1", "tltc1", "rltc1", "0x", "0X", "1", "q", "p", "qqqqqq", "BC1", "11111111"]
        .iter()
        .map(|s| s.as_bytes().to_vec())
        .collect()
}

fn run_address(data: &[u8]) {
    let Some((&sel, rest)) = data.split_first() else { return };
    let chain = CHAINS[(sel & 0x7f) as usize % CHAINS.len()];
    let strict = sel & 0x80 != 0;
    let addr = text(rest);
    let _ = uol_core::address::validate(chain, &addr, strict);
    let _ = uol_core::address::bech32_decode(&addr);
    let _ = uol_core::address::b58decode(&addr);
    let _ = uol_core::address::split_chain(&addr);
    let known: Vec<String> = KNOWN.iter().map(|s| s.to_string()).collect();
    let _ = uol_core::address::lookalikes(&addr, &known);
}

// ------------------------------------------------------------------ nodes.toml

fn nodes_seeds(root: &Path) -> Vec<Vec<u8>> {
    let mut out = files(root, ".", &["nodes.toml"]);
    out.extend(files(root, "examples", &[".toml"]));
    out.extend(files(root, "tests", &[".toml"]));
    out.truncate(64);
    out
}

fn nodes_dict() -> Vec<Vec<u8>> {
    ["[node.", "]", "chain = ", "network = ", "urls = ", "fallback = ", "\"", "[", "]", ",", "#", "\n", "=", "\"http://127.0.0.1:8545\""]
        .iter()
        .map(|s| s.as_bytes().to_vec())
        .collect()
}

fn run_nodes(data: &[u8]) {
    let _ = uol_core::nodes::parse(&text(data));
}

// ------------------------------------------------------------------ signer

const PHRASE: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
const SEED_HEX: &str = "5eb00bbddcf069084889a8ab9155568165f5c453ccb85e70811aaed6f6da5fc19a5ac40b389cd370d086206dec8aa6c43daea6690f20ad3d8d48b2d2ce9e38e4";

fn slip39_vectors(root: &Path) -> Vec<Vec<String>> {
    let Ok(raw) = std::fs::read_to_string(root.join("tests/vectors/slip39/vectors.json")) else { return Vec::new() };
    let Ok(J::Array(cases)) = serde_json::from_str::<J>(&raw) else { return Vec::new() };
    cases
        .iter()
        .filter_map(|c| c[1].as_array().map(|a| a.iter().filter_map(|m| m.as_str().map(str::to_string)).collect()))
        .collect()
}

fn signer_text_seeds(root: &Path) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    let mut add = |sel: u8, s: &str| {
        let mut v = vec![sel];
        v.extend_from_slice(s.as_bytes());
        out.push(v);
    };
    for p in ["m/44'/0'/0'/0/0", "m/84h/1h/0h/1/7", "M/0", "m", "m/2147483647'", "0/1/2"] {
        add(0, p);
    }
    for h in ["0x00ff", "deadbeef", SEED_HEX, ""] {
        add(1, h);
    }
    add(2, PHRASE);
    add(2, "legal winner thank year wave sausage worth useful legal winner thank yellow");
    for set in slip39_vectors(root).into_iter().take(12) {
        for m in set.iter().take(2) {
            add(3, m);
        }
    }
    add(4, "secp256k1");
    add(4, "ed25519");
    out
}

fn signer_dict() -> Vec<Vec<u8>> {
    let mut out = json_dict();
    for s in ["'", "h", "H", "/", "m/", "2147483648", "4294967295", "abandon ", "about", "academic ", "zoo ", "\"op\"",
              "secp256k1", "ed25519", "\"seed\"", "\"path\"", "\"curve\"", "\"private_key\"", "\"handle\"", "\"digest\""] {
        out.push(s.as_bytes().to_vec());
    }
    out
}

fn run_signer_text(data: &[u8]) {
    let Some((&sel, rest)) = data.split_first() else { return };
    let s = text(rest);
    match sel % 5 {
        0 => {
            if let Ok(path) = uol_signer::parse_path(&s) {
                let seed = uol_signer::unhex(SEED_HEX).unwrap();
                if path.len() <= 64 {
                    let _ = uol_signer::derive(&seed, &s, uol_signer::Curve::Secp256k1);
                    let _ = uol_signer::derive(&seed, &s, uol_signer::Curve::Ed25519);
                }
            }
        }
        1 => {
            let _ = uol_signer::unhex(&s);
        }
        2 => {
            let _ = uol_signer::bip39::entropy(&s);
            let _ = uol_signer::bip39::valid(&s);
        }
        3 => {
            if let Ok(share) = uol_signer::slip39::decode(&s) {
                let _ = uol_signer::slip39::encode(&share);
            }
        }
        _ => {
            let _ = uol_signer::Curve::parse(&s);
        }
    }
}

fn slip39_seeds(root: &Path) -> Vec<Vec<u8>> {
    slip39_vectors(root).into_iter().map(|set| set.join("\n").into_bytes()).collect()
}

fn run_slip39(data: &[u8]) {
    let s = text(data);
    let lines: Vec<&str> = s.lines().filter(|l| !l.trim().is_empty()).collect();
    let _ = uol_signer::slip39::combine(&lines, b"TREZOR");
}

fn signer_seeds(_root: &Path) -> Vec<Vec<u8>> {
    let key = "e8f32e723decf4051aefac8e2c93c9c5b214313817cdb01a1494b917c8436b35";
    let digest = "4b688df40bcedbe641ddb16ff0a1842d9c67ea1c3bf63f3e0471baa664531d1a";
    let reqs = vec![
        json!({"op": "version"}),
        json!({"op": "derive", "curve": "secp256k1", "path": "m/44'/60'/0'/0/0", "seed": SEED_HEX}),
        json!({"op": "derive", "curve": "ed25519", "path": "m/44'/501'/0'/0'", "seed": SEED_HEX}),
        json!({"op": "open", "mnemonic": PHRASE, "passphrase": ""}),
        json!({"op": "close", "handle": "seed-1"}),
        json!({"op": "derive", "curve": "secp256k1", "path": "m/0", "handle": "seed-1"}),
        json!({"op": "generate", "words": 12, "source": {"kind": "deterministic", "arg": "x", "test_only": true}}),
        json!({"op": "public_key", "curve": "secp256k1", "private_key": key}),
        json!({"op": "sign_ecdsa", "private_key": key, "digest": digest}),
        json!({"op": "sign_ed25519", "private_key": key, "message": "00ff"}),
        json!({"op": "taproot_key", "private_key": key}),
        json!({"op": "sign_schnorr", "private_key": key, "digest": digest, "aux": digest, "tweak": "taproot"}),
        json!({"op": "musig_nonce_gen", "private_key": key, "public_key": "02".to_string() + &"11".repeat(32), "rand": digest}),
        json!({"op": "mldsa_public_key", "seed": key}),
        json!({"op": "mldsa_sign", "seed": key, "message": "00", "context": ""}),
        json!({"op": "mldsa_verify", "public_key": "00", "message": "00", "signature": "00"}),
        json!({"op": "slip39_split", "secret": "bb54aac4b89dc868ba37d9cc21b2cece", "random": "00".repeat(64),
               "group_threshold": 1, "groups": [[2, 3]], "iteration_exponent": 0}),
        json!({"op": "frost_commit", "private_key": key, "hiding_rand": digest, "binding_rand": digest, "context": "c"}),
    ];
    reqs.iter().map(|r| r.to_string().into_bytes()).collect()
}

fn run_signer(data: &[u8]) {
    let Ok(req) = serde_json::from_slice::<J>(data) else { return };
    // the two requests that open a file the request names: the sidecar sends
    // a path it was given, and a fuzzer must not read /dev/zero
    let op = req.get("op").and_then(|v| v.as_str()).unwrap_or("");
    let kind = req["source"]["kind"].as_str().unwrap_or("").to_lowercase();
    if op == "frost_share_load" || (op == "generate" && kind == "seed_file") {
        return;
    }
    let _ = uol_signer::handle(&req);
}

// ------------------------------------------------------------------ post-quantum boxes

fn pqbox_seeds(_root: &Path) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    if let Ok(k) = uol_signer::pqbox::key(PHRASE, "") {
        let public = k["public"].as_str().unwrap_or("").to_string();
        let mut v = vec![1u8];
        v.extend_from_slice(public.as_bytes());
        out.push(v);
        if let Ok(b) = uol_signer::pqbox::seal(&public, "the box's text") {
            let mut v = vec![0u8];
            v.extend_from_slice(b["box"].as_str().unwrap_or("").as_bytes());
            out.push(v);
        }
    }
    out
}

fn run_pqbox(data: &[u8]) {
    let Some((&sel, rest)) = data.split_first() else { return };
    let s = text(rest);
    if sel & 1 == 0 {
        let _ = uol_signer::pqbox::open(PHRASE, "", &s);
    } else {
        let _ = uol_signer::pqbox::seal(&s, "fuzz");
    }
}

// ------------------------------------------------------------------ light client

fn beacon_seeds(root: &Path) -> Vec<Vec<u8>> {
    files(root, "tests/vectors/light-client", &[".json"])
}

/// A consensus-spec light client case, as tests/vectors/light-client holds them:
/// config, trusted root, bootstrap, then updates; read the way
/// crates/uol-signer/tests/beacon.rs reads them, every error kept as an error.
fn run_beacon(data: &[u8]) {
    use uol_signer::beacon::{Config, Store, Update};
    let Ok(case) = serde_json::from_slice::<J>(data) else { return };
    let mut cfg = case["config"].clone();
    if !cfg.is_object() {
        return;
    }
    cfg["genesis_validators_root"] = case["genesis_validators_root"].clone();
    let Ok(config) = Config::from_json(&cfg) else { return };
    let Some(root_hex) = case["trusted_block_root"].as_str() else { return };
    let Ok(root) = uol_signer::unhex(root_hex) else { return };
    let Ok(root) = <[u8; 32]>::try_from(&root[..]) else { return };
    let Ok(mut store) = Store::bootstrap(config, &root, &case["bootstrap"]) else { return };
    let saved = store.to_saved();
    let _ = Store::from_saved(store.config.clone(), &saved);
    for step in case["steps"].as_array().map(|a| a.as_slice()).unwrap_or(&[]) {
        let slot = step["current_slot"].as_str().and_then(|s| s.parse::<u64>().ok()).unwrap_or(0);
        match step["kind"].as_str() {
            Some("process_update") => {
                if let Ok(u) = Update::from_json(&step["update"], &store.config) {
                    let _ = store.process(u, slot);
                }
            }
            Some("force_update") => store.force(slot),
            _ => {}
        }
        let _ = store.summary();
    }
}
