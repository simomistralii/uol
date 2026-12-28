//! UOL core: one language, several human surfaces, one canonical AST.
//!
//! Pipeline (Phase 1): lexer -> parser -> canonical AST -> semantic checks ->
//! interpreter. Anything that needs a secret or a socket goes through the
//! sidecar (`sidecar::Backend`), so this crate never touches key material.

pub mod address;
pub mod capability;
pub mod ast;
pub mod codegen_c;
pub mod codegen_java;
pub mod codegen_js;
pub mod codegen_rust;
pub mod codegen_wasm;
pub mod diag;
pub mod explorer;
pub mod interp;
pub mod keyword;
pub mod lexer;
pub mod locale;
pub mod nodes;
pub mod oci;
pub mod parser;
pub mod patch;
pub mod print;
pub mod sema;
pub mod sidecar;
pub mod stdlib;
pub mod typing;
pub mod value;
pub mod zk;

use diag::Result;

/// Parse and check a source file. Returns the AST and the semantic report.
pub fn analyze(src: &str) -> Result<(ast::Program, sema::Report)> {
    let mut program = parser::parse(src)?;
    stdlib::add_agents(&mut program)?;
    let report = sema::check(&program)?;
    Ok((program, report))
}

/// Best-effort detection of the human language a source file is written in.
/// This is metadata for diagnostics and for `uol run --lang auto`; it never
/// changes how the file is parsed, because every keyword table is always live.
pub fn detect_language(src: &str) -> &'static str {
    let mut arabic = 0usize;
    for ch in src.chars() {
        if ('\u{0600}'..='\u{06FF}').contains(&ch) {
            arabic += 1;
        }
    }
    if arabic > 0 {
        return "ar";
    }
    let lower = src.to_lowercase();
    let french = ["soit", "afficher", "sinon", "alors", "fonction", "pour ", "tantque", "solde("];
    if french.iter().any(|w| lower.contains(w)) {
        return "fr";
    }
    "en"
}
