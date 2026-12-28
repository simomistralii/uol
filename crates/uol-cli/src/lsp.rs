//! A language server over stdio: diagnostics, formatting and hover.
//!
//! It speaks the author's language: a document written in French or Arabic
//! gets its refusals explained in French or Arabic under the English detail,
//! and its hovers introduced in that language. A document in English gets
//! the editor's own locale (the `locale` of `initialize`) when that is French
//! or Arabic, and English otherwise.
//!
//! Scope, stated plainly: this re-parses the whole document on every change.
//! There is no incremental parsing and no syntax tree kept between edits, so a
//! large file costs a full parse per keystroke batch. That is honest for a
//! language whose files are a few hundred lines, and it is why the server does
//! not advertise incremental sync.

use std::io::{Read, Write};

use serde_json::{json, Value};

use uol_core::{analyze, detect_language, keyword, lexer, locale, parser, print, sema};

/// The language a document is spoken to in: its own when it is written in
/// French or Arabic, the editor's when that is, English otherwise.
pub(crate) fn language_for(text: &str, client: &str) -> &'static str {
    match detect_language(text) {
        "fr" => "fr",
        "ar" => "ar",
        _ => match client {
            "fr" => "fr",
            "ar" => "ar",
            _ => "en",
        },
    }
}

/// `fr-FR`, `fr`, `ar-MA` and the like, reduced to the languages UOL speaks.
pub(crate) fn client_language(locale: Option<&str>) -> &'static str {
    let l = locale.unwrap_or("").to_ascii_lowercase();
    if l == "fr" || l.starts_with("fr-") || l.starts_with("fr_") {
        "fr"
    } else if l == "ar" || l.starts_with("ar-") || l.starts_with("ar_") {
        "ar"
    } else {
        "en"
    }
}

/// The longest message the server reads. A document is a few hundred lines,
/// kilobytes; this leaves room for a very large one and no more.
pub(crate) const MAX_MESSAGE: usize = 32 << 20;

/// Read one LSP message: `Content-Length: N\r\n\r\n<N bytes>`.
fn read_message(stdin: &mut impl Read) -> Option<Value> {
    serde_json::from_slice(&read_frame(stdin)?).ok()
}

/// Read one frame, `Content-Length: N\r\n\r\n<N bytes>`, and give its body
/// without parsing it. The Debug Adapter Protocol frames its messages the same
/// way, so `uol dap` reads with this too (deviations section 137): a body that
/// is not JSON is a skipped message there, and the end of the session here.
pub(crate) fn read_frame(stdin: &mut impl Read) -> Option<Vec<u8>> {
    let mut headers = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        if stdin.read(&mut byte).ok()? == 0 {
            return None;
        }
        headers.push(byte[0]);
        if headers.ends_with(b"\r\n\r\n") {
            break;
        }
        if headers.len() > 8192 {
            return None;
        }
    }
    let text = String::from_utf8_lossy(&headers).to_string();
    let len: usize = text
        .lines()
        .find(|l| l.to_ascii_lowercase().starts_with("content-length:"))
        .and_then(|l| l.split(':').nth(1))
        .and_then(|v| v.trim().parse().ok())?;
    // the length is the client's word: it is not allocated up front, and a
    // length past MAX_MESSAGE ends the session. `vec![0; len]` with the length
    // a client sent aborted the server on `Content-Length: 461168601842738790`
    // (found by tools/covfuzz.py, fuzz/crashes/lsp/)
    if len > MAX_MESSAGE {
        return None;
    }
    let mut body = Vec::new();
    (&mut *stdin).take(len as u64).read_to_end(&mut body).ok()?;
    if body.len() != len {
        return None;
    }
    Some(body)
}

pub(crate) fn write_message(out: &mut impl Write, value: &Value) -> std::io::Result<()> {
    let body = serde_json::to_vec(value).unwrap_or_default();
    write!(out, "Content-Length: {}\r\n\r\n", body.len())?;
    out.write_all(&body)?;
    out.flush()
}

fn diagnostics(uri: &str, text: &str, lang: &str) -> Value {
    let mut items: Vec<Value> = Vec::new();
    if let Err(d) = analyze(text) {
        let detail = match &d.hint {
            Some(h) => format!("{} (hint: {})", d.message, h),
            None => d.message.clone(),
        };
        // the code and the English detail stay, because the detail is
        // generated and the code is what a reader searches for; the meaning
        // follows in the reader's language
        let message = match locale::explain(&d.code, lang) {
            Some(meaning) => format!("{}\n{}", detail, meaning),
            None => detail,
        };
        items.push(json!({
            "range": {
                "start": {"line": d.line.saturating_sub(1), "character": d.col.saturating_sub(1)},
                "end": {"line": d.line.saturating_sub(1), "character": d.col.saturating_sub(1) + 1}
            },
            "severity": 1,
            "code": d.code,
            "source": "uol",
            "message": message
        }));
    }
    json!({"jsonrpc": "2.0", "method": "textDocument/publishDiagnostics",
           "params": {"uri": uri, "diagnostics": items}})
}

/// The whole document as one edit, in the author's own language.
fn formatting_edit(text: &str) -> Option<Value> {
    let program = parser::parse(text).ok()?;
    let (_, comments, uses) = lexer::lex_with_surfaces(text).ok()?;
    let formatted = print::program_with(&program, &comments, &print::Surfaces::new(&uses));
    if formatted == text {
        return None;
    }
    let lines: Vec<&str> = text.lines().collect();
    let last = lines.len().saturating_sub(1);
    let last_char = lines.last().map(|l| l.chars().count()).unwrap_or(0);
    Some(json!({
        "range": {"start": {"line": 0, "character": 0}, "end": {"line": last, "character": last_char}},
        "newText": formatted
    }))
}

/// Hover on a keyword: what it is called in every surface form.
fn hover(text: &str, line: usize, character: usize, lang: &str) -> Option<Value> {
    let (tokens, _) = lexer::lex_with_comments(text).ok()?;
    // the token under the cursor: same line, and the character inside the
    // token's own text, measured on the source line itself
    let source_line = text.lines().nth(line).unwrap_or("");
    let token = tokens.iter().find(|t| {
        if t.line != line + 1 || character + 1 < t.col {
            return false;
        }
        let start = t.col - 1;
        let len = source_line
            .chars()
            .skip(start)
            .take_while(|c| c.is_alphanumeric() || *c == '_')
            .count();
        character < start + len.max(1)
    })?;
    let canonical = match &token.tok {
        lexer::Tok::Kw(k) => *k,
        _ => return None,
    };
    let forms = keyword::keyword_table()
        .into_iter()
        .find(|(c, _)| *c == canonical)
        .map(|(_, f)| f)
        .unwrap_or_default();
    Some(json!({
        "contents": {
            "kind": "markdown",
            "value": format!("**{}** — {}\n\n{}",
                canonical,
                match lang {
                    "fr" => "le même mot-clé dans chaque langue :",
                    "ar" => "الكلمة المفتاحية نفسها بكل لغة:",
                    _ => "the same keyword in every surface:",
                },
                forms.iter().map(|f| format!("- `{}`", f)).collect::<Vec<_>>().join("\n"))
        }
    }))
}

pub fn run() -> Result<(), String> {
    let stdin = std::io::stdin();
    let stdout = std::io::stdout();
    serve(&mut stdin.lock(), &mut stdout.lock())
}

/// The server over any pair of streams: `run` gives it stdio, and the
/// coverage-guided fuzzer (crates/uol-covfuzz) gives it a byte string, so a
/// whole session of messages is one input.
pub(crate) fn serve(input: &mut impl Read, out: &mut impl Write) -> Result<(), String> {
    // The server keeps the text of each open document, which is what standard
    // LSP clients expect: formatting and hover name a document, not a string.
    let mut docs: std::collections::HashMap<String, String> = std::collections::HashMap::new();
    let mut client = "en";
    while let Some(msg) = read_message(input) {
        let method = msg.get("method").and_then(|m| m.as_str()).unwrap_or("");
        let id = msg.get("id").cloned();
        let params = msg.get("params").cloned().unwrap_or(json!({}));
        match method {
            "initialize" => {
                client = client_language(params.get("locale").and_then(|l| l.as_str()));
                let reply = json!({"jsonrpc": "2.0", "id": id, "result": {
                    "capabilities": {
                        // full sync: the server re-parses the document it is given
                        "textDocumentSync": 1,
                        "documentFormattingProvider": true,
                        "hoverProvider": true
                    },
                    "serverInfo": {"name": "uol-lsp", "version": env!("CARGO_PKG_VERSION")}
                }});
                write_message(out, &reply).map_err(|e| e.to_string())?;
            }
            "initialized" => {}
            "textDocument/didOpen" => {
                let uri = params["textDocument"]["uri"].as_str().unwrap_or("").to_string();
                let text = params["textDocument"]["text"].as_str().unwrap_or("").to_string();
                docs.insert(uri.clone(), text.clone());
                let note = diagnostics(&uri, &text, language_for(&text, client));
                write_message(out, &note).map_err(|e| e.to_string())?;
            }
            "textDocument/didChange" => {
                let uri = params["textDocument"]["uri"].as_str().unwrap_or("").to_string();
                // full sync: the last content change holds the whole document
                let text = params["contentChanges"]
                    .as_array()
                    .and_then(|a| a.last())
                    .and_then(|c| c["text"].as_str())
                    .unwrap_or("")
                    .to_string();
                docs.insert(uri.clone(), text.clone());
                let note = diagnostics(&uri, &text, language_for(&text, client));
                write_message(out, &note).map_err(|e| e.to_string())?;
            }
            "textDocument/formatting" => {
                let uri = params["textDocument"]["uri"].as_str().unwrap_or("");
                let text = docs.get(uri).cloned();
                let result = match text {
                    Some(t) => match formatting_edit(&t) {
                        Some(edit) => json!([edit]),
                        None => json!([]),
                    },
                    None => json!(null),
                };
                write_message(out, &json!({"jsonrpc": "2.0", "id": id, "result": result}))
                    .map_err(|e| e.to_string())?;
            }
            "textDocument/hover" => {
                let uri = params["textDocument"]["uri"].as_str().unwrap_or("");
                let text = docs.get(uri).map(|s| s.as_str()).unwrap_or("");
                let line = params["position"]["line"].as_u64().unwrap_or(0) as usize;
                let ch = params["position"]["character"].as_u64().unwrap_or(0) as usize;
                let result = hover(text, line, ch, language_for(text, client)).unwrap_or(Value::Null);
                write_message(out, &json!({"jsonrpc": "2.0", "id": id, "result": result}))
                    .map_err(|e| e.to_string())?;
            }
            "uol/language" => {
                let uri = params["textDocument"]["uri"].as_str().unwrap_or("");
                let text = docs.get(uri).map(|s| s.as_str()).unwrap_or("");
                write_message(
                    out,
                    &json!({"jsonrpc": "2.0", "id": id, "result": detect_language(text)}),
                )
                .map_err(|e| e.to_string())?;
            }
            "shutdown" => {
                write_message(out, &json!({"jsonrpc": "2.0", "id": id, "result": null}))
                    .map_err(|e| e.to_string())?;
            }
            "exit" => return Ok(()),
            _ => {
                if let Some(id) = id {
                    let reply = json!({"jsonrpc": "2.0", "id": id,
                        "error": {"code": -32601, "message": format!("unknown method {}", method)}});
                    write_message(out, &reply).map_err(|e| e.to_string())?;
                }
            }
        }
    }
    Ok(())
}

/// Unused import guard: `sema` is part of the public analysis surface the
/// server relies on through `analyze`.
#[allow(dead_code)]
fn _keeps_sema(_: &sema::Report) {}
