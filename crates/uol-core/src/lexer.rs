//! Unicode lexer. Accepts identifiers in any script and strips bidi control
//! characters, so Arabic source pasted out of an editor still lexes.

use crate::diag::{Diagnostic, Result};
use crate::keyword::canonical_keyword;

#[derive(Clone, Debug, PartialEq)]
pub enum Tok {
    Ident(String),
    Int(i64),
    Float(f64),
    Str(String),
    Punct(&'static str),
    Kw(&'static str),
    Eof,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Token {
    pub tok: Tok,
    pub line: usize,
    pub col: usize,
}

const PUNCT: &[&str] = &[
    "(", ")", "{", "}", "[", "]", ",", ":", ";", "=", "==", "!=", "<=", ">=", "<", ">", "+", "-", "*",
    "/", "%", ".", "@",
];

fn is_bidi_control(c: char) -> bool {
    matches!(c,
        '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}' | '\u{061c}')
}

fn is_ident_start(c: char) -> bool {
    c == '_' || c.is_alphabetic()
}

fn is_ident_continue(c: char) -> bool {
    c == '_' || c.is_alphanumeric()
}

/// `s` as a string literal this lexer reads back as `s`: the escapes it knows
/// (`\\`, `\"`, `\n`, `\r`, `\t`, `\0`) and every other character as it is.
/// Rust's `{:?}` is not that: it writes `\u{3}` for a control character and for
/// a combining mark (an Arabic vowel sign among them), which this lexer reads as
/// `u{3}`, so a program printed with it was another program (found by
/// tools/covfuzz.py). The printer and the parser's annotation arguments use this.
pub fn quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\0' => out.push_str("\\0"),
            other => out.push(other),
        }
    }
    out.push('"');
    out
}

/// One keyword as the author actually wrote it: which canonical keyword, and
/// which surface form, on which line. This is what lets the printer give a
/// French file French keywords and an Arabic file Arabic ones, without putting
/// any of that into the canonical AST.
#[derive(Clone, Debug, PartialEq)]
pub struct KeywordUse {
    pub line: usize,
    pub canonical: &'static str,
    pub surface: String,
}

/// A comment, kept as trivia so a formatter can print it back.
#[derive(Clone, Debug, PartialEq)]
pub struct Comment {
    /// the raw text, delimiters included
    pub text: String,
    pub line: usize,
    /// true when code appeared earlier on the same line
    pub trailing: bool,
}

pub fn lex(src: &str) -> Result<Vec<Token>> {
    lex_full(src).map(|(tokens, _, _)| tokens)
}

pub fn lex_with_comments(src: &str) -> Result<(Vec<Token>, Vec<Comment>)> {
    lex_full(src).map(|(t, c, _)| (t, c))
}

/// Tokens, comments and every keyword's surface form.
pub fn lex_with_surfaces(src: &str) -> Result<(Vec<Token>, Vec<Comment>, Vec<KeywordUse>)> {
    lex_full(src)
}

fn lex_full(src: &str) -> Result<(Vec<Token>, Vec<Comment>, Vec<KeywordUse>)> {
    let chars: Vec<char> = src.chars().collect();
    let mut i = 0usize;
    let mut line = 1usize;
    let mut col = 1usize;
    let mut out: Vec<Token> = Vec::new();
    let mut comments: Vec<Comment> = Vec::new();
    let mut keyword_uses: Vec<KeywordUse> = Vec::new();
    let mut code_on_line = false;

    macro_rules! bump {
        () => {{
            if chars[i] == '\n' {
                line += 1;
                col = 1;
                code_on_line = false;
            } else {
                col += 1;
            }
            i += 1;
        }};
    }

    while i < chars.len() {
        let c = chars[i];
        if c == '\n' || c.is_whitespace() || is_bidi_control(c) {
            bump!();
            continue;
        }
        // comments
        if c == '/' && i + 1 < chars.len() && chars[i + 1] == '/' {
            let (cl, trailing) = (line, code_on_line);
            let mut text = String::new();
            while i < chars.len() && chars[i] != '\n' {
                text.push(chars[i]);
                bump!();
            }
            comments.push(Comment { text: text.trim_end().to_string(), line: cl, trailing });
            continue;
        }
        if c == '#' {
            let (cl, trailing) = (line, code_on_line);
            let mut text = String::new();
            while i < chars.len() && chars[i] != '\n' {
                text.push(chars[i]);
                bump!();
            }
            comments.push(Comment { text: text.trim_end().to_string(), line: cl, trailing });
            continue;
        }
        if c == '/' && i + 1 < chars.len() && chars[i + 1] == '*' {
            let (sl, sc) = (line, col);
            let trailing = code_on_line;
            let mut text = String::new();
            text.push('/');
            text.push('*');
            bump!();
            bump!();
            let mut closed = false;
            while i < chars.len() {
                if chars[i] == '*' && i + 1 < chars.len() && chars[i + 1] == '/' {
                    text.push('*');
                    text.push('/');
                    bump!();
                    bump!();
                    closed = true;
                    break;
                }
                text.push(chars[i]);
                bump!();
            }
            if !closed {
                return Err(Diagnostic::new("UOL-LEX-002", "unterminated block comment", sl, sc));
            }
            comments.push(Comment { text, line: sl, trailing });
            continue;
        }
        code_on_line = true;
        let (start_line, start_col) = (line, col);
        // strings
        if c == '"' {
            bump!();
            let mut s = String::new();
            let mut closed = false;
            while i < chars.len() {
                let ch = chars[i];
                if ch == '\\' {
                    bump!();
                    if i >= chars.len() {
                        break;
                    }
                    let esc = chars[i];
                    let decoded = match esc {
                        'n' => '\n',
                        't' => '\t',
                        'r' => '\r',
                        '"' => '"',
                        '\\' => '\\',
                        '0' => '\0',
                        other => other,
                    };
                    s.push(decoded);
                    bump!();
                    continue;
                }
                if ch == '"' {
                    bump!();
                    closed = true;
                    break;
                }
                s.push(ch);
                bump!();
            }
            if !closed {
                return Err(Diagnostic::new("UOL-LEX-001", "unterminated string literal", start_line, start_col));
            }
            out.push(Token { tok: Tok::Str(s), line: start_line, col: start_col });
            continue;
        }
        // numbers
        if c.is_ascii_digit() {
            let mut text = String::new();
            while i < chars.len() && chars[i].is_ascii_digit() {
                text.push(chars[i]);
                bump!();
            }
            let mut is_float = false;
            if i + 1 < chars.len() && chars[i] == '.' && chars[i + 1].is_ascii_digit() {
                is_float = true;
                text.push('.');
                bump!();
                while i < chars.len() && chars[i].is_ascii_digit() {
                    text.push(chars[i]);
                    bump!();
                }
            }
            if is_float {
                let v: f64 = text.parse().map_err(|_| {
                    Diagnostic::new("UOL-LEX-003", format!("bad number {:?}", text), start_line, start_col)
                })?;
                out.push(Token { tok: Tok::Float(v), line: start_line, col: start_col });
            } else {
                let v: i64 = text.parse().map_err(|_| {
                    Diagnostic::new("UOL-LEX-003", format!("integer {:?} does not fit in 64 bits", text), start_line, start_col)
                })?;
                out.push(Token { tok: Tok::Int(v), line: start_line, col: start_col });
            }
            continue;
        }
        // identifiers / keywords
        if is_ident_start(c) {
            let mut text = String::new();
            while i < chars.len() && is_ident_continue(chars[i]) {
                text.push(chars[i]);
                bump!();
            }
            let tok = match canonical_keyword(&text) {
                Some(kw) => {
                    keyword_uses.push(KeywordUse { line: start_line, canonical: kw, surface: text.clone() });
                    Tok::Kw(kw)
                }
                None => Tok::Ident(text),
            };
            out.push(Token { tok, line: start_line, col: start_col });
            continue;
        }
        // punctuation, longest match first
        let mut matched: Option<&'static str> = None;
        for p in PUNCT {
            let pl: Vec<char> = p.chars().collect();
            if i + pl.len() <= chars.len() && chars[i..i + pl.len()] == pl[..] {
                if matched.map(|m| m.len() < p.len()).unwrap_or(true) {
                    matched = Some(p);
                }
            }
        }
        match matched {
            Some(p) => {
                for _ in 0..p.chars().count() {
                    bump!();
                }
                out.push(Token { tok: Tok::Punct(p), line: start_line, col: start_col });
            }
            None => {
                return Err(Diagnostic::new(
                    "UOL-LEX-004",
                    format!("unexpected character {:?} (U+{:04X})", c, c as u32),
                    start_line,
                    start_col,
                ))
            }
        }
    }
    out.push(Token { tok: Tok::Eof, line, col });
    Ok((out, comments, keyword_uses))
}
