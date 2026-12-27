//! The canonical printer: AST back to source.
//!
//! Two properties make it safe to run over someone's file: printing must not
//! change what the program means (checked by reparsing and comparing the
//! canonical AST), and it must not change how the program reads (comments are
//! printed back, and each construct keeps the human language its author wrote
//! it in). The canonical AST stays language-free; the surface forms live in a
//! table built from the lexer's keyword uses, keyed by line.

use std::collections::HashMap;
use std::sync::OnceLock;

use crate::ast::*;
use crate::keyword::keyword_table;
use crate::lexer::{Comment, KeywordUse};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Lang {
    En,
    Fr,
    Ar,
}

fn is_arabic(s: &str) -> bool {
    s.chars().any(|c| ('\u{0600}'..='\u{06FF}').contains(&c))
}

/// canonical keyword and language -> the surface form to print.
fn surfaces() -> &'static HashMap<(&'static str, u8), &'static str> {
    static TABLE: OnceLock<HashMap<(&'static str, u8), &'static str>> = OnceLock::new();
    TABLE.get_or_init(|| {
        let mut map = HashMap::new();
        for (canon, forms) in keyword_table() {
            if let Some(first) = forms.first() {
                map.entry((canon, 0)).or_insert(*first);
            }
            for f in forms.iter().skip(1) {
                let lang = if is_arabic(f) { 2 } else { 1 };
                map.entry((canon, lang)).or_insert(*f);
            }
        }
        map
    })
}

fn word(canon: &'static str, lang: Lang) -> &'static str {
    let key = (canon, lang as u8);
    surfaces()
        .get(&key)
        .or_else(|| surfaces().get(&(canon, 0)))
        .copied()
        .unwrap_or(canon)
}

/// The surface forms the author actually used, by line.
pub struct Surfaces {
    uses: Vec<KeywordUse>,
}

impl Surfaces {
    pub fn new(uses: &[KeywordUse]) -> Self {
        Surfaces { uses: uses.to_vec() }
    }

    pub fn empty() -> Self {
        Surfaces { uses: Vec::new() }
    }

    /// The language of this line: the first keyword on it that is not the
    /// English form. A line may mix languages (`if x == 1 alors`), so looking
    /// at every keyword on it is what keeps the block's `end` French.
    fn lang_at(&self, line: usize) -> Lang {
        for u in self.uses.iter().filter(|u| u.line == line) {
            if is_arabic(&u.surface) {
                return Lang::Ar;
            }
            if u.surface != word(u.canonical, Lang::En) {
                return Lang::Fr;
            }
        }
        Lang::En
    }

    /// The surface the author wrote for this keyword on this line, if any.
    fn surface_at(&self, line: usize, canonical: &str) -> Option<&str> {
        self.uses
            .iter()
            .find(|u| u.line == line && u.canonical == canonical)
            .map(|u| u.surface.as_str())
    }

    /// What to print for `canonical` on this line.
    fn kw(&self, line: usize, canonical: &'static str) -> String {
        match self.surface_at(line, canonical) {
            Some(s) => s.to_string(),
            None => word(canonical, self.lang_at(line)).to_string(),
        }
    }
}

pub fn program(p: &Program) -> String {
    program_with(p, &[], &Surfaces::empty())
}

pub fn program_with_comments(p: &Program, comments: &[Comment]) -> String {
    program_with(p, comments, &Surfaces::empty())
}

pub fn program_with(p: &Program, comments: &[Comment], surf: &Surfaces) -> String {
    let mut out = String::new();
    let mut cursor = 0usize;
    for stmt in &p.body {
        stmt_into(&mut out, stmt, 0, comments, &mut cursor, surf);
    }
    while cursor < comments.len() {
        out.push_str(&format!("{}\n", comments[cursor].text));
        cursor += 1;
    }
    out
}

fn indent(n: usize) -> String {
    "  ".repeat(n)
}

fn stmt_into(out: &mut String, stmt: &Stmt, depth: usize, comments: &[Comment], cursor: &mut usize, surf: &Surfaces) {
    let pad = indent(depth);
    let start_line = stmt.line();
    // a comment on its own line belongs above the statement that follows it
    while *cursor < comments.len() && !comments[*cursor].trailing && comments[*cursor].line <= start_line {
        out.push_str(&format!("{}{}\n", pad, comments[*cursor].text));
        *cursor += 1;
    }
    let before = out.len();
    stmt_body(out, stmt, depth, comments, cursor, surf);
    // a comment that followed code on the statement's first line stays there
    if *cursor < comments.len() && comments[*cursor].trailing && comments[*cursor].line == start_line {
        let tail = format!("  {}", comments[*cursor].text);
        *cursor += 1;
        match out[before..].find('\n') {
            Some(offset) => {
                let at = before + offset;
                out.insert_str(at, &tail);
            }
            None => out.push_str(&tail),
        }
    }
}

fn stmt_body(out: &mut String, stmt: &Stmt, depth: usize, comments: &[Comment], cursor: &mut usize, surf: &Surfaces) {
    let line = stmt.line();
    let kw = |c: &'static str| surf.kw(line, c);
    let pad = indent(depth);
    match stmt {
        Stmt::Mode(m, _) => out.push_str(&format!("{}{} {}\n", pad, kw("MODE"), m)),
        Stmt::Budget { chain, amount, .. } => {
            // a number when it fits a 64-bit integer, a string of digits otherwise
            let shown = if amount.parse::<i64>().is_ok() { amount.clone() } else { quote(amount) };
            out.push_str(&format!("{}{} {} {}\n", pad, kw("BUDGET"), quote(chain), shown))
        }
        Stmt::Model { name, url, .. } => {
            out.push_str(&format!("{}{} {} = local({})\n", pad, kw("MODEL"), name, quote(url)))
        }
        Stmt::Node(n) => {
            out.push_str(&format!("{}{} {} = rpc({}) {} {}", pad, kw("NODE"), n.name, quote(&n.urls.first().cloned().unwrap_or_default()), kw("CHAIN"), quote(&n.chain)));
            if !n.network.is_empty() {
                out.push_str(&format!(" {} {}", kw("NETWORK"), quote(&n.network)));
            }
            if !n.fallback.is_empty() {
                let urls: Vec<String> = n.fallback.iter().map(|u| quote(u)).collect();
                out.push_str(&format!(" {} [{}]", kw("FALLBACK"), urls.join(", ")));
            }
            if let Some(methods) = &n.allow {
                if methods.len() == 1 && methods[0] == "*" {
                    out.push_str(&format!(" {} *", kw("ALLOW")));
                } else {
                    let names: Vec<String> = methods.iter().map(|m| quote(m)).collect();
                    out.push_str(&format!(" {} {}", kw("ALLOW"), names.join(", ")));
                }
            }
            out.push('\n');
        }
        Stmt::Let { name, ty, value, annotations, .. } => {
            let ann = if annotations.is_empty() {
                String::new()
            } else {
                format!("{} ", annotations.iter().map(|a| format!("@{}", a)).collect::<Vec<_>>().join(" "))
            };
            match ty {
                Some(t) => out.push_str(&format!("{}{}{} {}: {} = {}\n", pad, ann, kw("LET"), name, t, expr(value, surf.lang_at(line)))),
                None => out.push_str(&format!("{}{}{} {} = {}\n", pad, ann, kw("LET"), name, expr(value, surf.lang_at(line)))),
            }
        }
        Stmt::Assign { name, value, .. } => out.push_str(&format!("{}{} = {}\n", pad, name, expr(value, surf.lang_at(line)))),
        Stmt::Print(e, _) => out.push_str(&format!("{}{}({})\n", pad, kw("PRINT"), expr(e, surf.lang_at(line)))),
        Stmt::Assert(e, _) => out.push_str(&format!("{}{} {}\n", pad, kw("ASSERT"), expr(e, surf.lang_at(line)))),
        Stmt::ExprStmt(e, _) => out.push_str(&format!("{}{}\n", pad, expr(e, surf.lang_at(line)))),
        Stmt::Return(e, _) => match e {
            Some(e) => out.push_str(&format!("{}{} {}\n", pad, kw("RETURN"), expr(e, surf.lang_at(line)))),
            None => out.push_str(&format!("{}{}\n", pad, kw("RETURN"))),
        },
        Stmt::Break(_) => out.push_str(&format!("{}{}\n", pad, kw("BREAK"))),
        Stmt::Continue(_) => out.push_str(&format!("{}{}\n", pad, kw("CONTINUE"))),
        Stmt::Try { body, var, handler, .. } => {
            out.push_str(&format!("{}{}\n", pad, kw("TRY")));
            for s in body {
                stmt_into(out, s, depth + 1, comments, cursor, surf);
            }
            out.push_str(&format!("{}{} {}\n", pad, kw("CATCH"), var));
            for s in handler {
                stmt_into(out, s, depth + 1, comments, cursor, surf);
            }
            out.push_str(&format!("{}{}\n", pad, kw("END")));
        }
        Stmt::If { cond, then_body, else_body, .. } => {
            out.push_str(&format!("{}{} {} {}\n", pad, kw("IF"), expr(cond, surf.lang_at(line)), kw("THEN")));
            for s in then_body {
                stmt_into(out, s, depth + 1, comments, cursor, surf);
            }
            if !else_body.is_empty() {
                out.push_str(&format!("{}{}\n", pad, kw("ELSE")));
                for s in else_body {
                    stmt_into(out, s, depth + 1, comments, cursor, surf);
                }
            }
            out.push_str(&format!("{}{}\n", pad, kw("END")));
        }
        Stmt::While { cond, body, invariant, variant, .. } => {
            out.push_str(&format!("{}{} {}", pad, kw("WHILE"), expr(cond, surf.lang_at(line))));
            if let Some(inv) = invariant {
                out.push_str(&format!(" {} {}", kw("INVARIANT"), expr(inv, surf.lang_at(line))));
            }
            if let Some(v) = variant {
                out.push_str(&format!(" {} {}", kw("VARIANT"), expr(v, surf.lang_at(line))));
            }
            out.push_str(" do\n");
            for s in body {
                stmt_into(out, s, depth + 1, comments, cursor, surf);
            }
            out.push_str(&format!("{}{}\n", pad, kw("END")));
        }
        Stmt::For { var, iter, body, .. } => {
            out.push_str(&format!("{}{} {} {} {} {}\n", pad, kw("FOR"), var, kw("IN"), expr(iter, surf.lang_at(line)), kw("DO")));
            for s in body {
                stmt_into(out, s, depth + 1, comments, cursor, surf);
            }
            out.push_str(&format!("{}{}\n", pad, kw("END")));
        }
        Stmt::Fn { name, params, ret, body, annotations, .. } => {
            let ann = if annotations.is_empty() {
                String::new()
            } else {
                format!("{} ", annotations.iter().map(|a| format!("@{}", a)).collect::<Vec<_>>().join(" "))
            };
            let ps: Vec<String> = params
                .iter()
                .map(|(n, t)| match t {
                    Some(t) => format!("{}: {}", n, t),
                    None => n.clone(),
                })
                .collect();
            out.push_str(&format!("{}{}{} {}({})", pad, ann, kw("FN"), name, ps.join(", ")));
            if let Some(r) = ret {
                out.push_str(&format!(" -> {}", r));
            }
            out.push('\n');
            for s in body {
                stmt_into(out, s, depth + 1, comments, cursor, surf);
            }
            out.push_str(&format!("{}{}\n", pad, kw("END")));
        }
        Stmt::Secure(body, _) => {
            out.push_str(&format!("{}{} {{\n", pad, kw("SECURE")));
            for s in body {
                stmt_into(out, s, depth + 1, comments, cursor, surf);
            }
            out.push_str(&format!("{}}}\n", pad));
        }
        Stmt::Entropy { kind, arg, test_only, .. } => {
            let ann = if *test_only { "@test-only " } else { "" };
            match arg {
                Some(a) => out.push_str(&format!("{}{}entropy {}({})\n", pad, ann, kind, quote(a))),
                None => out.push_str(&format!("{}{}entropy {}\n", pad, ann, kind)),
            }
        }
        Stmt::Agent { name, params, mode, budget, body, annotations, .. } => {
            let ann = if annotations.is_empty() {
                String::new()
            } else {
                format!("{} ", annotations.iter().map(|a| format!("@{}", a)).collect::<Vec<_>>().join(" "))
            };
            let ps: Vec<String> = params
                .iter()
                .map(|(n, t)| match t {
                    Some(t) => format!("{}: {}", n, t),
                    None => n.clone(),
                })
                .collect();
            out.push_str(&format!("{}{}{} {}({})", pad, ann, kw("AGENT"), name, ps.join(", ")));
            if let Some(m) = mode {
                out.push_str(&format!(" {} {}", kw("MODE"), m));
            }
            if let Some(b) = budget {
                out.push_str(&format!(" {} {}", kw("BUDGET"), b));
            }
            out.push('\n');
            for s in body {
                stmt_into(out, s, depth + 1, comments, cursor, surf);
            }
            out.push_str(&format!("{}{}\n", pad, kw("END")));
        }
    }
}

/// How tightly an expression binds, as the parser reads it: equality binds less
/// than ordering (`a == b < c` is `a == (b < c)`). They shared one level here,
/// so `(1 == 1) > l` printed as `1 == 1 > l`, another program (found by
/// tools/covfuzz.py).
fn prec(e: &Expr) -> u8 {
    match e {
        Expr::Binary(op, _, _) => match op {
            BinOp::Or => 1,
            BinOp::And => 2,
            BinOp::Eq | BinOp::Ne => 3,
            BinOp::Lt | BinOp::Gt | BinOp::Le | BinOp::Ge => 4,
            BinOp::Add | BinOp::Sub => 5,
            BinOp::Mul | BinOp::Div | BinOp::Mod => 6,
        },
        Expr::Unary(..) => 7,
        _ => 8,
    }
}

/// A string literal the lexer reads back as `s`, on one line: see
/// [`crate::lexer::quote`]. A raw line break in a string put a statement's
/// trailing comment inside the string (found by tools/covfuzz.py).
fn quote(s: &str) -> String {
    crate::lexer::quote(s)
}

/// A float as the lexer reads one: digits, a point, digits. `{:?}` writes 1e16
/// and 1e-7, which the lexer reads as a number then a name (found by
/// tools/covfuzz.py), and `{}` writes 1e16 without a point, which reads back as
/// an integer.
fn float(v: f64) -> String {
    let text = format!("{}", v);
    if text.contains('.') {
        text
    } else {
        format!("{}.0", text)
    }
}

/// An operand that binds less tightly than `min` is printed in parentheses.
fn operand(e: &Expr, min: u8, lang: Lang) -> String {
    let text = expr(e, lang);
    if prec(e) < min {
        format!("({})", text)
    } else {
        text
    }
}

fn expr(e: &Expr, lang: Lang) -> String {
    match e {
        Expr::Int(v) => v.to_string(),
        Expr::Float(v) => float(*v),
        Expr::Str(s) => quote(s),
        Expr::Bool(b) => word(if *b { "TRUE" } else { "FALSE" }, lang).to_string(),
        Expr::Var(n) => n.clone(),
        Expr::List(items) => format!("[{}]", items.iter().map(|e| expr(e, lang)).collect::<Vec<_>>().join(", ")),
        Expr::Map(entries) => format!(
            "{{{}}}",
            entries
                .iter()
                .map(|(k, v)| format!("{}: {}", quote(k), expr(v, lang)))
                .collect::<Vec<_>>()
                .join(", ")
        ),
        // the operand of a unary operator is a unary or tighter: `-(a + b)`
        // printed as `-a + b` was a different program (found by covfuzz)
        Expr::Unary(op, inner) => match op {
            UnOp::Neg => {
                let text = operand(inner, 7, lang);
                // `--x` would not read back as two negations
                if text.starts_with('-') {
                    format!("-({})", text)
                } else {
                    format!("-{}", text)
                }
            }
            UnOp::Not => format!("{} {}", word("NOT", lang), operand(inner, 7, lang)),
        },
        Expr::Binary(op, l, r) => {
            let opname = match op {
                BinOp::Add => "+",
                BinOp::Sub => "-",
                BinOp::Mul => "*",
                BinOp::Div => "/",
                BinOp::Mod => "%",
                BinOp::Eq => "==",
                BinOp::Ne => "!=",
                BinOp::Lt => "<",
                BinOp::Gt => ">",
                BinOp::Le => "<=",
                BinOp::Ge => ">=",
                BinOp::And => word("AND", lang),
                BinOp::Or => word("OR", lang),
            };
            let mine = prec(e);
            let left = if prec(l) < mine { format!("({})", expr(l, lang)) } else { expr(l, lang) };
            let right = if prec(r) <= mine { format!("({})", expr(r, lang)) } else { expr(r, lang) };
            format!("{} {} {}", left, opname, right)
        }
        Expr::Call(callee, args) => {
            let name = match callee {
                Callee::Builtin(b) => b.to_lowercase(),
                Callee::Fn(f) => f.clone(),
            };
            format!("{}({})", name, args.iter().map(|e| expr(e, lang)).collect::<Vec<_>>().join(", "))
        }
        // a field stays a field: `m.k` is null on a value that is not a map,
        // where `m["k"]` is an error, so printing one as the other changed
        // the program (found by tools/covfuzz.py)
        Expr::Index(base, idx) => format!("{}[{}]", operand(base, 8, lang), expr(idx, lang)),
        Expr::Field(base, name) => format!("{}.{}", operand(base, 8, lang), name),
        Expr::Spawn { name, args, .. } => {
            format!("{} {}({})", word("SPAWN", lang), name, args.iter().map(|e| expr(e, lang)).collect::<Vec<_>>().join(", "))
        }
    }
}
