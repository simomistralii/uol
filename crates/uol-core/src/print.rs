//! The canonical printer: AST back to source.
//!
//! This is the formatter's engine and the reason `uol fmt` can be trusted: the
//! property the tests check is `parse(print(parse(src))) == parse(src)`, so
//! formatting never changes meaning. It prints the English surface, because the
//! canonical AST carries no trace of the language it was written in.

use crate::ast::*;
use crate::lexer::Comment;

pub fn program(p: &Program) -> String {
    program_with_comments(p, &[])
}

/// Print the program, putting every comment back where it belongs: a comment
/// that stood on its own line is printed above the next statement, a comment
/// that followed code stays at the end of that statement's first line, and
/// comments before the first statement form the file header.
pub fn program_with_comments(p: &Program, comments: &[Comment]) -> String {
    let mut out = String::new();
    let mut cursor = 0usize;
    for stmt in &p.body {
        stmt_into(&mut out, stmt, 0, comments, &mut cursor);
    }
    // anything left over goes at the end of the file
    while cursor < comments.len() {
        out.push_str(&format!("{}\n", comments[cursor].text));
        cursor += 1;
    }
    out
}

fn indent(n: usize) -> String {
    "  ".repeat(n)
}

fn stmt_into(out: &mut String, stmt: &Stmt, depth: usize, comments: &[Comment], cursor: &mut usize) {
    let pad = indent(depth);
    let start_line = stmt.line();
    // a comment on its own line belongs above the statement that follows it
    while *cursor < comments.len() && !comments[*cursor].trailing && comments[*cursor].line <= start_line {
        out.push_str(&format!("{}{}\n", pad, comments[*cursor].text));
        *cursor += 1;
    }
    let before = out.len();
    stmt_body(out, stmt, depth, comments, cursor);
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

fn stmt_body(out: &mut String, stmt: &Stmt, depth: usize, comments: &[Comment], cursor: &mut usize) {
    let pad = indent(depth);
    match stmt {
        Stmt::Mode(m, _) => out.push_str(&format!("{}mode {}\n", pad, m)),
        Stmt::Node(n) => {
            out.push_str(&format!("{}node {} = rpc(\"{}\") chain \"{}\"", pad, n.name, n.urls.first().cloned().unwrap_or_default(), n.chain));
            if !n.network.is_empty() {
                out.push_str(&format!(" network \"{}\"", n.network));
            }
            if !n.fallback.is_empty() {
                let urls: Vec<String> = n.fallback.iter().map(|u| format!("\"{}\"", u)).collect();
                out.push_str(&format!(" fallback [{}]", urls.join(", ")));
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
                Some(t) => out.push_str(&format!("{}{}let {}: {} = {}\n", pad, ann, name, t, expr(value))),
                None => out.push_str(&format!("{}{}let {} = {}\n", pad, ann, name, expr(value))),
            }
        }
        Stmt::Assign { name, value, .. } => out.push_str(&format!("{}{} = {}\n", pad, name, expr(value))),
        Stmt::Print(e, _) => out.push_str(&format!("{}print({})\n", pad, expr(e))),
        Stmt::Assert(e, _) => out.push_str(&format!("{}assert {}\n", pad, expr(e))),
        Stmt::ExprStmt(e, _) => out.push_str(&format!("{}{}\n", pad, expr(e))),
        Stmt::Return(e, _) => match e {
            Some(e) => out.push_str(&format!("{}return {}\n", pad, expr(e))),
            None => out.push_str(&format!("{}return\n", pad)),
        },
        Stmt::Break(_) => out.push_str(&format!("{}break\n", pad)),
        Stmt::Continue(_) => out.push_str(&format!("{}continue\n", pad)),
        Stmt::If { cond, then_body, else_body, .. } => {
            out.push_str(&format!("{}if {} then\n", pad, expr(cond)));
            for s in then_body {
                stmt_into(out, s, depth + 1, comments, cursor);
            }
            if !else_body.is_empty() {
                out.push_str(&format!("{}else\n", pad));
                for s in else_body {
                    stmt_into(out, s, depth + 1, comments, cursor);
                }
            }
            out.push_str(&format!("{}end\n", pad));
        }
        Stmt::While { cond, body, invariant, variant, .. } => {
            out.push_str(&format!("{}while {}", pad, expr(cond)));
            if let Some(inv) = invariant {
                out.push_str(&format!(" invariant {}", expr(inv)));
            }
            if let Some(v) = variant {
                out.push_str(&format!(" variant {}", expr(v)));
            }
            out.push_str(" do\n");
            for s in body {
                stmt_into(out, s, depth + 1, comments, cursor);
            }
            out.push_str(&format!("{}end\n", pad));
        }
        Stmt::For { var, iter, body, .. } => {
            out.push_str(&format!("{}for {} in {} do\n", pad, var, expr(iter)));
            for s in body {
                stmt_into(out, s, depth + 1, comments, cursor);
            }
            out.push_str(&format!("{}end\n", pad));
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
            out.push_str(&format!("{}{}fn {}({})", pad, ann, name, ps.join(", ")));
            if let Some(r) = ret {
                out.push_str(&format!(" -> {}", r));
            }
            out.push('\n');
            for s in body {
                stmt_into(out, s, depth + 1, comments, cursor);
            }
            out.push_str(&format!("{}end\n", pad));
        }
        Stmt::Secure(body, _) => {
            out.push_str(&format!("{}secure {{\n", pad));
            for s in body {
                stmt_into(out, s, depth + 1, comments, cursor);
            }
            out.push_str(&format!("{}}}\n", pad));
        }
        Stmt::Entropy { kind, arg, test_only, .. } => {
            let ann = if *test_only { "@test-only " } else { "" };
            match arg {
                Some(a) => out.push_str(&format!("{}{}entropy {}(\"{}\")\n", pad, ann, kind, a)),
                None => out.push_str(&format!("{}{}entropy {}\n", pad, ann, kind)),
            }
        }
        Stmt::Agent { name, params, mode, budget, body, .. } => {
            let ps: Vec<String> = params
                .iter()
                .map(|(n, t)| match t {
                    Some(t) => format!("{}: {}", n, t),
                    None => n.clone(),
                })
                .collect();
            out.push_str(&format!("{}agent {}({})", pad, name, ps.join(", ")));
            if let Some(m) = mode {
                out.push_str(&format!(" mode {}", m));
            }
            if let Some(b) = budget {
                out.push_str(&format!(" budget {}", b));
            }
            out.push('\n');
            for s in body {
                stmt_into(out, s, depth + 1, comments, cursor);
            }
            out.push_str(&format!("{}end\n", pad));
        }
    }
}

fn prec(e: &Expr) -> u8 {
    match e {
        Expr::Binary(op, _, _) => match op {
            BinOp::Or => 1,
            BinOp::And => 2,
            BinOp::Eq | BinOp::Ne | BinOp::Lt | BinOp::Gt | BinOp::Le | BinOp::Ge => 3,
            BinOp::Add | BinOp::Sub => 4,
            BinOp::Mul | BinOp::Div | BinOp::Mod => 5,
        },
        Expr::Unary(..) => 6,
        _ => 7,
    }
}

fn expr(e: &Expr) -> String {
    match e {
        Expr::Int(v) => v.to_string(),
        Expr::Float(v) => format!("{:?}", v),
        Expr::Str(s) => format!("\"{}\"", s.replace('\\', "\\\\").replace('"', "\\\"")),
        Expr::Bool(b) => b.to_string(),
        Expr::Var(n) => n.clone(),
        Expr::List(items) => format!("[{}]", items.iter().map(expr).collect::<Vec<_>>().join(", ")),
        Expr::Map(entries) => format!(
            "{{{}}}",
            entries
                .iter()
                .map(|(k, v)| format!("\"{}\": {}", k, expr(v)))
                .collect::<Vec<_>>()
                .join(", ")
        ),
        Expr::Unary(op, inner) => match op {
            UnOp::Neg => format!("-{}", expr(inner)),
            UnOp::Not => format!("not {}", expr(inner)),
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
                BinOp::And => "and",
                BinOp::Or => "or",
            };
            let mine = prec(e);
            let left = if prec(l) < mine { format!("({})", expr(l)) } else { expr(l) };
            let right = if prec(r) <= mine { format!("({})", expr(r)) } else { expr(r) };
            format!("{} {} {}", left, opname, right)
        }
        Expr::Call(callee, args) => {
            let name = match callee {
                Callee::Builtin(b) => b.to_lowercase(),
                Callee::Fn(f) => f.clone(),
            };
            format!("{}({})", name, args.iter().map(expr).collect::<Vec<_>>().join(", "))
        }
        Expr::Index(base, idx) => format!("{}[{}]", expr(base), expr(idx)),
        Expr::Field(base, name) => format!("{}[\"{}\"]", expr(base), name),
        Expr::Spawn { name, args, .. } => {
            format!("spawn {}({})", name, args.iter().map(expr).collect::<Vec<_>>().join(", "))
        }
    }
}
