//! WebAssembly backend: numbers only, and honest about it.
//!
//! The module this emits is real: a binary a WebAssembly engine validates and
//! runs (the tests instantiate it under node). What it compiles is deliberately
//! narrow - 64-bit integers, arithmetic, comparisons, `if`, `while`, assignment,
//! and `print` through a single host import. Strings, floats, lists, maps,
//! functions and every builtin are refused by code, because a memory model for
//! them is a project of its own and a backend that silently dropped them would
//! be worse than none.

use crate::ast::*;
use crate::diag::{Diagnostic, Result};

fn refuse(code: &'static str, message: String, line: usize) -> Diagnostic {
    Diagnostic::new(code, message, line.max(1), 1)
}

/// Section ids, in the order the specification requires them.
const TYPE: u8 = 1;
const IMPORT: u8 = 2;
const FUNCTION: u8 = 3;
const EXPORT: u8 = 7;
const CODE: u8 = 10;

struct Encoder {
    code: Vec<u8>,
    locals: usize,
    slots: Vec<(String, usize)>,
}

fn uleb(mut value: u64, out: &mut Vec<u8>) {
    loop {
        let mut byte = (value & 0x7f) as u8;
        value >>= 7;
        if value != 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if value == 0 {
            break;
        }
    }
}

fn sleb(mut value: i64, out: &mut Vec<u8>) {
    loop {
        let byte = (value & 0x7f) as u8;
        value >>= 7;
        let sign = byte & 0x40 != 0;
        if (value == 0 && !sign) || (value == -1 && sign) {
            out.push(byte);
            break;
        }
        out.push(byte | 0x80);
    }
}

/// Does this expression produce an i32 (a comparison or a negation) rather than
/// an i64? The two need different code for a condition.
fn yields_i32(expr: &Expr) -> bool {
    match expr {
        Expr::Bool(_) => true,
        Expr::Unary(UnOp::Not, _) => true,
        Expr::Binary(op, _, _) => matches!(
            op,
            BinOp::Eq | BinOp::Ne | BinOp::Lt | BinOp::Gt | BinOp::Le | BinOp::Ge | BinOp::And | BinOp::Or
        ),
        _ => false,
    }
}

fn section(id: u8, body: Vec<u8>, out: &mut Vec<u8>) {
    out.push(id);
    uleb(body.len() as u64, out);
    out.extend(body);
}

impl Encoder {
    fn op(&mut self, bytes: &[u8]) {
        self.code.extend_from_slice(bytes);
    }

    fn const_i64(&mut self, value: i64) {
        self.op(&[0x42]);
        let mut buf = Vec::new();
        sleb(value, &mut buf);
        self.op(&buf);
    }

    fn local_get(&mut self, index: usize) {
        self.op(&[0x20]);
        let mut buf = Vec::new();
        uleb(index as u64, &mut buf);
        self.op(&buf);
    }

    fn local_set(&mut self, index: usize) {
        self.op(&[0x21]);
        let mut buf = Vec::new();
        uleb(index as u64, &mut buf);
        self.op(&buf);
    }

    /// A condition as i32. A comparison already yields i32; an integer yields
    /// i64, and its truthiness is "not zero".
    fn condition(&mut self, expr: &Expr) -> Result<()> {
        self.expr(expr)?;
        if yields_i32(expr) {
            return Ok(());
        }
        self.op(&[0x50]); // i64.eqz
        self.op(&[0x45]); // i32.eqz
        Ok(())
    }

    fn expr(&mut self, expr: &Expr) -> Result<()> {
        match expr {
            Expr::Int(v) => self.const_i64(*v),
            Expr::Var(name) => {
                let index = self.lookup(name).ok_or_else(|| {
                    refuse("UOL-CODEGEN-013", format!("{} has no local slot", name), 1)
                })?;
                self.local_get(index);
            }
            Expr::Unary(UnOp::Neg, inner) => {
                self.const_i64(0);
                self.expr(inner)?;
                self.op(&[0x7d]); // i64.sub
            }
            Expr::Unary(UnOp::Not, inner) => {
                self.condition(inner)?;
            }
            Expr::Binary(op, left, right) => {
                self.expr(left)?;
                self.expr(right)?;
                let opcode: &[u8] = match op {
                    BinOp::Add => &[0x7c],
                    BinOp::Sub => &[0x7d],
                    BinOp::Mul => &[0x7e],
                    BinOp::Div => &[0x7f],
                    BinOp::Mod => &[0x81],
                    BinOp::Eq => &[0x51],
                    BinOp::Ne => &[0x52],
                    BinOp::Lt => &[0x53],
                    BinOp::Gt => &[0x55],
                    BinOp::Le => &[0x57],
                    BinOp::Ge => &[0x59],
                    BinOp::And => &[0x71], // i32.and, on two comparisons
                    BinOp::Or => &[0x72], // i32.or
                    other => {
                        return Err(refuse(
                            "UOL-CODEGEN-012",
                            format!("{:?} has no 64-bit integer form", other),
                            1,
                        ))
                    }
                };
                self.op(opcode);
            }
            Expr::Str(_) => {
                return Err(refuse(
                    "UOL-CODEGEN-012",
                    "a string needs a linear-memory model this backend does not have".to_string(),
                    1,
                ))
            }
            Expr::Float(_) => {
                return Err(refuse(
                    "UOL-CODEGEN-012",
                    "a float would change the value's type; this backend is 64-bit integers only"
                        .to_string(),
                    1,
                ))
            }
            Expr::Bool(v) => self.const_i64(if *v { 1 } else { 0 }),
            Expr::List(_) | Expr::Map(_) => {
                return Err(refuse(
                    "UOL-CODEGEN-012",
                    "a collection needs a linear-memory model this backend does not have"
                        .to_string(),
                    1,
                ))
            }
            Expr::Call(callee, _) => {
                return Err(refuse(
                    "UOL-CODEGEN-002",
                    format!("{:?} has no WebAssembly form", callee),
                    1,
                ))
            }
            other => {
                return Err(refuse(
                    "UOL-CODEGEN-012",
                    format!("this expression has no WebAssembly form yet: {:?}", other),
                    1,
                ))
            }
        }
        Ok(())
    }

    fn lookup(&self, name: &str) -> Option<usize> {
        self.slots.iter().rev().find(|(n, _)| n == name).map(|(_, i)| *i)
    }
}

impl Encoder {
    fn declare(&mut self, name: &str) -> usize {
        let index = self.locals;
        self.locals += 1;
        self.slots.push((name.to_string(), index));
        index
    }

    fn stmt(&mut self, stmt: &Stmt) -> Result<()> {
        match stmt {
            Stmt::Mode(_, _) => Ok(()),
            Stmt::Let { name, value, .. } => {
                let index = self.declare(name);
                self.expr(value)?;
                self.local_set(index);
                Ok(())
            }
            Stmt::Assign { name, value, .. } => {
                let index = self.lookup(name).ok_or_else(|| {
                    refuse("UOL-CODEGEN-013", format!("{} has no local slot", name), 1)
                })?;
                self.expr(value)?;
                self.local_set(index);
                Ok(())
            }
            Stmt::Print(expr, _) => {
                self.expr(expr)?;
                self.op(&[0x10]); // call
                let mut buf = Vec::new();
                uleb(0, &mut buf); // import index 0: env.print
                self.op(&buf);
                Ok(())
            }
            Stmt::ExprStmt(expr, _) => {
                self.expr(expr)?;
                self.op(&[0x1a]); // drop
                Ok(())
            }
            Stmt::If { cond, then_body, else_body, .. } => {
                self.condition(cond)?;
                self.op(&[0x04, 0x40]); // if, empty block type
                for inner in then_body {
                    self.stmt(inner)?;
                }
                if !else_body.is_empty() {
                    self.op(&[0x05]); // else
                    for inner in else_body {
                        self.stmt(inner)?;
                    }
                }
                self.op(&[0x0b]); // end
                Ok(())
            }
            Stmt::While { cond, body, invariant, variant, line } => {
                // The interpreter checks a loop's invariant on entry and after
                // every iteration and checks that a variant decreases. This
                // backend has no string, so it cannot report which check failed,
                // and a loop that skips the checks the interpreter makes would
                // run a program `uol run` refuses. It says so instead.
                if invariant.is_some() || variant.is_some() {
                    return Err(refuse(
                        "UOL-CODEGEN-032",
                        "a loop with an invariant or a variant: this backend cannot report a loop \
                         violation, and a target that skips the check the interpreter makes is a \
                         different language; compile it to js or c, or run it"
                            .to_string(),
                        *line,
                    ));
                }
                // block { loop { br_if 1 unless cond; body; br 0 } }
                self.op(&[0x02, 0x40]); // block
                self.op(&[0x03, 0x40]); // loop
                self.condition(cond)?;
                self.op(&[0x45]); // i32.eqz: leave the loop when the condition is false
                self.op(&[0x0d]); // br_if
                let mut buf = Vec::new();
                uleb(1, &mut buf);
                self.op(&buf);
                for inner in body {
                    self.stmt(inner)?;
                }
                self.op(&[0x0c]); // br
                let mut back = Vec::new();
                uleb(0, &mut back);
                self.op(&back);
                self.op(&[0x0b]); // end loop
                self.op(&[0x0b]); // end block
                Ok(())
            }
            Stmt::Assert(expr, line) => {
                // an assertion that fails traps, which is the closest thing this
                // target has to an error a caller can see
                self.condition(expr)?;
                self.op(&[0x45]); // i32.eqz
                self.op(&[0x04, 0x40]); // if
                self.op(&[0x00]); // unreachable
                self.op(&[0x0b]); // end
                let _ = line;
                Ok(())
            }
            Stmt::Model { name, line, .. } => Err(refuse(
                "UOL-CODEGEN-001",
                format!("model {:?} is asked over the network: this backend compiles programs with no network", name),
                *line,
            )),
            Stmt::Node(node) => Err(refuse(
                "UOL-CODEGEN-001",
                format!("node {:?} needs a chain: this backend compiles programs with no network", node.name),
                node.line,
            )),
            Stmt::Fn { name, line, .. } => Err(refuse(
                "UOL-CODEGEN-011",
                format!("fn {:?} needs a function type and a frame this backend does not emit", name),
                *line,
            )),
            Stmt::For { line, .. } => Err(refuse(
                "UOL-CODEGEN-012",
                "iteration needs a collection, and collections need a memory model".to_string(),
                *line,
            )),
            Stmt::Try { line, .. } => Err(refuse(
                "UOL-CODEGEN-033",
                "try runs in the interpreter only: the compiled targets do not catch refusals yet".to_string(),
                *line,
            )),
            Stmt::Secure(_, line) => Err(refuse(
                "UOL-CODEGEN-004",
                "a secure zone holds key material, which this backend never sees".to_string(),
                *line,
            )),
            Stmt::Entropy { line, .. } => Err(refuse(
                "UOL-CODEGEN-004",
                "entropy produces key material, which this backend never sees".to_string(),
                *line,
            )),
            Stmt::Agent { name, line, .. } => Err(refuse(
                "UOL-CODEGEN-003",
                format!("agent {:?} runs in a sandbox this backend does not emit", name),
                *line,
            )),
            other => Err(refuse(
                "UOL-CODEGEN-006",
                format!("this statement has no WebAssembly form yet: {:?}", other),
                1,
            )),
        }
    }
}

/// Compile a program to a WebAssembly module. The module exports `run`, which
/// prints through `env.print(i64)`.
pub fn compile(program: &Program, _mode: &str) -> Result<Vec<u8>> {
    let mut encoder = Encoder { code: Vec::new(), locals: 0, slots: Vec::new() };
    for stmt in &program.body {
        encoder.stmt(stmt)?;
    }
    let locals = encoder.locals;

    let mut module = vec![0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00];

    // type: 0 = (i64) -> (), 1 = () -> ()
    let mut types = Vec::new();
    uleb(2, &mut types);
    types.extend_from_slice(&[0x60, 0x01, 0x7e, 0x00]);
    types.extend_from_slice(&[0x60, 0x00, 0x00]);
    section(TYPE, types, &mut module);

    // import: env.print (i64) -> ()
    let mut imports = Vec::new();
    uleb(1, &mut imports);
    uleb(3, &mut imports);
    imports.extend_from_slice(b"env");
    uleb(5, &mut imports);
    imports.extend_from_slice(b"print");
    imports.push(0x00);
    uleb(0, &mut imports);
    section(IMPORT, imports, &mut module);

    // function: one defined function, type 1
    let mut functions = Vec::new();
    uleb(1, &mut functions);
    uleb(1, &mut functions);
    section(FUNCTION, functions, &mut module);

    // export: "run" -> function index 1 (index 0 is the import)
    let mut exports = Vec::new();
    uleb(1, &mut exports);
    uleb(3, &mut exports);
    exports.extend_from_slice(b"run");
    exports.push(0x00);
    uleb(1, &mut exports);
    section(EXPORT, exports, &mut module);

    // code
    let mut body = Vec::new();
    uleb(1, &mut body); // one local declaration group
    uleb(locals as u64, &mut body);
    body.push(0x7e); // i64
    body.extend_from_slice(&encoder.code);
    body.push(0x0b); // end
    let mut code = Vec::new();
    uleb(1, &mut code);
    uleb(body.len() as u64, &mut code);
    code.extend_from_slice(&body);
    section(CODE, code, &mut module);

    Ok(module)
}
