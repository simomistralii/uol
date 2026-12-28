//! WebAssembly backend: numbers only, and honest about it.
//!
//! The module this emits is real: a binary a WebAssembly engine validates and
//! runs (the tests instantiate it under node). What it compiles is deliberately
//! narrow - 64-bit integers and booleans, checked arithmetic, comparisons,
//! `if`, `while`, assignment, functions of Ints and Bools, and `print` of an
//! Int through a single host import. Strings, floats, lists, maps,
//! functions and every builtin are refused by code, because a memory model for
//! them is a project of its own and a backend that silently dropped them would
//! be worse than none.

use crate::ast::*;
use crate::diag::{Diagnostic, Result};

fn refuse(code: &'static str, message: String, line: usize) -> Diagnostic {
    Diagnostic::new(code, message, line.max(1), 1)
}

/// An expression's refusal at its statement's line: expressions carry none.
fn at(mut diagnostic: Diagnostic, line: usize) -> Diagnostic {
    if diagnostic.line <= 1 {
        diagnostic.line = line.max(1);
    }
    diagnostic
}

/// Section ids, in the order the specification requires them.
const TYPE: u8 = 1;
const IMPORT: u8 = 2;
const FUNCTION: u8 = 3;
const GLOBAL: u8 = 6;
const EXPORT: u8 = 7;
const CODE: u8 = 10;

/// The two kinds of value this backend puts on the stack. An Int is an i64; a
/// Bool is an i32 while it is computed and an i64 (0 or 1) once it is stored.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Ty {
    Int,
    Bool,
}

impl Ty {
    fn name(self) -> &'static str {
        match self {
            Ty::Int => "Int",
            Ty::Bool => "Bool",
        }
    }
}

/// Function indices: the import comes first, then `run`, then the checked
/// arithmetic helpers.
const FN_RUN: u64 = 1;
const FN_ADD: u64 = 2;
const FN_SUB: u64 = 3;
const FN_MUL: u64 = 4;

/// A user function as the module sees it: its index, its parameters' types and
/// its result's type. Every parameter and the result are i64 in WebAssembly.
#[derive(Clone)]
struct FnSig {
    index: u64,
    params: Vec<Ty>,
    ret: Ty,
}

struct Encoder {
    code: Vec<u8>,
    locals: usize,
    slots: Vec<(String, usize, Ty)>,
    fns: std::collections::HashMap<String, FnSig>,
    /// the result type of the function being compiled; None in `run`
    ret: Option<Ty>,
}

/// The module's one global, the number of user calls running, which the
/// interpreter bounds at `MAX_CALL_DEPTH` (`UOL-RUN-016`).
const GLOBAL_CALLS: u64 = 0;

/// Whether every path through a body ends in `return`: the interpreter gives
/// `null` to a function that falls off its end, and an i64 has no null.
fn always_returns(body: &[Stmt]) -> bool {
    match body.last() {
        Some(Stmt::Return(..)) => true,
        Some(Stmt::If { then_body, else_body, .. }) => {
            !else_body.is_empty() && always_returns(then_body) && always_returns(else_body)
        }
        _ => false,
    }
}

fn declared(ty: Option<&str>) -> Option<Ty> {
    match ty? {
        "int" | "Int" => Some(Ty::Int),
        "bool" | "Bool" => Some(Ty::Bool),
        _ => None,
    }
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

fn section(id: u8, body: Vec<u8>, out: &mut Vec<u8>) {
    out.push(id);
    uleb(body.len() as u64, out);
    out.extend(body);
}

/// What an expression leaves on the stack.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Repr {
    I32,
    I64,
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

    fn index_op(&mut self, opcode: u8, index: u64) {
        self.op(&[opcode]);
        let mut buf = Vec::new();
        uleb(index, &mut buf);
        self.op(&buf);
    }

    fn local_get(&mut self, index: usize) {
        self.index_op(0x20, index as u64);
    }

    fn local_set(&mut self, index: usize) {
        self.index_op(0x21, index as u64);
    }

    fn call(&mut self, function: u64) {
        self.index_op(0x10, function);
    }

    /// At a function's entry: trap past `MAX_CALL_DEPTH` running calls, where
    /// the interpreter refuses with `UOL-RUN-016`, else count this one.
    fn enter_call(&mut self) {
        self.index_op(0x23, GLOBAL_CALLS); // global.get
        self.op(&[0x41]); // i32.const
        let mut buf = Vec::new();
        sleb(crate::interp::MAX_CALL_DEPTH as i64, &mut buf);
        self.op(&buf);
        self.op(&[0x4e]); // i32.ge_s
        self.op(&[0x04, 0x40, 0x00, 0x0b]); // if unreachable end
        self.index_op(0x23, GLOBAL_CALLS);
        self.op(&[0x41, 0x01, 0x6a]); // i32.const 1, i32.add
        self.index_op(0x24, GLOBAL_CALLS); // global.set
    }

    /// Before a function's `return`: this call is no longer running.
    fn leave_call(&mut self) {
        self.index_op(0x23, GLOBAL_CALLS);
        self.op(&[0x41, 0x01, 0x6b]); // i32.const 1, i32.sub
        self.index_op(0x24, GLOBAL_CALLS);
    }

    /// The type of an expression, as the interpreter would find it, or the
    /// interpreter's own refusal when the operation has no meaning.
    fn ty(&self, expr: &Expr) -> Result<Ty> {
        Ok(match expr {
            Expr::Int(_) => Ty::Int,
            Expr::Bool(_) => Ty::Bool,
            Expr::Var(name) => self.lookup(name).map(|(_, ty)| ty).ok_or_else(|| {
                let message = if self.ret.is_some() {
                    format!("{} is not a parameter or a let of this function: a function here sees only its own names", name)
                } else {
                    format!("{} has no local slot", name)
                };
                refuse("UOL-CODEGEN-013", message, 1)
            })?,
            Expr::Unary(UnOp::Neg, inner) => {
                let t = self.ty(inner)?;
                if t != Ty::Int {
                    return Err(refuse("UOL-RUN-003", format!("cannot negate a {}", t.name()), 1));
                }
                Ty::Int
            }
            Expr::Unary(UnOp::Not, inner) => {
                self.ty(inner)?;
                Ty::Bool
            }
            Expr::Call(Callee::Fn(name), args) => {
                let sig = self.fns.get(name).ok_or_else(|| {
                    refuse("UOL-NAME-004", format!("call to unknown function {:?}", name), 1)
                })?;
                if sig.params.len() != args.len() {
                    return Err(refuse(
                        "UOL-ARITY-001",
                        format!("{} takes {} argument(s), got {}", name, sig.params.len(), args.len()),
                        1,
                    ));
                }
                for (index, (arg, want)) in args.iter().zip(sig.params.iter()).enumerate() {
                    let got = self.ty(arg)?;
                    if got != *want {
                        return Err(refuse(
                            "UOL-CODEGEN-025",
                            format!("argument {} of {} is a {}, and the parameter is declared {}", index + 1, name, got.name(), want.name()),
                            1,
                        ));
                    }
                }
                sig.ret
            }
            Expr::Binary(op, left, right) => {
                let (l, r) = (self.ty(left)?, self.ty(right)?);
                match op {
                    BinOp::And | BinOp::Or => Ty::Bool,
                    BinOp::Eq | BinOp::Ne => {
                        if l != r {
                            // the interpreter answers this without an error (an
                            // Int is never equal to a Bool), but a backend that
                            // stores a Bool as 0 or 1 would answer true for 1 == true
                            return Err(refuse(
                                "UOL-CODEGEN-025",
                                format!("a {} compared with a {}: this backend would not tell 1 from true", l.name(), r.name()),
                                1,
                            ));
                        }
                        Ty::Bool
                    }
                    BinOp::Lt | BinOp::Gt | BinOp::Le | BinOp::Ge => {
                        if l != Ty::Int || r != Ty::Int {
                            return Err(refuse(
                                "UOL-RUN-014",
                                format!("operator {:?} does not apply to {} and {}", op, l.name(), r.name()),
                                1,
                            ));
                        }
                        Ty::Bool
                    }
                    _ => {
                        if l != Ty::Int || r != Ty::Int {
                            return Err(refuse(
                                "UOL-RUN-014",
                                format!("operator {:?} does not apply to {} and {}", op, l.name(), r.name()),
                                1,
                            ));
                        }
                        Ty::Int
                    }
                }
            }
            other => {
                // every other expression is refused by `emit`, with its own code
                let _ = other;
                Ty::Int
            }
        })
    }

    /// An expression as an i64: an Int as it is, a Bool as 0 or 1.
    fn value(&mut self, expr: &Expr) -> Result<()> {
        if self.emit(expr)? == Repr::I32 {
            self.op(&[0xad]); // i64.extend_i32_u
        }
        Ok(())
    }

    /// An expression's truthiness as an i32: an Int is true when it is not zero.
    fn condition(&mut self, expr: &Expr) -> Result<()> {
        if self.emit(expr)? == Repr::I64 {
            self.const_i64(0);
            self.op(&[0x52]); // i64.ne
        }
        Ok(())
    }

    fn emit(&mut self, expr: &Expr) -> Result<Repr> {
        self.ty(expr)?;
        Ok(match expr {
            Expr::Int(v) => {
                self.const_i64(*v);
                Repr::I64
            }
            Expr::Bool(v) => {
                self.op(&[0x41, if *v { 1 } else { 0 }]); // i32.const
                Repr::I32
            }
            Expr::Var(name) => {
                let (index, _) = self.lookup(name).expect("typed above");
                self.local_get(index);
                Repr::I64
            }
            Expr::Unary(UnOp::Neg, inner) => {
                // 0 - x through the checked subtraction: the smallest Int has no
                // negation in 64 bits
                self.const_i64(0);
                self.value(inner)?;
                self.call(FN_SUB);
                Repr::I64
            }
            Expr::Unary(UnOp::Not, inner) => {
                self.condition(inner)?;
                self.op(&[0x45]); // i32.eqz
                Repr::I32
            }
            Expr::Binary(BinOp::And, left, right) => {
                // short-circuit, as the interpreter does: the right side is not
                // evaluated, so it cannot trap, when the left side is false
                self.condition(left)?;
                self.op(&[0x04, 0x7f]); // if (result i32)
                self.condition(right)?;
                self.op(&[0x05, 0x41, 0x00, 0x0b]); // else i32.const 0 end
                Repr::I32
            }
            Expr::Binary(BinOp::Or, left, right) => {
                self.condition(left)?;
                self.op(&[0x04, 0x7f, 0x41, 0x01, 0x05]); // if (result i32) i32.const 1 else
                self.condition(right)?;
                self.op(&[0x0b]); // end
                Repr::I32
            }
            Expr::Binary(op, left, right) if self.ty(left)? == Ty::Bool => {
                // == or != on two Bools, the only operators typing lets through
                self.condition(left)?;
                self.condition(right)?;
                self.op(&[if *op == BinOp::Eq { 0x46 } else { 0x47 }]); // i32.eq / i32.ne
                Repr::I32
            }
            Expr::Binary(op, left, right) => {
                self.value(left)?;
                self.value(right)?;
                match op {
                    // an Int result that does not fit is refused by the
                    // interpreter (UOL-RUN-015); the checked helpers trap instead
                    BinOp::Add => self.call(FN_ADD),
                    BinOp::Sub => self.call(FN_SUB),
                    BinOp::Mul => self.call(FN_MUL),
                    // i64.div_s traps on a zero divisor and on the one quotient
                    // that does not fit, which are the interpreter's two refusals
                    BinOp::Div => self.op(&[0x7f]),
                    BinOp::Mod => self.op(&[0x81]), // i64.rem_s: traps on zero
                    BinOp::Eq => self.op(&[0x51]),
                    BinOp::Ne => self.op(&[0x52]),
                    BinOp::Lt => self.op(&[0x53]),
                    BinOp::Gt => self.op(&[0x55]),
                    BinOp::Le => self.op(&[0x57]),
                    BinOp::Ge => self.op(&[0x59]),
                    BinOp::And | BinOp::Or => unreachable!("handled above"),
                }
                if matches!(op, BinOp::Add | BinOp::Sub | BinOp::Mul | BinOp::Div | BinOp::Mod) {
                    Repr::I64
                } else {
                    Repr::I32
                }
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
            Expr::List(_) | Expr::Map(_) => {
                return Err(refuse(
                    "UOL-CODEGEN-012",
                    "a collection needs a linear-memory model this backend does not have"
                        .to_string(),
                    1,
                ))
            }
            Expr::Call(Callee::Fn(name), args) => {
                let index = self.fns[name].index;
                for arg in args {
                    self.value(arg)?;
                }
                self.call(index);
                Repr::I64
            }
            Expr::Call(Callee::Builtin(name @ ("PLAN" | "ACT" | "SEND" | "RECEIVE" | "SCHEDULE")), _) => {
                return Err(refuse(
                    "UOL-CODEGEN-003",
                    format!("{} belongs to the agent sandbox (plans, messages, schedules), which this backend does not emit", name.to_lowercase()),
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
        })
    }

    fn lookup(&self, name: &str) -> Option<(usize, Ty)> {
        self.slots.iter().rev().find(|(n, _, _)| n == name).map(|(_, i, t)| (*i, *t))
    }
}

impl Encoder {
    fn declare(&mut self, name: &str, ty: Ty) -> usize {
        let index = self.locals;
        self.locals += 1;
        self.slots.push((name.to_string(), index, ty));
        index
    }

    /// A block's statements, in a scope of their own: a `let` inside an `if`
    /// or a loop is gone after it, as in the interpreter, so an outer name of
    /// the same spelling is the one read afterwards. The slot itself stays
    /// allocated; only the name is dropped.
    fn block(&mut self, body: &[Stmt]) -> Result<()> {
        let names = self.slots.len();
        for inner in body {
            self.stmt(inner)?;
        }
        self.slots.truncate(names);
        Ok(())
    }

    fn stmt(&mut self, stmt: &Stmt) -> Result<()> {
        match stmt {
            Stmt::Mode(_, _) => Ok(()),
            Stmt::Let { name, value, line, .. } => {
                let ty = self.ty(value).map_err(|d| at(d, *line))?;
                self.value(value).map_err(|d| at(d, *line))?;
                // declared after the value, so `let x = x + 1` reads the outer x
                let index = self.declare(name, ty);
                self.local_set(index);
                Ok(())
            }
            Stmt::Assign { name, value, line } => {
                let (index, slot) = self.lookup(name).ok_or_else(|| {
                    refuse("UOL-CODEGEN-013", format!("{} has no local slot", name), *line)
                })?;
                let ty = self.ty(value).map_err(|d| at(d, *line))?;
                if ty != slot {
                    // the interpreter lets a name change type; a slot here holds
                    // one, and a Bool read back as an Int would print 1
                    return Err(refuse(
                        "UOL-CODEGEN-025",
                        format!("{} holds a {} and is given a {}", name, slot.name(), ty.name()),
                        *line,
                    ));
                }
                self.value(value).map_err(|d| at(d, *line))?;
                self.local_set(index);
                Ok(())
            }
            Stmt::Print(expr, line) => {
                let ty = self.ty(expr).map_err(|d| at(d, *line))?;
                if ty != Ty::Int {
                    // env.print takes an i64: a Bool would come out as 1 or 0,
                    // where the interpreter prints true or false
                    return Err(refuse(
                        "UOL-CODEGEN-012",
                        "only an Int prints here: a Bool prints as true or false, which needs a string"
                            .to_string(),
                        *line,
                    ));
                }
                self.value(expr).map_err(|d| at(d, *line))?;
                self.call(0); // import index 0: env.print
                Ok(())
            }
            Stmt::ExprStmt(expr, line) => {
                self.emit(expr).map_err(|d| at(d, *line))?;
                self.op(&[0x1a]); // drop
                Ok(())
            }
            Stmt::If { cond, then_body, else_body, line } => {
                self.condition(cond).map_err(|d| at(d, *line))?;
                self.op(&[0x04, 0x40]); // if, empty block type
                self.block(then_body)?;
                if !else_body.is_empty() {
                    self.op(&[0x05]); // else
                    self.block(else_body)?;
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
                self.condition(cond).map_err(|d| at(d, *line))?;
                self.op(&[0x45]); // i32.eqz: leave the loop when the condition is false
                self.index_op(0x0d, 1); // br_if 1
                self.block(body)?;
                self.index_op(0x0c, 0); // br 0
                self.op(&[0x0b]); // end loop
                self.op(&[0x0b]); // end block
                Ok(())
            }
            Stmt::Assert(expr, line) => {
                // an assertion that fails traps, which is the closest thing this
                // target has to an error a caller can see
                self.condition(expr).map_err(|d| at(d, *line))?;
                self.op(&[0x45]); // i32.eqz
                self.op(&[0x04, 0x40]); // if
                self.op(&[0x00]); // unreachable
                self.op(&[0x0b]); // end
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
                format!("fn {:?} is declared inside a block: this backend compiles functions declared at the top", name),
                *line,
            )),
            Stmt::Return(value, line) => {
                let Some(ret) = self.ret else {
                    return Err(refuse(
                        "UOL-CODEGEN-006",
                        "a return outside a function has no WebAssembly form".to_string(),
                        *line,
                    ));
                };
                let Some(value) = value else {
                    return Err(refuse(
                        "UOL-CODEGEN-011",
                        "a bare return gives null, which an i64 cannot hold".to_string(),
                        *line,
                    ));
                };
                let ty = self.ty(value).map_err(|d| at(d, *line))?;
                if ty != ret {
                    return Err(refuse(
                        "UOL-CODEGEN-025",
                        format!("this returns a {} from a function declared to return a {}", ty.name(), ret.name()),
                        *line,
                    ));
                }
                self.value(value).map_err(|d| at(d, *line))?;
                self.leave_call();
                self.op(&[0x0f]); // return
                Ok(())
            }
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

/// The body of a checked arithmetic helper, (i64, i64) -> i64 with one local
/// for the result. It traps where the interpreter refuses with `UOL-RUN-015`.
fn helper(function: u64) -> Vec<u8> {
    let mut e = Encoder {
        code: Vec::new(),
        locals: 0,
        slots: Vec::new(),
        fns: std::collections::HashMap::new(),
        ret: None,
    };
    // r = a op b
    e.local_get(0);
    e.local_get(1);
    e.op(&[match function {
        FN_ADD => 0x7c,
        FN_SUB => 0x7d,
        _ => 0x7e,
    }]);
    e.local_set(2);
    match function {
        FN_ADD | FN_SUB => {
            // add: the result's sign differs from both operands' signs, that is
            // ((a ^ r) & (b ^ r)) < 0; sub: ((a ^ b) & (a ^ r)) < 0
            e.local_get(0);
            e.local_get(if function == FN_ADD { 2 } else { 1 });
            e.op(&[0x85]); // i64.xor
            e.local_get(if function == FN_ADD { 1 } else { 0 });
            e.local_get(2);
            e.op(&[0x85]); // i64.xor
            e.op(&[0x83]); // i64.and
            e.const_i64(0);
            e.op(&[0x53]); // i64.lt_s
            e.op(&[0x04, 0x40, 0x00, 0x0b]); // if unreachable end
        }
        _ => {
            // mul: when a is not zero, r / a must give b back. The one case that
            // division cannot check, -1 times the smallest Int, makes r / a the
            // smallest Int over -1, which traps on its own.
            e.local_get(0);
            e.op(&[0x50, 0x45]); // i64.eqz, i32.eqz: a != 0
            e.op(&[0x04, 0x40]); // if
            e.local_get(2);
            e.local_get(0);
            e.op(&[0x7f]); // i64.div_s
            e.local_get(1);
            e.op(&[0x52]); // i64.ne
            e.op(&[0x04, 0x40, 0x00, 0x0b]); // if unreachable end
            e.op(&[0x0b]); // end
        }
    }
    e.local_get(2);
    let mut body = Vec::new();
    uleb(1, &mut body); // one local declaration group
    uleb(1, &mut body); // the result
    body.push(0x7e); // i64
    body.extend_from_slice(&e.code);
    body.push(0x0b); // end
    body
}

/// Compile a program to a WebAssembly module. The module exports `run`, which
/// prints through `env.print(i64)`. Integer arithmetic is checked: a result that
/// does not fit in 64 bits traps, where `uol run` refuses it with `UOL-RUN-015`.
/// A function declared at the top with Int or Bool parameters and result is a
/// WebAssembly function of i64s; a chain of more than `MAX_CALL_DEPTH` calls
/// traps, where `uol run` refuses it with `UOL-RUN-016`.
pub fn compile(program: &Program, _mode: &str) -> Result<Vec<u8>> {
    // a type whose contents are checked (deviations sections 132 and 136) has
    // no WebAssembly form: a `let` declaring one is refused like a parameter
    // or a result, not compiled as if it were not declared
    let shaped = |t: &str| {
        crate::typing::SHAPED_TYPES.contains(&t.to_lowercase().as_str()) || crate::typing::address_chain(t).is_some()
    };
    if let Some((t, line)) = crate::typing::first_declared(program, &shaped) {
        return Err(refuse(
            "UOL-CODEGEN-011",
            format!("{} is a declared type whose contents are checked, and this backend has no such type", t),
            line,
        ));
    }
    // a secure-zone function's body is a secure zone (deviations section 134)
    if let Some((name, line)) = crate::capability::secure_zone_fn(program) {
        return Err(refuse(
            "UOL-CODEGEN-004",
            format!("a secure zone holds key material, which this backend never sees: fn {:?} is @zone(secure)", name),
            line,
        ));
    }
    // the signatures first, so that any body may call any function
    let mut fns = std::collections::HashMap::new();
    let mut order: Vec<&Stmt> = Vec::new();
    for stmt in &program.body {
        if let Stmt::Fn { name, params, ret, line, .. } = stmt {
            let ret_ty = declared(ret.as_deref()).ok_or_else(|| {
                refuse(
                    "UOL-CODEGEN-011",
                    format!(
                        "fn {:?} needs a declared Int or Bool result here (-> int or -> bool): an i64 has no null and no other type",
                        name
                    ),
                    *line,
                )
            })?;
            let mut types = Vec::new();
            for (param, ty) in params {
                types.push(declared(ty.as_deref()).ok_or_else(|| {
                    refuse(
                        "UOL-CODEGEN-011",
                        format!("fn {:?} parameter {:?} needs a declared Int or Bool type here", name, param),
                        *line,
                    )
                })?);
            }
            let index = FN_MUL + 1 + order.len() as u64;
            if fns.insert(name.clone(), FnSig { index, params: types, ret: ret_ty }).is_some() {
                return Err(refuse(
                    "UOL-CODEGEN-024",
                    format!("fn {:?} is declared twice, and a module has one function per name", name),
                    *line,
                ));
            }
            order.push(stmt);
        }
    }

    let new_encoder = |ret| Encoder { code: Vec::new(), locals: 0, slots: Vec::new(), fns: fns.clone(), ret };

    let mut run = new_encoder(None);
    // a module run a second time after a trap starts with no call counted
    run.op(&[0x41, 0x00]);
    run.index_op(0x24, GLOBAL_CALLS);
    for stmt in &program.body {
        if !matches!(stmt, Stmt::Fn { .. }) {
            run.stmt(stmt)?;
        }
    }

    let mut bodies: Vec<(usize, Vec<u8>)> = Vec::new(); // (arity, body)
    for stmt in &order {
        let Stmt::Fn { name, params, body, line, .. } = stmt else { unreachable!() };
        let sig = fns[name].clone();
        if !always_returns(body) {
            return Err(refuse(
                "UOL-CODEGEN-011",
                format!(
                    "fn {:?} can end without a return, where the interpreter gives null, which an i64 cannot hold: end every path with return",
                    name
                ),
                *line,
            ));
        }
        let mut e = new_encoder(Some(sig.ret));
        for ((param, _), ty) in params.iter().zip(sig.params.iter()) {
            e.declare(param, *ty);
        }
        e.enter_call();
        e.block(body)?;
        e.op(&[0x00]); // unreachable: every path returned before this point
        let mut code = Vec::new();
        uleb(1, &mut code); // one local declaration group
        uleb((e.locals - params.len()) as u64, &mut code);
        code.push(0x7e); // i64
        code.extend_from_slice(&e.code);
        code.push(0x0b); // end
        bodies.push((params.len(), code));
    }

    let mut module = vec![0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00];

    // type: 0 = (i64) -> (), 1 = () -> (), 2 = (i64, i64) -> i64, then one
    // (i64 x n) -> i64 per other arity a user function has
    let mut arities: Vec<usize> = vec![2];
    for (arity, _) in &bodies {
        if !arities.contains(arity) {
            arities.push(*arity);
        }
    }
    let type_of = |arity: usize| 2 + arities.iter().position(|a| *a == arity).expect("listed") as u64;
    let mut types = Vec::new();
    uleb(2 + arities.len() as u64, &mut types);
    types.extend_from_slice(&[0x60, 0x01, 0x7e, 0x00]);
    types.extend_from_slice(&[0x60, 0x00, 0x00]);
    for arity in &arities {
        types.push(0x60);
        uleb(*arity as u64, &mut types);
        types.extend(std::iter::repeat(0x7e).take(*arity));
        types.extend_from_slice(&[0x01, 0x7e]);
    }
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

    // function: run (type 1), add, sub and mul (type 2), then the user's
    let mut functions = Vec::new();
    uleb(4 + bodies.len() as u64, &mut functions);
    uleb(1, &mut functions);
    for _ in 0..3 {
        uleb(2, &mut functions);
    }
    for (arity, _) in &bodies {
        uleb(type_of(*arity), &mut functions);
    }
    section(FUNCTION, functions, &mut module);

    // global: the running calls, a mutable i32 that starts at 0
    section(GLOBAL, vec![0x01, 0x7f, 0x01, 0x41, 0x00, 0x0b], &mut module);

    // export: "run" -> function index 1 (index 0 is the import)
    let mut exports = Vec::new();
    uleb(1, &mut exports);
    uleb(3, &mut exports);
    exports.extend_from_slice(b"run");
    exports.push(0x00);
    uleb(FN_RUN, &mut exports);
    section(EXPORT, exports, &mut module);

    // code
    let mut run_body = Vec::new();
    uleb(1, &mut run_body); // one local declaration group
    uleb(run.locals as u64, &mut run_body);
    run_body.push(0x7e); // i64
    run_body.extend_from_slice(&run.code);
    run_body.push(0x0b); // end
    let mut code = Vec::new();
    uleb(4 + bodies.len() as u64, &mut code);
    let helpers = [run_body, helper(FN_ADD), helper(FN_SUB), helper(FN_MUL)];
    for body in helpers.iter().chain(bodies.iter().map(|(_, b)| b)) {
        uleb(body.len() as u64, &mut code);
        code.extend_from_slice(body);
    }
    section(CODE, code, &mut module);

    Ok(module)
}
