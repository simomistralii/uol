//! Static types, inferred where the program makes them knowable.
//!
//! UOL has no type checker for expressions: `uol check` refuses unknown names,
//! arity mistakes and mode violations, and the interpreter decides the rest at
//! runtime. A compiled target cannot always do that, because some languages have
//! one number type (JavaScript) or need a declared type (C).
//!
//! This module answers one question for a backend: *what is the type of this
//! expression, as far as the source says?* `Unknown` is a real answer, and a
//! backend that cannot proceed without an answer refuses by code rather than
//! guessing.
//!
//! It exists because of a specific bug: `7.0 / 2` must be `3.5` (spec section 5),
//! and JavaScript cannot tell `7.0` from `7` at runtime, so the decision has to be
//! made from the source, not from the value.

use std::collections::HashMap;

use crate::ast::*;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Ty {
    Int,
    Float,
    Str,
    Bool,
    /// the source does not say: an untyped parameter, or a builtin result
    Unknown,
}

impl Ty {
    pub fn of_declared(name: &str) -> Ty {
        match name {
            "int" | "Int" => Ty::Int,
            "float" | "Float" => Ty::Float,
            "str" | "Str" => Ty::Str,
            "bool" | "Bool" => Ty::Bool,
            _ => Ty::Unknown,
        }
    }

    pub fn is_numeric(self) -> bool {
        matches!(self, Ty::Int | Ty::Float)
    }
}

/// Every expression's type, keyed by its address in the AST.
///
/// The AST lives for the whole compilation, so the address is stable for that
/// long, and a backend that already holds `&Expr` can look its own node up.
pub type Types = HashMap<usize, Ty>;

pub fn key(expr: &Expr) -> usize {
    expr as *const Expr as usize
}

/// Infer every expression's type in a program. Types that the source does not
/// settle come back as `Unknown` rather than as a guess.
pub fn infer_all(program: &Program) -> Types {
    let mut infer = Infer { types: HashMap::new(), scopes: vec![HashMap::new()], fns: HashMap::new() };
    for stmt in &program.body {
        if let Stmt::Fn { name, params, ret, .. } = stmt {
            let params: Vec<Ty> = params
                .iter()
                .map(|(_, ty)| ty.as_deref().map(Ty::of_declared).unwrap_or(Ty::Unknown))
                .collect();
            let ret = ret.as_deref().map(Ty::of_declared).unwrap_or(Ty::Unknown);
            infer.fns.insert(name.clone(), (params, ret));
        }
    }
    for stmt in &program.body {
        infer.stmt(stmt);
    }
    infer.types
}

struct Infer {
    types: Types,
    scopes: Vec<HashMap<String, Ty>>,
    fns: HashMap<String, (Vec<Ty>, Ty)>,
}

impl Infer {
    fn bind(&mut self, name: &str, ty: Ty) {
        self.scopes.last_mut().expect("a scope").insert(name.to_string(), ty);
    }

    fn lookup(&self, name: &str) -> Ty {
        self.scopes
            .iter()
            .rev()
            .find_map(|scope| scope.get(name).copied())
            .unwrap_or(Ty::Unknown)
    }

    fn stmt(&mut self, stmt: &Stmt) {
        match stmt {
            Stmt::Let { name, ty, value, .. } => {
                let inferred = self.expr(value);
                let declared = ty.as_deref().map(Ty::of_declared);
                self.bind(name, declared.filter(|t| *t != Ty::Unknown).unwrap_or(inferred));
            }
            Stmt::Assign { name, value, .. } => {
                self.expr(value);
                let _ = name;
            }
            Stmt::Print(e, _) | Stmt::ExprStmt(e, _) | Stmt::Assert(e, _) => {
                self.expr(e);
            }
            Stmt::If { cond, then_body, else_body, .. } => {
                self.expr(cond);
                self.block(then_body);
                self.block(else_body);
            }
            Stmt::While { cond, body, .. } => {
                self.expr(cond);
                self.block(body);
            }
            Stmt::Try { body, var, handler, .. } => {
                self.block(body);
                self.scopes.push(HashMap::new());
                self.bind(var, Ty::Unknown);
                for inner in handler {
                    self.stmt(inner);
                }
                self.scopes.pop();
            }
            Stmt::For { var, iter, body, .. } => {
                self.expr(iter);
                self.scopes.push(HashMap::new());
                self.bind(var, Ty::Unknown);
                for inner in body {
                    self.stmt(inner);
                }
                self.scopes.pop();
            }
            Stmt::Fn { params, body, .. } => {
                self.scopes.push(HashMap::new());
                for (name, ty) in params {
                    let ty = ty.as_deref().map(Ty::of_declared).unwrap_or(Ty::Unknown);
                    self.bind(name, ty);
                }
                for inner in body {
                    self.stmt(inner);
                }
                self.scopes.pop();
            }
            Stmt::Return(Some(e), _) => {
                self.expr(e);
            }
            Stmt::Agent { params, body, .. } => {
                self.scopes.push(HashMap::new());
                for (name, ty) in params {
                    let ty = ty.as_deref().map(Ty::of_declared).unwrap_or(Ty::Unknown);
                    self.bind(name, ty);
                }
                for inner in body {
                    self.stmt(inner);
                }
                self.scopes.pop();
            }
            _ => {}
        }
    }

    fn block(&mut self, body: &[Stmt]) {
        self.scopes.push(HashMap::new());
        for stmt in body {
            self.stmt(stmt);
        }
        self.scopes.pop();
    }

    fn expr(&mut self, expr: &Expr) -> Ty {
        let ty = match expr {
            Expr::Int(_) => Ty::Int,
            Expr::Float(_) => Ty::Float,
            Expr::Str(_) => Ty::Str,
            Expr::Bool(_) => Ty::Bool,
            Expr::List(_) => Ty::Unknown,
            Expr::Map(_) => Ty::Unknown,
            Expr::Var(name) => self.lookup(name),
            Expr::Unary(UnOp::Neg, inner) => {
                let inner_ty = self.expr(inner);
                if inner_ty.is_numeric() {
                    inner_ty
                } else {
                    Ty::Unknown
                }
            }
            Expr::Unary(UnOp::Not, inner) => {
                self.expr(inner);
                Ty::Bool
            }
            Expr::Binary(op, left, right) => {
                let lt = self.expr(left);
                let rt = self.expr(right);
                match op {
                    BinOp::And | BinOp::Or => Ty::Bool,
                    BinOp::Eq | BinOp::Ne | BinOp::Lt | BinOp::Gt | BinOp::Le | BinOp::Ge => Ty::Bool,
                    BinOp::Add if lt == Ty::Str || rt == Ty::Str => Ty::Str,
                    BinOp::Add | BinOp::Sub | BinOp::Mul | BinOp::Div | BinOp::Mod => {
                        if lt == Ty::Float || rt == Ty::Float {
                            Ty::Float
                        } else if lt == Ty::Int && rt == Ty::Int {
                            Ty::Int
                        } else {
                            Ty::Unknown
                        }
                    }
                }
            }
            Expr::Call(Callee::Fn(name), args) => {
                for arg in args {
                    self.expr(arg);
                }
                self.fns.get(name).map(|(_, ret)| *ret).unwrap_or(Ty::Unknown)
            }
            Expr::Call(Callee::Builtin(name), args) => {
                for arg in args {
                    self.expr(arg);
                }
                match *name {
                    "LEN" => Ty::Int,
                    "STR" => Ty::Str,
                    "INT" => Ty::Int,
                    "TYPE" => Ty::Str,
                    _ => Ty::Unknown,
                }
            }
            Expr::Index(base, index) => {
                self.expr(base);
                self.expr(index);
                Ty::Unknown
            }
            Expr::Field(base, _) => {
                self.expr(base);
                Ty::Unknown
            }
            Expr::Spawn { args, .. } => {
                for arg in args {
                    self.expr(arg);
                }
                Ty::Unknown
            }
        };
        self.types.insert(key(expr), ty);
        ty
    }
}

// ------------------------------------------------------------------ shaped types

/// The declared types whose contents are checked, not only their kind
/// (docs/deviations.md section 132). Each is a string, or for `Amount` also an
/// Int, and a value of the right kind with the wrong contents is refused with
/// `UOL-TYPE-003` as a value of the wrong kind is. The interpreter, the
/// JavaScript target and the Rust target check them with the same rules; C and
/// WebAssembly have no such types and refuse a program that declares one.
pub const SHAPED_TYPES: &[&str] = &["hash", "genesishash", "finality", "network", "amount"];

/// The values of `Finality`: the owner's three words (`unfinalized`,
/// `finalized`, `rooted`) and specification v1.1's (`pending`, `confirmed(n)`,
/// `safe`, `finalized`), which is what a balance's `finality` and
/// `finality_detail` hold.
pub const FINALITIES: &[&str] = &["pending", "safe", "finalized", "unfinalized", "rooted"];

/// The values of `Network`: the four a node's `network` clause names, and the
/// test and development networks that chains name by their own names.
pub const NETWORKS: &[&str] =
    &["mainnet", "testnet", "regtest", "devnet", "sepolia", "holesky", "amoy", "fuji", "gethdev", "local"];

/// 32 bytes of hex, with or without `0x`: a transaction id, a block hash, a
/// genesis hash.
pub fn is_hash32(s: &str) -> bool {
    let body = s.strip_prefix("0x").unwrap_or(s);
    body.len() == 64 && body.bytes().all(|b| b.is_ascii_hexdigit())
}

/// One of `FINALITIES`, or `confirmed(n)` with n a whole number from 1.
pub fn is_finality(s: &str) -> bool {
    if FINALITIES.contains(&s) {
        return true;
    }
    match s.strip_prefix("confirmed(").and_then(|r| r.strip_suffix(')')) {
        Some(n) => !n.is_empty() && !n.starts_with('0') && n.len() <= 18 && n.bytes().all(|b| b.is_ascii_digit()),
        None => false,
    }
}

pub fn is_network(s: &str) -> bool {
    NETWORKS.contains(&s)
}

/// An amount written as text: whole digits, then at most one `.` and more
/// digits (`"1.5"`, a balance's `amount`; `"1500000000000000000"`, its `raw`).
/// No sign, no exponent: an amount is never negative and never approximate.
pub fn is_amount_text(s: &str) -> bool {
    let (whole, frac) = match s.split_once('.') {
        Some((w, f)) => (w, Some(f)),
        None => (s, None),
    };
    let digits = |t: &str| !t.is_empty() && t.bytes().all(|b| b.is_ascii_digit());
    digits(whole) && frac.map(digits).unwrap_or(true)
}

/// What is wrong with a string given to a shaped type, as the refusal names
/// it after "is given a Str", or `None` when it fits.
pub fn shape_of_text(declared: &str, s: &str) -> Option<&'static str> {
    match declared {
        "hash" | "genesishash" if !is_hash32(s) => Some("that is not 32 bytes of hex"),
        "finality" if !is_finality(s) => {
            Some("that is not a finality (pending, confirmed(n), safe, finalized, unfinalized, rooted)")
        }
        "network" if !is_network(s) => Some("that is not a network this build knows"),
        "amount" if !is_amount_text(s) => Some("that is not an amount (digits, at most one point)"),
        _ => None,
    }
}
