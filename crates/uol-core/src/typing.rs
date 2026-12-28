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
use crate::diag::{Diagnostic, Result};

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
pub const SHAPED_TYPES: &[&str] =
    &["hash", "genesishash", "finality", "network", "amount", "chainid", "signature", "feerate"];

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
        "chainid" if !is_chain_id(s) => Some("that is not a chain this build knows"),
        _ => None,
    }
}

// ------------------------------------------- ChainId, Signature, FeeRate (section 136)

/// A `ChainId` is a chain key this build knows: the keys a node's `chain`
/// clause takes (`btc-regtest`, `eth-sepolia`, `sol-devnet`), in lower case.
/// Not the EVM chain id, which the Bitcoin family and Solana do not have.
pub fn is_chain_id(s: &str) -> bool {
    crate::interp::CHAINS.contains(&s)
}

/// The schemes of the message signatures `sign` returns (`uol_message.py`,
/// `uol_typed.py`), each with the text its `signature` is.
pub const SIGNATURE_SCHEMES: &[&str] = &["eip191-personal-sign", "eip712", "solana-offchain-v0", "bip137", "bip322-simple"];

fn base64_chars(s: &str) -> bool {
    base64_bytes(s.as_bytes())
}

fn base64_bytes(s: &[u8]) -> bool {
    s.iter().all(|b| b.is_ascii_alphanumeric() || *b == b'+' || *b == b'/')
}

/// Bytes written as hex: an even number of digits, at least two, with or
/// without `0x` (an EVM raw transaction has it, a Bitcoin one does not).
pub fn is_hex_bytes(s: &str) -> bool {
    let body = s.strip_prefix("0x").unwrap_or(s);
    !body.is_empty() && body.len() % 2 == 0 && body.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Standard base64 with its padding: a multiple of four characters, `=` only
/// at the end and at most twice.
pub fn is_base64(s: &str) -> bool {
    let body = s.strip_suffix("==").or_else(|| s.strip_suffix('=')).unwrap_or(s);
    !s.is_empty() && s.len() % 4 == 0 && base64_chars(body)
}

/// A PSBT as text: base64 of bytes that start with the magic `psbt\xff`.
pub fn is_psbt_text(s: &str) -> bool {
    s.starts_with("cHNidP8") && is_base64(s)
}

/// Whether `sig` is the text a signature of `scheme` is, as the sidecar writes
/// it: 65 bytes of hex after `0x` for EIP-191 and EIP-712, 64 bytes of hex for
/// Solana's off-chain message, 65 bytes of base64 for BIP-137, and `smp` and
/// the base64 of a one-item witness holding a 64-byte Schnorr signature for
/// BIP-322's simple form.
pub fn is_scheme_signature(scheme: &str, sig: &str) -> bool {
    let hex = |t: &str, n: usize| t.len() == n && t.bytes().all(|b| b.is_ascii_hexdigit());
    match scheme {
        "eip191-personal-sign" | "eip712" => sig.strip_prefix("0x").map_or(false, |b| hex(b, 130)),
        "solana-offchain-v0" => hex(sig, 128),
        "bip137" => sig.len() == 88 && sig.ends_with('=') && base64_bytes(&sig.as_bytes()[..87]),
        "bip322-simple" => sig.len() == 91 && sig.starts_with("smpAU") && base64_chars(&sig[3..]),
        _ => false,
    }
}

/// The units a `FeeRate` is written in: what each family's builtins take and
/// report (sat/vB for the Bitcoin family's `fee_rate` and `max_fee_rate`, wei
/// per gas for an EVM `max_fee_per_gas`, gwei per gas as people write it, and
/// Solana's lamports per signature and micro-lamports per compute unit).
pub const FEE_UNITS: &[&str] = &["sat/vB", "wei/gas", "gwei/gas", "microlamports/cu", "lamports/signature"];

/// The units with nothing smaller: a rate in them is a whole number.
pub const WHOLE_FEE_UNITS: &[&str] = &["wei/gas", "microlamports/cu", "lamports/signature"];

/// What the refusals say after "is given a" (deviations section 136). The
/// JavaScript and Rust targets emit these same texts.
pub const SIG_NOT_A_SIGNATURE: &str =
    "Map that is not a signature (a signed raw_tx or psbt, or a scheme and its signature)";
pub const SIG_BAD_RAW_TX: &str = "Map whose raw_tx is not a transaction's encoding (hex, or base64 when encoding says so)";
pub const SIG_BAD_PSBT: &str = "Map whose psbt is not a PSBT (base64 that starts cHNidP8)";
pub const FEE_NO_UNIT: &str = "number with no unit";
pub const FEE_BAD_UNIT: &str =
    "Map whose unit is not one this build knows (sat/vB, wei/gas, gwei/gas, microlamports/cu, lamports/signature)";
pub const FEE_BAD_VALUE: &str = "Map whose value is not a rate (a number, or digits with at most one point, not negative)";

/// One field of a map, as the checks below read it.
pub enum Field<'a> {
    Missing,
    Str(&'a str),
    Int(i64),
    Float(f64),
    Bool(bool),
    Other,
}

/// What is wrong with a map given to `Signature`, or `None` when it is one:
/// a signed transaction (`signed_locally` and a `raw_tx` in its encoding), a
/// signed PSBT (`signed_locally` and a `psbt`), or a message signature (a
/// `scheme` this build signs with and a `signature` of that scheme's shape).
pub fn signature_wrong<'a>(get: &dyn Fn(&str) -> Field<'a>) -> Option<String> {
    if matches!(get("signed_locally"), Field::Bool(true)) {
        match get("raw_tx") {
            Field::Missing => {}
            Field::Str(raw) => {
                let ok = if matches!(get("encoding"), Field::Str("base64")) { is_base64(raw) } else { is_hex_bytes(raw) };
                return if ok { None } else { Some(SIG_BAD_RAW_TX.to_string()) };
            }
            _ => return Some(SIG_BAD_RAW_TX.to_string()),
        }
        match get("psbt") {
            Field::Missing => {}
            Field::Str(p) if is_psbt_text(p) => return None,
            _ => return Some(SIG_BAD_PSBT.to_string()),
        }
    }
    if let Field::Str(scheme) = get("scheme") {
        if SIGNATURE_SCHEMES.contains(&scheme) {
            return match get("signature") {
                Field::Str(sig) if is_scheme_signature(scheme, sig) => None,
                _ => Some(format!("Map whose signature is not in the form of scheme {}", scheme)),
            };
        }
    }
    Some(SIG_NOT_A_SIGNATURE.to_string())
}

/// What is wrong with a map given to `FeeRate`, or `None` when it is one: a
/// `unit` from `FEE_UNITS` and a `value` that is a number or amount text, not
/// negative, and whole in a unit with nothing smaller. A Float is taken
/// because the Bitcoin family's own `fee_rate` is one; it is judged by its
/// value, as JavaScript, which has one number type, can judge it too.
pub fn fee_rate_wrong<'a>(get: &dyn Fn(&str) -> Field<'a>) -> Option<String> {
    let unit = match get("unit") {
        Field::Str(u) if FEE_UNITS.contains(&u) => u,
        _ => return Some(FEE_BAD_UNIT.to_string()),
    };
    let whole = WHOLE_FEE_UNITS.contains(&unit);
    let fraction = || Some(format!("Map whose value is not a whole number of {}", unit));
    match get("value") {
        Field::Int(i) if i >= 0 => None,
        Field::Float(f) if f.is_finite() && f >= 0.0 => {
            if whole && f.fract() != 0.0 {
                fraction()
            } else {
                None
            }
        }
        Field::Str(s) if is_amount_text(s) => {
            if whole && s.contains('.') {
                fraction()
            } else {
                None
            }
        }
        _ => Some(FEE_BAD_VALUE.to_string()),
    }
}

/// The first declared type in a program, anywhere (a `let`, a function's
/// parameter or result, an agent's parameter), that `pred` picks, with its
/// line: what a compiled target that cannot check it refuses.
pub fn first_declared(program: &Program, pred: &dyn Fn(&str) -> bool) -> Option<(String, usize)> {
    fn walk(body: &[Stmt], pred: &dyn Fn(&str) -> bool) -> Option<(String, usize)> {
        for s in body {
            let found = match s {
                Stmt::Let { ty: Some(t), line, .. } if pred(t) => Some((t.clone(), *line)),
                Stmt::Fn { params, ret, body, line, .. } => params
                    .iter()
                    .filter_map(|(_, t)| t.as_ref())
                    .chain(ret.iter())
                    .find(|t| pred(t))
                    .map(|t| (t.clone(), *line))
                    .or_else(|| walk(body, pred)),
                Stmt::Agent { params, body, line, .. } => params
                    .iter()
                    .filter_map(|(_, t)| t.as_ref())
                    .find(|t| pred(t))
                    .map(|t| (t.clone(), *line))
                    .or_else(|| walk(body, pred)),
                Stmt::If { then_body, else_body, .. } => walk(then_body, pred).or_else(|| walk(else_body, pred)),
                Stmt::While { body, .. } | Stmt::For { body, .. } | Stmt::Secure(body, _) => walk(body, pred),
                Stmt::Try { body, handler, .. } => walk(body, pred).or_else(|| walk(handler, pred)),
                _ => None,
            };
            if found.is_some() {
                return found;
            }
        }
        None
    }
    walk(&program.body, pred)
}

/// `Address[btc-mainnet]` -> `Some("btc-mainnet")`, in lower case: an address
/// bound to a chain (deviations section 136). A bare `Address` is `None`.
pub fn address_chain(declared: &str) -> Option<String> {
    let lower = declared.to_lowercase();
    lower.strip_prefix("address[").and_then(|r| r.strip_suffix(']')).map(|c| c.to_string())
}

/// A compiled target that does not carry the per-chain address validation
/// refuses a program that declares `Address[chain]`, rather than check
/// something weaker than the interpreter does (deviations section 136).
pub fn refuse_chain_bound_address(program: &Program, target: &str) -> Result<()> {
    match first_declared(program, &|t| address_chain(t).is_some()) {
        Some((t, line)) => Err(Diagnostic::new(
            "UOL-CODEGEN-036",
            format!("{} is checked by the address rules of its chain, which the {} target does not carry", t, target),
            line.max(1),
            1,
        )
        .with_hint("run the program with uol run, or declare the value Str and let the builtins that take it check it")),
        None => Ok(()),
    }
}
