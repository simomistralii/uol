//! Static checks. Three of these are refusals the spec asks for, not warnings:
//! a third-party endpoint, a broadcast of something not locally signed, and key
//! material touched outside a `secure` block.

use std::collections::{HashMap, HashSet};

use crate::ast::*;
use crate::diag::{Diagnostic, Result};

pub const PROVIDER_TOKENS: &[&str] = &[
    "etherscan", "infura", "alchemy", "quicknode", "blockstream", "solscan", "moralis", "ankr",
    "chainstack", "getblock", "publicnode", "llamarpc", "drpc", "helius", "covalenthq",
];

/// Type names the specification requires to exist as first-class types. Ones
/// marked implemented are enforced; the rest are recognised and refused with
/// UOL-TYPE-002 so a program never fails with a confusing "unknown type".
const SPEC_ONLY_TYPES: &[&str] = &[
    "psbt", "txbuilder", "feerate", "gasestimate", "computebudget", "merkleproof", "header",
    "spvproof", "inclusionproof", "chainid", "genesishash", "fork", "forkpoint",
    "thresholdsignature", "musignonce", "frostnonce", "shamirshare", "zkproof", "circuit",
    "witness", "prover", "verifier", "verifyingkey", "csprng", "seed", "capability",
    "signedpackage", "sbom", "provenance", "reorg", "syncstate", "nodehealth", "keyhandle",
    "entropysource", "auditlog", "securezone", "finality", "network", "csprng", "seed",
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    Read,
    Sign,
    Audit,
}

impl Mode {
    pub fn parse(name: &str) -> Option<Mode> {
        match name.to_lowercase().as_str() {
            "read" | "lecture" | "قراءة" => Some(Mode::Read),
            "sign" | "signature" | "توقيع" => Some(Mode::Sign),
            "audit" | "auditmode" | "تدقيق" => Some(Mode::Audit),
            _ => None,
        }
    }

    pub fn name(&self) -> &'static str {
        match self {
            Mode::Read => "read",
            Mode::Sign => "sign",
            Mode::Audit => "audit",
        }
    }

    /// Builtins this mode refuses, with the reason.
    fn forbidden(&self, builtin: &str) -> Option<&'static str> {
        match (self, builtin) {
            (Mode::Read, "SIGN") => Some("read programs do not sign"),
            (Mode::Read, "BROADCAST") => Some("read programs never broadcast"),
            (Mode::Audit, "SIGN") => Some("audit programs do not sign"),
            (Mode::Audit, "BROADCAST") => Some("audit programs have no network access"),
            (Mode::Audit, "BALANCE") => Some("audit programs have no network access"),
            (Mode::Audit, "WATCH") => Some("audit programs have no network access"),
            (Mode::Audit, "MNEMONIC") => Some("audit programs do not create key material"),
            _ => None,
        }
    }
}

const NOMINAL_TYPES: &[&str] = &[
    "int", "float", "str", "bool", "list", "map", "any", "mnemonic", "privatekey", "publickey",
    "address", "signature", "curvepoint", "transaction", "block", "receipt", "log", "event", "proof",
    "certificate", "auditreport", "node", "chain", "balance",
];

#[derive(Debug, Default)]
pub struct Report {
    pub mode: String,
    pub nodes: Vec<String>,
    pub functions: Vec<String>,
    pub warnings: Vec<String>,
}

struct Ctx {
    mode: Mode,
    scopes: Vec<HashSet<String>>,
    signed: HashSet<String>,
    nodes: HashMap<String, String>,
    functions: HashMap<String, usize>,
    secure_depth: usize,
    report: Report,
}

pub fn check(prog: &Program) -> Result<Report> {
    let mode = match &prog.mode {
        None => {
            return Err(Diagnostic::new(
                "UOL-MODE-001",
                "this program declares no execution mode".to_string(),
                1,
                1,
            )
            .with_hint("add one of: mode read | mode sign | mode audit"))
        }
        Some(name) => Mode::parse(name).ok_or_else(|| {
            Diagnostic::new(
                "UOL-MODE-002",
                format!("unknown mode {:?}; a program is read, sign or audit", name),
                1,
                1,
            )
        })?,
    };
    let mut ctx = Ctx {
        mode,
        scopes: vec![HashSet::new()],
        signed: HashSet::new(),
        nodes: HashMap::new(),
        functions: HashMap::new(),
        secure_depth: 0,
        report: Report::default(),
    };
    // pre-pass: nodes and function signatures are visible before use
    collect(prog, &mut ctx);
    for stmt in &prog.body {
        ctx.stmt(stmt)?;
    }
    ctx.report.mode = mode.name().to_string();
    Ok(ctx.report)
}

fn collect(prog: &Program, ctx: &mut Ctx) {
    fn walk(stmts: &[Stmt], ctx: &mut Ctx) {
        for s in stmts {
            match s {
                Stmt::Node(n) => {
                    ctx.nodes.insert(n.name.clone(), n.chain.clone());
                    ctx.report.nodes.push(n.name.clone());
                }
                Stmt::Fn { name, params, body, .. } => {
                    ctx.functions.insert(name.clone(), params.len());
                    ctx.report.functions.push(name.clone());
                    walk(body, ctx);
                }
                Stmt::If { then_body, else_body, .. } => {
                    walk(then_body, ctx);
                    walk(else_body, ctx);
                }
                Stmt::While { body, .. } | Stmt::For { body, .. } | Stmt::Secure(body, _) => walk(body, ctx),
                _ => {}
            }
        }
    }
    walk(&prog.body, ctx);
}

/// The egress rule, applied to every string literal in the program.
pub fn check_endpoint_literal(s: &str, line: usize, col: usize) -> Result<()> {
    let low = s.to_lowercase();
    for token in PROVIDER_TOKENS {
        if low.contains(token) {
            return Err(Diagnostic::new(
                "UOL-SEC-001",
                format!("string {:?} names the hosted provider {:?}, which UOL refuses", s, token),
                line,
                col,
            )
            .with_hint("point the program at your own node, e.g. rpc(\"http://127.0.0.1:8545\")"));
        }
    }
    if let Some(idx) = low.find("://") {
        let scheme = &low[..idx];
        if !matches!(scheme, "http" | "https" | "ws" | "wss") {
            return Err(Diagnostic::new(
                "UOL-SEC-001",
                format!("scheme {:?} in {:?} is not an RPC transport UOL supports", scheme, s),
                line,
                col,
            ));
        }
        let rest = &s[idx + 3..];
        let authority: String = rest.chars().take_while(|c| *c != '/' && *c != '?' && *c != '#').collect();
        if authority.contains('@') {
            return Err(Diagnostic::new(
                "UOL-SEC-001",
                format!("endpoint {:?} embeds credentials in the URL, which UOL refuses", s),
                line,
                col,
            ));
        }
        let host = if authority.starts_with('[') {
            authority[1..].split(']').next().unwrap_or("").to_string()
        } else {
            authority.split(':').next().unwrap_or("").to_string()
        };
        let host = host.to_lowercase();
        let allowed = host == "localhost"
            || host.ends_with(".local")
            || host == "::1"
            || host == "0.0.0.0"
            || host.starts_with("127.")
            || host.starts_with("10.")
            || host.starts_with("192.168.")
            || host.starts_with("169.254.")
            || host == "host.docker.internal"
            || (host.starts_with("172.") && {
                let second: u32 = host.split('.').nth(1).and_then(|x| x.parse().ok()).unwrap_or(0);
                (16..=31).contains(&second)
            });
        if !allowed {
            return Err(Diagnostic::new(
                "UOL-SEC-001",
                format!("endpoint host {:?} in {:?} is not loopback or private", host, s),
                line,
                col,
            )
            .with_hint("UOL only talks to nodes you run: 127.0.0.1, ::1, localhost, 10/8, 172.16/12, 192.168/16"));
        }
    }
    Ok(())
}

impl Ctx {
    fn declare(&mut self, name: &str, line: usize) -> Result<()> {
        if self.scopes.last().unwrap().contains(name) {
            return Err(Diagnostic::new(
                "UOL-NAME-001",
                format!("{:?} is already declared in this scope", name),
                line,
                1,
            ));
        }
        self.scopes.last_mut().unwrap().insert(name.to_string());
        Ok(())
    }

    fn defined(&self, name: &str) -> bool {
        self.scopes.iter().any(|s| s.contains(name))
    }

    fn stmt(&mut self, stmt: &Stmt) -> Result<()> {
        match stmt {
            Stmt::Let { name, ty, value, line } => {
                if let Some(t) = ty {
                    let lower = t.to_lowercase();
                    if SPEC_ONLY_TYPES.contains(&lower.as_str()) {
                        return Err(Diagnostic::new(
                            "UOL-TYPE-002",
                            format!("type {:?} is declared in the specification but not implemented in this build", t),
                            *line,
                            1,
                        )
                        .with_hint("documented refusal: the type is recognised, nothing constructs or checks it yet"));
                    }
                    if !NOMINAL_TYPES.contains(&lower.as_str()) {
                        return Err(Diagnostic::new(
                            "UOL-TYPE-001",
                            format!("unknown type {:?}", t),
                            *line,
                            1,
                        )
                        .with_hint("known types: Int, Float, Str, Bool, List, Map, Mnemonic, PrivateKey, PublicKey, Address, Signature, Transaction, Proof, Node, Chain"));
                    }
                }
                self.expr(value)?;
                if is_signed_expr(value) {
                    self.signed.insert(name.clone());
                }
                self.declare(name, *line)?;
            }
            Stmt::Assign { name, value, line } => {
                if !self.defined(name) {
                    return Err(Diagnostic::new(
                        "UOL-NAME-002",
                        format!("assignment to undeclared name {:?}", name),
                        *line,
                        1,
                    ));
                }
                self.expr(value)?;
                if is_signed_expr(value) {
                    self.signed.insert(name.clone());
                } else {
                    self.signed.remove(name);
                }
            }
            Stmt::If { cond, then_body, else_body, .. } => {
                self.expr(cond)?;
                self.scopes.push(HashSet::new());
                for s in then_body {
                    self.stmt(s)?;
                }
                self.scopes.pop();
                self.scopes.push(HashSet::new());
                for s in else_body {
                    self.stmt(s)?;
                }
                self.scopes.pop();
            }
            Stmt::While { cond, body, .. } => {
                self.expr(cond)?;
                self.scopes.push(HashSet::new());
                for s in body {
                    self.stmt(s)?;
                }
                self.scopes.pop();
            }
            Stmt::For { var, iter, body, .. } => {
                self.expr(iter)?;
                self.scopes.push(HashSet::new());
                self.declare(var, 1)?;
                for s in body {
                    self.stmt(s)?;
                }
                self.scopes.pop();
            }
            Stmt::Fn { params, body, .. } => {
                self.scopes.push(HashSet::new());
                for (p, _) in params {
                    self.declare(p, 1)?;
                }
                for s in body {
                    self.stmt(s)?;
                }
                self.scopes.pop();
            }
            Stmt::Return(e, _) => {
                if let Some(e) = e {
                    self.expr(e)?;
                }
            }
            Stmt::Print(e, _) | Stmt::Assert(e, _) | Stmt::ExprStmt(e, _) => self.expr(e)?,
            Stmt::Node(n) => {
                for url in n.urls.iter().chain(n.fallback.iter()) {
                    check_endpoint_literal(url, n.line, 1)?;
                }
                if n.chain.is_empty() {
                    return Err(Diagnostic::new(
                        "UOL-NODE-002",
                        format!("node {:?} declares no chain", n.name),
                        n.line,
                        1,
                    )
                    .with_hint("write: node eth = rpc(\"http://127.0.0.1:8545\") chain \"eth\""));
                }
                if !crate::interp::known_chain(&n.chain) {
                    return Err(Diagnostic::new(
                        "UOL-NODE-003",
                        format!("unknown chain {:?} on node {:?}", n.chain, n.name),
                        n.line,
                        1,
                    )
                    .with_hint("known chains: btc, eth, bnb, polygon, sol"));
                }
            }
            Stmt::Secure(body, _) => {
                self.secure_depth += 1;
                self.scopes.push(HashSet::new());
                for s in body {
                    self.stmt(s)?;
                }
                self.scopes.pop();
                self.secure_depth -= 1;
            }
            Stmt::Break(_) | Stmt::Continue(_) | Stmt::Mode(_, _) => {}
        }
        Ok(())
    }

    fn expr(&mut self, e: &Expr) -> Result<()> {
        match e {
            Expr::Str(s) => check_endpoint_literal(s, 1, 1)?,
            Expr::List(items) => {
                for i in items {
                    self.expr(i)?;
                }
            }
            Expr::Map(entries) => {
                for (_, v) in entries {
                    self.expr(v)?;
                }
            }
            Expr::Unary(_, inner) => self.expr(inner)?,
            Expr::Binary(_, l, r) => {
                self.expr(l)?;
                self.expr(r)?;
            }
            Expr::Index(base, idx) => {
                self.expr(base)?;
                self.expr(idx)?;
            }
            Expr::Field(base, _) => self.expr(base)?,
            Expr::Var(name) => {
                if !self.defined(name) && !self.nodes.contains_key(name) {
                    return Err(Diagnostic::new("UOL-NAME-003", format!("unknown name {:?}", name), 1, 1));
                }
            }
            Expr::Call(callee, args) => {
                for a in args {
                    self.expr(a)?;
                }
                match callee {
                    Callee::Builtin(name) => self.builtin(name, args)?,
                    Callee::Fn(name) => match self.functions.get(name).copied() {
                        None => {
                            return Err(Diagnostic::new(
                                "UOL-NAME-004",
                                format!("call to unknown function {:?}", name),
                                1,
                                1,
                            ))
                        }
                        Some(arity) => {
                            if arity != args.len() {
                                return Err(Diagnostic::new(
                                    "UOL-ARITY-001",
                                    format!("function {:?} takes {} argument(s), got {}", name, arity, args.len()),
                                    1,
                                    1,
                                ));
                            }
                        }
                    },
                }
            }
            _ => {}
        }
        Ok(())
    }

    fn builtin(&mut self, name: &str, args: &[Expr]) -> Result<()> {
        let (min, max) = match name {
            "MNEMONIC" => (0, 1),
            "DERIVE" => (2, 3),
            "SIGN" => (3, 4),
            "BROADCAST" => (2, 2),
            "WATCH" => (2, 2),
            "AUDIT" => (1, 1),
            "BALANCE" => (2, 2),
            "ADDRESS" | "LEN" | "STR" | "INT" | "KEYS" | "TYPE" => (1, 1),
            "RANGE" => (1, 2),
            other => {
                return Err(Diagnostic::new(
                    "UOL-NAME-005",
                    format!("unknown builtin {:?}", other),
                    1,
                    1,
                ))
            }
        };
        if args.len() < min || args.len() > max {
            return Err(Diagnostic::new(
                "UOL-ARITY-001",
                format!("{} takes {}{} argument(s), got {}", name, min, if max > min { " to " } else { "" }, args.len()),
                1,
                1,
            ));
        }
        if let Some(reason) = self.mode.forbidden(name) {
            return Err(Diagnostic::new(
                "UOL-MODE-003",
                format!("{} is not available in a {} program: {}", name, self.mode.name(), reason),
                1,
                1,
            )
            .with_hint("declare a different mode, or move this call to a program that declares it"));
        }
        if matches!(name, "MNEMONIC" | "SIGN" | "WATCH") && self.secure_depth == 0 {
            return Err(Diagnostic::new(
                "UOL-SEC-003",
                format!("{} touches key material and must be called inside a secure {{ ... }} block", name),
                1,
                1,
            )
            .with_hint("wrap the calls that hold a mnemonic or produce a signature in secure { ... }"));
        }
        if name == "BROADCAST" {
            let node_ok = match &args[0] {
                Expr::Var(v) => self.nodes.contains_key(v),
                _ => false,
            };
            if !node_ok {
                return Err(Diagnostic::new(
                    "UOL-NODE-001",
                    "broadcast's first argument must be a declared node name".to_string(),
                    1,
                    1,
                ));
            }
            let signed_ok = match &args[1] {
                Expr::Call(Callee::Builtin("SIGN"), _) => true,
                Expr::Var(v) => self.signed.contains(v),
                _ => false,
            };
            if !signed_ok {
                return Err(Diagnostic::new(
                    "UOL-SEC-002",
                    "broadcast refuses a transaction that was not signed locally in this program".to_string(),
                    1,
                    1,
                )
                .with_hint("assign sign(...) to a name first, then broadcast(node, that_name)"));
            }
        }
        if name == "BALANCE" || name == "WATCH" {
            // balance(node, ...) - the node must be declared; watch takes a list of nodes
            if name == "BALANCE" {
                let node_ok = match &args[0] {
                    Expr::Var(v) => self.nodes.contains_key(v),
                    _ => false,
                };
                if !node_ok {
                    return Err(Diagnostic::new(
                        "UOL-NODE-001",
                        "balance's first argument must be a declared node name".to_string(),
                        1,
                        1,
                    ));
                }
            }
        }
        Ok(())
    }
}

fn is_signed_expr(e: &Expr) -> bool {
    matches!(e, Expr::Call(Callee::Builtin("SIGN"), _))
}
