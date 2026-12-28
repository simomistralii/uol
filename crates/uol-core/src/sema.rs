//! Static checks. Three of these are refusals the spec asks for, not warnings:
//! a third-party endpoint, a broadcast of something not locally signed, and key
//! material touched outside a `secure` block.

use std::collections::{HashMap, HashSet};

use crate::address;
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
    "psbt", "txbuilder", "gasestimate", "computebudget", "merkleproof", "header",
    "spvproof", "inclusionproof", "fork", "forkpoint",
    "thresholdsignature", "musignonce", "frostnonce", "shamirshare", "zkproof", "circuit",
    "witness", "prover", "verifier", "verifyingkey", "csprng", "seed", "capability",
    "signedpackage", "sbom", "provenance", "reorg", "syncstate", "nodehealth",
    "entropysource", "auditlog", "securezone", "csprng", "seed",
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

    /// Builtins this mode refuses, with the reason: the first effect of the
    /// builtin (`capability::of_builtin`) that this mode does not allow
    /// (`Cap::refusal`). The capability table is the mode table.
    pub(crate) fn forbidden(&self, builtin: &str) -> Option<&'static str> {
        crate::capability::of_builtin(builtin).iter().find_map(|c| c.refusal(*self))
    }
}

const NOMINAL_TYPES: &[&str] = &[
    "int", "float", "str", "bool", "list", "map", "any", "mnemonic", "privatekey", "publickey", "keyhandle",
    "address", "signature", "curvepoint", "transaction", "block", "receipt", "log", "event", "proof",
    "certificate", "auditreport", "node", "chain", "balance",
    // the shaped types, whose contents are checked too (deviations section 132)
    "hash", "genesishash", "finality", "network", "amount",
    // and the ones section 136 adds (an address bound to a chain is read apart)
    "chainid", "signature", "feerate",
];

#[derive(Debug, Default)]
pub struct Report {
    pub mode: String,
    pub entropy: Option<String>,
    pub nodes: Vec<String>,
    pub functions: Vec<String>,
    pub agents: Vec<String>,
    pub warnings: Vec<String>,
    /// what each function, each agent and the program's own statements may
    /// do: what they declare and what they need (deviations section 134)
    pub capabilities: Vec<UnitCapabilities>,
}

/// One unit's capabilities, as `uol describe` and `uol check --json` print them.
#[derive(Debug, Default, Clone)]
pub struct UnitCapabilities {
    /// "program", "fn" or "agent"
    pub kind: &'static str,
    pub name: String,
    pub line: usize,
    /// what `@capability(...)` lists; `None` when it is not written, and the
    /// mode alone bounds the unit
    pub declared: Option<Vec<String>>,
    /// what the unit needs, each with the calls that reach it
    pub inferred: Vec<(String, String)>,
    /// `@zone(secure)`
    pub secure_zone: bool,
    /// the mode that bounds it: the program's, or the agent's own
    pub mode: &'static str,
}

struct Ctx {
    mode: Mode,
    secrets: HashSet<String>,
    scopes: Vec<HashSet<String>>,
    signed: HashSet<String>,
    /// names bound to rotate(...): their "tx" is a sweep signed in this program
    rotated: HashSet<String>,
    nodes: HashMap<String, String>,
    /// declared models, which only `ask` takes
    models: HashSet<String>,
    functions: HashMap<String, usize>,
    /// a function name declared a second time, and the line of the second
    twice: Option<(String, usize)>,
    secure_depth: usize,
    /// chains a `budget` was declared for
    budgets: HashSet<String>,
    uses_mnemonic: bool,
    /// name -> arity of every declared agent
    agents: HashMap<String, usize>,
    /// set while checking an agent body: no nested agents, no spawning, and no
    /// reaching the caller's secrets
    in_agent: bool,
    /// secrets that exist outside the agent being checked
    outer_secrets: HashSet<String>,
    /// an agent's parameters declared `: Node`: the node it is given at spawn
    node_params: HashSet<String>,
    /// every function's parameters and body, so a call that passes a secret
    /// can have the body checked with that parameter secret
    fn_bodies: HashMap<String, (Vec<String>, Vec<Stmt>)>,
    /// (function, which parameters are secret) already checked that way
    fn_checked: HashSet<(String, Vec<bool>)>,
    /// names bound to a map literal, so a transaction written as
    /// `let tx = {"to": "..."}` has its recipient checked where it is signed
    map_literals: HashMap<String, Vec<(String, Expr)>>,
    /// functions declared `@zone(secure)`: called only from a secure zone
    secure_fns: HashSet<String>,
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
        secrets: HashSet::new(),
        scopes: vec![HashSet::new()],
        signed: HashSet::new(),
        rotated: HashSet::new(),
        nodes: HashMap::new(),
        models: HashSet::new(),
        functions: HashMap::new(),
        twice: None,
        secure_depth: 0,
        budgets: HashSet::new(),
        uses_mnemonic: false,
        agents: HashMap::new(),
        in_agent: false,
        outer_secrets: HashSet::new(),
        node_params: HashSet::new(),
        fn_bodies: HashMap::new(),
        fn_checked: HashSet::new(),
        map_literals: HashMap::new(),
        secure_fns: HashSet::new(),
        report: Report::default(),
    };
    // pre-pass: nodes and function signatures are visible before use
    collect(prog, &mut ctx);
    if let Some((name, line)) = ctx.twice.take() {
        // the second definition replaced the first without a word, so a call
        // ran code its reader had not looked at
        return Err(Diagnostic::new(
            "UOL-NAME-006",
            format!("fn {:?} is declared twice", name),
            line,
            1,
        )
        .with_hint("give the second function another name"));
    }
    for stmt in &prog.body {
        ctx.stmt(stmt)?;
    }
    ctx.report.capabilities = capabilities(prog, mode)?;
    if ctx.uses_mnemonic && prog.entropy.is_none() {
        return Err(Diagnostic::new(
            "UOL-ENTROPY-001",
            "this program generates key material without declaring an entropy source".to_string(),
            1,
            1,
        )
        .with_hint("add one of: entropy hardware | entropy seed_file(\"path\") | @test-only entropy deterministic(\"seed\")"));
    }
    ctx.report.mode = mode.name().to_string();
    ctx.report.entropy = prog.entropy.as_ref().map(|e| e.kind.clone());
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
                Stmt::Model { name, .. } => {
                    ctx.models.insert(name.clone());
                }
                Stmt::Fn { name, params, body, line, annotations, .. } => {
                    if annotations.iter().any(|a| a == "zone(secure)") {
                        ctx.secure_fns.insert(name.clone());
                    }
                    if ctx.functions.contains_key(name) && ctx.twice.is_none() {
                        ctx.twice = Some((name.clone(), *line));
                    }
                    ctx.functions.insert(name.clone(), params.len());
                    ctx.fn_bodies.insert(name.clone(), (params.iter().map(|p| p.0.clone()).collect(), body.clone()));
                    ctx.report.functions.push(name.clone());
                    walk(body, ctx);
                }
                Stmt::If { then_body, else_body, .. } => {
                    walk(then_body, ctx);
                    walk(else_body, ctx);
                }
                Stmt::Agent { name, params, .. } => {
                    ctx.agents.insert(name.clone(), params.len());
                    ctx.report.agents.push(name.clone());
                }
                Stmt::While { body, .. } | Stmt::For { body, .. } | Stmt::Secure(body, _) => walk(body, ctx),
                Stmt::Try { body, handler, .. } => {
                    walk(body, ctx);
                    walk(handler, ctx);
                }
                _ => {}
            }
        }
    }
    walk(&prog.body, ctx);
}

/// A declared type must be one this build knows (`UOL-TYPE-001`), and not one
/// the specification names that nothing implements yet (`UOL-TYPE-002`).
fn check_type_name(t: &str, line: usize) -> Result<()> {
    let lower = t.to_lowercase();
    // `Address[chain]` (deviations section 136): the chain must be one a node
    // may name, and one whose addresses this build validates
    if let Some(chain) = crate::typing::address_chain(t) {
        if let Some((code, message, hint)) = crate::interp::chain_refusal(&chain) {
            return Err(Diagnostic::new(code, format!("{}: {}", t, message), line, 1).with_hint(&hint));
        }
        if !crate::address::validates(&chain) {
            return Err(Diagnostic::new(
                "UOL-TYPE-004",
                format!("{} names {}, which has no addresses this build validates", t, chain),
                line,
                1,
            )
            .with_hint("Address[...] takes a chain of the Bitcoin family, an EVM chain or Solana, such as Address[btc-regtest]"));
        }
        return Ok(());
    }
    if SPEC_ONLY_TYPES.contains(&lower.as_str()) {
        return Err(Diagnostic::new(
            "UOL-TYPE-002",
            format!("type {:?} is declared in the specification but not implemented in this build", t),
            line,
            1,
        )
        .with_hint("documented refusal: the type is recognised, nothing constructs or checks it yet"));
    }
    if !NOMINAL_TYPES.contains(&lower.as_str()) {
        return Err(Diagnostic::new("UOL-TYPE-001", format!("unknown type {:?}", t), line, 1).with_hint(
            "known types: Int, Float, Str, Bool, List, Map, Hash, GenesisHash, Finality, Network, Amount, ChainId, Signature, FeeRate, Address[chain], Mnemonic, PrivateKey, PublicKey, Address, Signature, Transaction, Proof, Node, Chain",
        ));
    }
    Ok(())
}

/// Whether a block holds a secure block, at any depth.
fn contains_secure(body: &[Stmt]) -> bool {
    body.iter().any(|s| match s {
        Stmt::Secure(..) => true,
        Stmt::If { then_body, else_body, .. } => contains_secure(then_body) || contains_secure(else_body),
        Stmt::While { body, .. } | Stmt::For { body, .. } | Stmt::Fn { body, .. } | Stmt::Agent { body, .. } => {
            contains_secure(body)
        }
        Stmt::Try { body, handler, .. } => contains_secure(body) || contains_secure(handler),
        _ => false,
    })
}

/// The egress rule, applied to every string literal in the program.
/// Whether an endpoint is on this machine: 127.0.0.0/8, ::1 or localhost.
pub fn is_loopback_url(url: &str) -> bool {
    let low = url.to_lowercase();
    let rest = match low.split_once("://") {
        Some((scheme, rest)) if scheme == "http" || scheme == "https" => rest,
        _ => return false,
    };
    let authority: String = rest.chars().take_while(|c| *c != '/' && *c != '?' && *c != '#').collect();
    if authority.contains('@') {
        return false;
    }
    let host = if let Some(stripped) = authority.strip_prefix('[') {
        stripped.split(']').next().unwrap_or("").to_string()
    } else {
        authority.split(':').next().unwrap_or("").to_string()
    };
    host == "localhost"
        || host == "::1"
        || (host.starts_with("127.")
            && host.split('.').count() == 4
            && host.split('.').all(|p| p.parse::<u8>().is_ok()))
}

/// Whether a string names a hosted provider: the token anywhere in the host of
/// a URL, or as part of a host name elsewhere (followed by "." or "-", as in
/// "mainnet.infura.io" or "helius-rpc.com"). A word that only contains the
/// token, such as Bitcoin's "getblockchaininfo", names no host.
fn names_provider(low: &str, token: &str) -> bool {
    if let Some((_, rest)) = low.split_once("://") {
        let host: String = rest.chars().take_while(|c| !matches!(c, '/' | '?' | '#')).collect();
        if host.contains(token) {
            return true;
        }
    }
    low.match_indices(token).any(|(i, _)| matches!(low[i + token.len()..].chars().next(), Some('.') | Some('-')))
}

pub fn check_endpoint_literal(s: &str, line: usize, col: usize) -> Result<()> {
    let low = s.to_lowercase();
    for token in PROVIDER_TOKENS {
        if names_provider(&low, token) {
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
    /// `@secret` and friends, on a `let`, a `fn` or an `agent` (`what` names
    /// it). Each capability `@capability(...)` lists must be one the ceiling
    /// allows: the program's mode, or the agent's (`UOL-CAP-001`); a name
    /// outside the closed set is refused (`UOL-CAP-002`), and so is a zone on
    /// anything but a function (`UOL-CAP-006`).
    fn annotations(
        &mut self,
        annotations: &[String],
        line: usize,
        what: &str,
        ceiling: Mode,
        zone_ok: bool,
    ) -> Result<crate::capability::Declared> {
        let declared = crate::capability::declared(annotations)
            .map_err(|(code, message, hint)| Diagnostic::new(code, format!("{}: {}", what, message), line, 1).with_hint(hint))?;
        if declared.secure_zone && !zone_ok {
            return Err(Diagnostic::new(
                "UOL-CAP-006",
                format!("@zone(secure) is written on {}, and a zone is a function's", what),
                line,
                1,
            )
            .with_hint("mark the function that holds key material @zone(secure), or use a secure { ... } block"));
        }
        for cap in declared.caps.iter().flatten() {
            if let Some(reason) = cap.refusal(ceiling) {
                return Err(Diagnostic::new(
                    "UOL-CAP-001",
                    format!("{} declares capability {}, which mode {} does not allow: {}", what, cap.name(), ceiling.name(), reason),
                    line,
                    1,
                )
                .with_hint(&format!("{} needs mode {}", cap.name(), cap.modes().join(" or "))));
            }
        }
        Ok(declared)
    }

    /// Whether a user function reads a secret it was not given as an argument:
    /// a name from an enclosing scope, directly or through a function it calls.
    /// Its result then carries that secret, whatever it is called with.
    fn fn_reads_secret(&self, name: &str, seen: &mut HashSet<String>) -> bool {
        if !seen.insert(name.to_string()) {
            return false;
        }
        let Some((params, body)) = self.fn_bodies.get(name) else { return false };
        let mut vars = HashSet::new();
        let mut fns = HashSet::new();
        names_in_body(body, &mut vars, &mut fns);
        vars.iter().any(|v| self.secrets.contains(v) && !params.contains(v))
            || fns.iter().any(|f| self.fn_reads_secret(f, seen))
    }

    /// The first user function an expression calls that reads a secret it was
    /// not given.
    fn fn_reading_secret(&self, e: &Expr) -> Option<String> {
        let mut vars = HashSet::new();
        let mut fns = HashSet::new();
        names_in_expr(e, &mut vars, &mut fns);
        let mut sorted: Vec<String> = fns.into_iter().collect();
        sorted.sort();
        sorted.into_iter().find(|f| self.fn_reads_secret(f, &mut HashSet::new()))
    }

    fn check_no_secret(&self, e: &Expr, code: &'static str, where_: &str) -> Result<()> {
        if secret_in(e, &self.secrets).is_none() {
            if let Some(f) = self.fn_reading_secret(e) {
                return Err(Diagnostic::new(
                    code,
                    format!("{}(...) reads a secret, so what it returns may not be used in {}", f, where_),
                    1,
                    1,
                )
                .with_hint("branch on a public value, or move the secret-dependent work out of the branch"));
            }
        }
        if let Some(name) = secret_in(e, &self.secrets) {
            return Err(Diagnostic::new(
                code,
                format!("{:?} is @secret and may not be used in {}", name, where_),
                1,
                1,
            )
            .with_hint("branch on a public value, or move the secret-dependent work out of the branch"));
        }
        Ok(())
    }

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
        if let Stmt::Agent { name, params, mode, budget, body, annotations, line } = stmt {
            return self.agent(name, params, mode.as_deref(), *budget, body, annotations, *line);
        }
        match stmt {
            Stmt::Let { name, ty, value, annotations, line } => {
                self.annotations(annotations, *line, &format!("let {}", name), self.mode, false)?;
                if let Some(t) = ty {
                    check_type_name(t, *line)?;
                }
                self.expr(value)?;
                self.remember_map(name, value);
                if is_signed_expr(value) || self.is_rotated_sweep(value) {
                    self.signed.insert(name.clone());
                }
                if matches!(value, Expr::Call(Callee::Builtin("ROTATE"), _)) {
                    self.rotated.insert(name.clone());
                }
                // A mnemonic is key material: binding one without @secret is a
                // refusal, not a warning.
                if is_sensitive_expr(value) && !annotations.iter().any(|a| a == "secret") {
                    return Err(Diagnostic::new(
                        "UOL-SECRET-003",
                        format!("{:?} receives key material and must be annotated @secret", name),
                        *line,
                        1,
                    )
                    .with_hint("write: @secret let phrase = mnemonic(...)"));
                }
                // a value made from a secret is a secret, annotated or not: a
                // copy must not launder it past the branch and index rules
                if annotations.iter().any(|a| a == "secret") || self.carries_secret(value) {
                    self.secrets.insert(name.clone());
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
                self.remember_map(name, value);
                if self.carries_secret(value) {
                    self.secrets.insert(name.clone());
                }
                if is_signed_expr(value) || self.is_rotated_sweep(value) {
                    self.signed.insert(name.clone());
                } else {
                    self.signed.remove(name);
                }
                if matches!(value, Expr::Call(Callee::Builtin("ROTATE"), _)) {
                    self.rotated.insert(name.clone());
                } else {
                    self.rotated.remove(name);
                }
            }
            Stmt::If { cond, then_body, else_body, .. } => {
                self.check_no_secret(cond, "UOL-SECRET-001", "a conditional branch")?;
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
            Stmt::While { cond, body, invariant, variant, .. } => {
                self.check_no_secret(cond, "UOL-SECRET-001", "a loop condition")?;
                self.expr(cond)?;
                if let Some(inv) = invariant {
                    self.expr(inv)?;
                }
                if let Some(var) = variant {
                    self.expr(var)?;
                }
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
                if self.carries_secret(iter) {
                    self.secrets.insert(var.clone());
                }
                for s in body {
                    self.stmt(s)?;
                }
                self.scopes.pop();
            }
            Stmt::Fn { name, params, body, annotations, ret, line } => {
                let declared = self.annotations(annotations, *line, &format!("fn {}", name), self.mode, true)?;
                // a parameter's or a result's type is checked like a let's: a
                // misspelt type would otherwise be a promise nothing keeps
                for t in params.iter().filter_map(|(_, t)| t.as_ref()).chain(ret.iter()) {
                    check_type_name(t, *line)?;
                }
                // a secure-zone function's body is a secure zone: key material
                // is handled in it as in a secure { } block
                let zone = usize::from(declared.secure_zone);
                self.secure_depth += zone;
                self.scopes.push(HashSet::new());
                let mut result = Ok(());
                for (p, _) in params {
                    if let Err(d) = self.declare(p, 1) {
                        result = Err(d);
                        break;
                    }
                }
                if result.is_ok() {
                    for s in body {
                        if let Err(d) = self.stmt(s) {
                            result = Err(d);
                            break;
                        }
                    }
                }
                self.scopes.pop();
                self.secure_depth -= zone;
                result?;
            }
            Stmt::Return(e, _) => {
                if let Some(e) = e {
                    self.expr(e)?;
                }
            }
            Stmt::Assert(e, line) => {
                self.check_no_secret(e, "UOL-SECRET-001", "an assertion")?;
                self.expr(e)?;
                let _ = line;
            }
            Stmt::Print(e, _) | Stmt::ExprStmt(e, _) => self.expr(e)?,
            Stmt::Model { name, url, line } => {
                // a model is on this machine: the specification forbids a hosted
                // one, and its prompts are the program's data
                check_endpoint_literal(url, *line, 1)?;
                if !is_loopback_url(url) {
                    return Err(Diagnostic::new(
                        "UOL-MODEL-001",
                        format!("model {:?} is at {:?}, which is not this machine", name, url),
                        *line,
                        1,
                    )
                    .with_hint("a model runs locally: write model m = local(\"http://127.0.0.1:11434\")"));
                }
            }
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
                // some chains name their testnet by its own name (polygon-amoy,
                // avalanche-fuji); those are testnets, and the clause may say either
                let canonical = |net: &str| match net.to_lowercase().as_str() {
                    "amoy" | "fuji" | "sepolia" | "holesky" => "testnet".to_string(),
                    "gethdev" | "local" => "devnet".to_string(),
                    other => other.to_string(),
                };
                let networks = ["mainnet", "testnet", "regtest", "devnet"];
                if !n.network.is_empty() && !networks.contains(&canonical(&n.network).as_str()) {
                    return Err(Diagnostic::new(
                        "UOL-NET-002",
                        format!("unknown network {:?} on node {:?}", n.network, n.name),
                        n.line,
                        1,
                    )
                    .with_hint("known networks: mainnet, testnet, regtest, devnet"));
                }
                if n.network.is_empty() {
                    return Err(Diagnostic::new(
                        "UOL-NET-003",
                        format!("node {:?} does not declare its network", n.name),
                        n.line,
                        1,
                    )
                    .with_hint("write: node eth = rpc(\"http://127.0.0.1:8545\") chain \"eth\" network devnet"));
                }
                // the network clause must agree with the chain key: two places
                // naming the network is how they end up disagreeing
                if let Some(network) = crate::interp::chain_network(&n.chain) {
                    if !n.network.is_empty() && canonical(&n.network) != canonical(&network) {
                        return Err(Diagnostic::new(
                            "UOL-NET-004",
                            format!(
                                "node {:?} says network {:?} but chain {:?} carries network {:?}",
                                n.name, n.network, n.chain, network
                            ),
                            n.line,
                            1,
                        )
                        .with_hint("the chain key is the network: drop the network clause or make it agree"));
                    }
                }
                if let Some((code, message, hint)) = crate::interp::chain_refusal(&n.chain) {
                    return Err(Diagnostic::new(
                        code,
                        format!("{} on node {:?}", message, n.name),
                        n.line,
                        1,
                    )
                    .with_hint(hint));
                }
            }
            Stmt::Try { body, var, handler, line } => {
                // a caught refusal's message is ordinary data the program can
                // print or send; around or inside a secure block it could carry
                // what that block holds, so the two do not mix
                if self.secure_depth > 0 || contains_secure(body) || contains_secure(handler) {
                    return Err(Diagnostic::new(
                        "UOL-TRY-001",
                        "try and secure do not mix: a caught refusal is data, and a secure block's refusals stay inside it"
                            .to_string(),
                        *line,
                        1,
                    )
                    .with_hint("put the try around the reads, before or after the secure block"));
                }
                self.scopes.push(HashSet::new());
                for s in body {
                    self.stmt(s)?;
                }
                self.scopes.pop();
                self.scopes.push(HashSet::new());
                self.declare(var, *line)?;
                for s in handler {
                    self.stmt(s)?;
                }
                self.scopes.pop();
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
            // handled by the early return at the top of this function
            Stmt::Agent { .. } => {}
            Stmt::Break(_) | Stmt::Continue(_) | Stmt::Mode(_, _) => {}
            Stmt::Budget { chain, amount, line } => {
                if self.scopes.len() != 1 || self.secure_depth > 0 {
                    return Err(Diagnostic::new(
                        "UOL-SPEND-002",
                        format!("the budget for {:?} is declared inside a block; a budget covers the whole run", chain),
                        *line,
                        1,
                    )
                    .with_hint("declare it at the top of the program, beside mode and the nodes"));
                }
                if let Some((code, message, hint)) = crate::interp::chain_refusal(chain) {
                    return Err(Diagnostic::new(code, message, *line, 1).with_hint(&hint));
                }
                if amount.is_empty() || !amount.bytes().all(|b| b.is_ascii_digit()) || amount.parse::<u128>().is_err() {
                    return Err(Diagnostic::new(
                        "UOL-SPEND-002",
                        format!("the budget for {:?} is {:?}, not a whole number of the chain's smallest unit", chain, amount),
                        *line,
                        1,
                    )
                    .with_hint("write the amount in wei, satoshis or lamports: budget \"eth-devnet\" 10000000000000000"));
                }
                if !self.budgets.insert(chain.to_lowercase()) {
                    return Err(Diagnostic::new(
                        "UOL-SPEND-004",
                        format!("the budget for {:?} is declared twice", chain),
                        *line,
                        1,
                    )
                    .with_hint("keep one budget per chain"));
                }
            }
            Stmt::Entropy { kind, test_only, line, .. } => {
                let known = ["hardware", "seed_file", "deterministic"];
                if !known.contains(&kind.as_str()) {
                    return Err(Diagnostic::new(
                        "UOL-ENTROPY-003",
                        format!("unknown entropy source {:?}", kind),
                        *line,
                        1,
                    )
                    .with_hint("known sources: hardware, seed_file(\"path\"), deterministic(\"seed\")"));
                }
                if kind == "deterministic" && !test_only {
                    return Err(Diagnostic::new(
                        "UOL-ENTROPY-002",
                        "deterministic entropy must be marked @test-only".to_string(),
                        *line,
                        1,
                    )
                    .with_hint("write: @test-only entropy deterministic(\"seed\") - and never use it for real keys"));
                }
                if kind == "seed_file" {
                    // the path is checked when the source is used, not here
                }
            }
        }
        Ok(())
    }

    /// An agent is checked in its own right: its mode may not exceed the
    /// program's, it may not contain another agent, and its body may not name
    /// the caller's secrets.
    fn agent(
        &mut self,
        name: &str,
        params: &[(String, Option<String>)],
        mode: Option<&str>,
        budget: Option<usize>,
        body: &[Stmt],
        annotations: &[String],
        line: usize,
    ) -> Result<()> {
        if self.in_agent {
            return Err(Diagnostic::new(
                "UOL-AGENT-003",
                format!("agent {:?} declares another agent", name),
                line,
                1,
            )
            .with_hint("agents do not spawn agents: that is how a sandbox turns into a fork bomb"));
        }
        if name == PROGRAM_MAILBOX {
            return Err(Diagnostic::new(
                "UOL-AGENT-023",
                format!("an agent is named {:?}, which is the program's own mailbox", name),
                line,
                1,
            )
            .with_hint("give the agent another name: send(\"program\", value) reaches the program"));
        }
        if self.functions.contains_key(name) {
            return Err(Diagnostic::new(
                "UOL-AGENT-004",
                format!("{:?} is already a function; an agent needs its own name", name),
                line,
                1,
            ));
        }
        let agent_mode = match mode {
            None => self.mode,
            Some(m) => Mode::parse(m).ok_or_else(|| {
                Diagnostic::new("UOL-MODE-002", format!("unknown mode {:?}; a program is read, sign or audit", m), line, 1)
            })?,
        };
        // the agent's capabilities sit under its own ceiling, its mode
        self.annotations(annotations, line, &format!("agent {}", name), agent_mode, false)?;
        if rank(agent_mode) > rank(self.mode) {
            return Err(Diagnostic::new(
                "UOL-AGENT-002",
                format!(
                    "agent {:?} runs in mode {} but the program is {}",
                    name,
                    agent_mode.name(),
                    self.mode.name()
                ),
                line,
                1,
            )
            .with_hint("an agent may not do more than the program that spawns it"));
        }
        if let Some(b) = budget {
            if b == 0 {
                return Err(Diagnostic::new("UOL-AGENT-007", "an agent needs a budget above zero".to_string(), line, 1));
            }
        }

        // a fresh scope stack: the agent sees its parameters and nothing else
        let saved_scopes = std::mem::replace(&mut self.scopes, vec![HashSet::new()]);
        let saved_mode = self.mode;
        let saved_in_agent = self.in_agent;
        let saved_outer = std::mem::take(&mut self.outer_secrets);
        let saved_secrets = std::mem::take(&mut self.secrets);
        let saved_node_params = std::mem::take(&mut self.node_params);
        self.mode = agent_mode;
        self.in_agent = true;
        self.outer_secrets = saved_secrets.clone();
        for (pname, pty) in params {
            if let Some(t) = pty {
                let lower = t.to_lowercase();
                if !NOMINAL_TYPES.contains(&lower.as_str()) {
                    return Err(Diagnostic::new("UOL-TYPE-001", format!("unknown type {:?}", t), line, 1));
                }
            }
            self.declare(pname, line)?;
            if pty.as_deref().map(|t| t.eq_ignore_ascii_case("node")).unwrap_or(false) {
                self.node_params.insert(pname.clone());
            }
        }
        let mut result = Ok(());
        for s in body {
            if let Err(d) = self.stmt(s) {
                result = Err(d);
                break;
            }
        }
        self.mode = saved_mode;
        self.in_agent = saved_in_agent;
        self.outer_secrets = saved_outer;
        self.secrets = saved_secrets;
        self.node_params = saved_node_params;
        self.scopes = saved_scopes;
        result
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
                self.check_no_secret(idx, "UOL-SECRET-002", "an array index")?;
                self.expr(base)?;
                self.expr(idx)?;
            }
            Expr::Field(base, _) => self.expr(base)?,
            Expr::Spawn { name, args, line } => {
                if self.in_agent {
                    return Err(Diagnostic::new(
                        "UOL-AGENT-003",
                        format!("agent body spawns {:?}", name),
                        *line,
                        1,
                    )
                    .with_hint("agents do not spawn agents"));
                }
                for a in args {
                    self.expr(a)?;
                    if self.carries_secret(a) {
                        return Err(Diagnostic::new(
                            "UOL-AGENT-006",
                            format!("spawn {:?} passes it a secret", name),
                            *line,
                            1,
                        )
                        .with_hint("an agent gets what it is passed, never the caller's key material"));
                    }
                }
                match self.agents.get(name).copied() {
                    None => {
                        return Err(Diagnostic::new(
                            "UOL-AGENT-004",
                            format!("spawn of unknown agent {:?}", name),
                            *line,
                            1,
                        ))
                    }
                    Some(arity) if arity != args.len() => {
                        return Err(Diagnostic::new(
                            "UOL-AGENT-005",
                            format!("agent {:?} takes {} argument(s), got {}", name, arity, args.len()),
                            *line,
                            1,
                        ))
                    }
                    Some(_) => {}
                }
            }
            Expr::Var(name) => {
                if self.in_agent && self.outer_secrets.contains(name) {
                    return Err(Diagnostic::new(
                        "UOL-AGENT-006",
                        format!("agent body reads {:?}, which is @secret outside it", name),
                        1,
                        1,
                    )
                    .with_hint("an agent gets what it is passed, never the caller's key material"));
                }
                if !self.defined(name) && !self.nodes.contains_key(name) && !self.models.contains(name) {
                    return Err(Diagnostic::new("UOL-NAME-003", format!("unknown name {:?}", name), 1, 1));
                }
            }
            Expr::Call(callee, args) => {
                // an agent proposes; only the program that spawned it decides
                // and acts, so neither half of the lifecycle runs in an agent,
                // and an agent schedules no agents, as it spawns none
                if let Callee::Builtin(name @ ("PLAN" | "ACT" | "SCHEDULE")) = callee {
                    if self.in_agent {
                        return Err(Diagnostic::new(
                            "UOL-AGENT-013",
                            format!("{} runs in an agent body, and only the program plans, acts and schedules", name.to_lowercase()),
                            1,
                            1,
                        )
                        .with_hint("return the steps from the agent; call plan(spawn name(args)) and act(plan) in the program"));
                    }
                }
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
                            if self.secure_fns.contains(name) && self.secure_depth == 0 {
                                return Err(Diagnostic::new(
                                    "UOL-CAP-005",
                                    format!("{} is @zone(secure), and this call is outside a secure zone", name),
                                    1,
                                    1,
                                )
                                .with_hint("call it inside secure { ... } or from another @zone(secure) function"));
                            }
                            let mask: Vec<bool> = args.iter().map(|a| self.carries_secret(a)).collect();
                            if mask.iter().any(|m| *m) {
                                self.check_fn_with_secrets(name, mask)?;
                            }
                        }
                    },
                }
            }
            _ => {}
        }
        Ok(())
    }

    /// Whether a value is made from a secret: a secret name, anything computed
    /// from one, a user function given one, and the builtins that only reshape
    /// their argument. Every other builtin is a boundary that returns public
    /// data (an address, a signed transaction), and does not carry the secret.
    fn carries_secret(&self, e: &Expr) -> bool {
        // a call that returns key material is a secret wherever it appears,
        // not only when it is bound straight to an @secret name
        if is_sensitive_expr(e) {
            return true;
        }
        match e {
            Expr::Var(n) => self.secrets.contains(n),
            Expr::Unary(_, inner) | Expr::Field(inner, _) => self.carries_secret(inner),
            Expr::Binary(_, l, r) | Expr::Index(l, r) => self.carries_secret(l) || self.carries_secret(r),
            Expr::List(items) => items.iter().any(|i| self.carries_secret(i)),
            Expr::Map(entries) => entries.iter().any(|(_, v)| self.carries_secret(v)),
            Expr::Call(Callee::Fn(f), args) => {
                args.iter().any(|a| self.carries_secret(a)) || self.fn_reads_secret(f, &mut HashSet::new())
            }
            // the builtins that return their argument, or an encoding of it
            Expr::Call(Callee::Builtin(b), args)
                if matches!(*b, "STR" | "INT" | "LEN" | "KEYS" | "RANGE" | "ADDRESS" | "CALLDATA" | "LOOKALIKE" | "PATCH") =>
            {
                args.iter().any(|a| self.carries_secret(a))
            }
            _ => false,
        }
    }

    /// Check a function's body again with the parameters that receive a secret
    /// treated as secret, so a branch or an index on them inside is refused as
    /// it would be at the call site.
    fn check_fn_with_secrets(&mut self, name: &str, mask: Vec<bool>) -> Result<()> {
        let key = (name.to_string(), mask.clone());
        if self.fn_checked.contains(&key) {
            return Ok(());
        }
        self.fn_checked.insert(key);
        let Some((params, body)) = self.fn_bodies.get(name).cloned() else { return Ok(()) };
        let saved_secrets = self.secrets.clone();
        let saved_signed = self.signed.clone();
        let saved_rotated = self.rotated.clone();
        let saved_maps = self.map_literals.clone();
        let zone = usize::from(self.secure_fns.contains(name));
        self.secure_depth += zone;
        self.scopes.push(HashSet::new());
        let mut result = Ok(());
        for (p, secret) in params.iter().zip(&mask) {
            if let Err(d) = self.declare(p, 1) {
                result = Err(d);
                break;
            }
            if *secret {
                self.secrets.insert(p.clone());
            }
        }
        if result.is_ok() {
            for s in &body {
                if let Err(d) = self.stmt(s) {
                    result = Err(d.with_hint(&format!(
                        "{} is given a secret here, so its body is held to the secret rules",
                        name
                    )));
                    break;
                }
            }
        }
        self.scopes.pop();
        self.secure_depth -= zone;
        self.secrets = saved_secrets;
        self.signed = saved_signed;
        self.rotated = saved_rotated;
        self.map_literals = saved_maps;
        result
    }

    fn watch_is_by_address(&self, first: &Expr) -> bool {
        match first {
            Expr::Str(s) => !s.trim().contains(char::is_whitespace),
            Expr::Var(v) => !self.secrets.contains(v),
            _ => false,
        }
    }

    /// Specification 1.1, section 12: a KZG check rests on a trusted setup,
    /// which the program declares like a verifying key, as kzg_verify's first
    /// argument. A call without one, or with a setup written in the program
    /// that is not `{"protocol": "kzg", "tau_g2": ...}`, is refused here; a
    /// setup computed at run time is checked then, with the same code.
    fn check_kzg_setup(&self, args: &[Expr]) -> Result<()> {
        let refuse = |why: &str| {
            Err(Diagnostic::new(
                "UOL-ZK-005",
                format!("kzg_verify rests on a trusted setup, which the program declares: {}", why),
                1,
                1,
            )
            .with_hint("kzg_verify(setup, commitment, z, y, proof), with let setup = {\"protocol\": \"kzg\", \"tau_g2\": \"0x...\"}"))
        };
        if args.len() == 4 {
            return refuse("this call names no setup");
        }
        let Some(first) = args.first() else { return Ok(()) };
        let entries = match first {
            Expr::Map(entries) => Some(entries),
            Expr::Var(v) => self.map_literals.get(v),
            Expr::Str(_) | Expr::Int(_) | Expr::Float(_) | Expr::List(_) | Expr::Bool(_) => return refuse("its first argument is not a map"),
            _ => None,
        };
        if let Some(entries) = entries {
            let protocol = entries.iter().find(|(k, _)| k == "protocol").map(|(_, v)| v);
            if !matches!(protocol, Some(Expr::Str(p)) if p == "kzg") {
                return refuse("the setup's \"protocol\" is \"kzg\"");
            }
            if !entries.iter().any(|(k, _)| k == "tau_g2") {
                return refuse("the setup names its [tau]G2 as \"tau_g2\"");
            }
        }
        Ok(())
    }

    fn remember_map(&mut self, name: &str, value: &Expr) {
        match value {
            Expr::Map(entries) => {
                self.map_literals.insert(name.to_string(), entries.clone());
            }
            _ => {
                self.map_literals.remove(name);
            }
        }
    }

    /// Addresses written as literals are checked here, before the program runs:
    /// the recipient of `sign(..., chain, tx)` strictly (an EVM destination must
    /// carry its EIP-55 checksum), the address of `balance` and `history`
    /// against the chain of the node they read. Computed addresses are checked
    /// at run time by the interpreter and the sidecar with the same codes.
    fn check_addresses(&self, name: &str, args: &[Expr]) -> Result<()> {
        let check = |chain: &str, addr: &str, strict: bool| -> Result<()> {
            match address::validate(chain, addr, strict) {
                Ok(_) => Ok(()),
                Err(r) => Err(Diagnostic::new(r.code, r.message, 1, 1).with_hint(
                    "addresses are decoded in full before anything is signed or read: checksum, network and type",
                )),
            }
        };
        match name {
            "SIGN" => {
                let chain = match &args[1] {
                    Expr::Str(c) => c.as_str(),
                    _ => return Ok(()),
                };
                let entries = match &args[2] {
                    Expr::Map(entries) => Some(entries),
                    Expr::Var(v) => self.map_literals.get(v),
                    _ => None,
                };
                if let Some(entries) = entries {
                    if let Some((_, Expr::Str(to))) = entries.iter().find(|(k, _)| k == "to") {
                        check(chain, to, true)?;
                    }
                }
            }
            "WATCH" => {
                if let (Expr::Str(addr), Expr::List(items)) = (&args[0], &args[1]) {
                    if !addr.trim().contains(char::is_whitespace) {
                        for item in items {
                            if let Expr::Var(node) = item {
                                if let Some(chain) = self.nodes.get(node) {
                                    check(chain, addr.trim(), false)?;
                                }
                            }
                        }
                    }
                }
            }
            "LIGHT_CLIENT" => {
                if let Expr::Var(node) = &args[0] {
                    if let Some(chain) = self.nodes.get(node) {
                        if !chain.to_lowercase().starts_with("beacon-") {
                            return Err(Diagnostic::new(
                                "UOL-LC-008",
                                format!("light_client reads a beacon node, and {:?} is on {:?}", node, chain),
                                1,
                                1,
                            )
                            .with_hint("declare one: node beacon = rpc(\"http://127.0.0.1:5052\") chain \"beacon-mainnet\""));
                        }
                    }
                }
            }
            "BALANCE" | "HISTORY" | "INSPECT" | "ACCOUNT_PROOF" | "READ_CONTRACT" | "EVENTS" => {
                if let (Expr::Var(node), Expr::Str(addr)) = (&args[0], &args[1]) {
                    if let Some(chain) = self.nodes.get(node) {
                        check(chain, addr, false)?;
                    }
                }
            }
            "PSBT" => {
                // psbt(node, from, tx): the sender is read, the recipient is paid
                if let Expr::Var(node) = &args[0] {
                    if let Some(chain) = self.nodes.get(node).cloned() {
                        if let Expr::Str(from) = &args[1] {
                            check(&chain, from, false)?;
                        }
                        let entries = match &args[2] {
                            Expr::Map(entries) => Some(entries),
                            Expr::Var(v) => self.map_literals.get(v),
                            _ => None,
                        };
                        if let Some(entries) = entries {
                            if let Some((_, Expr::Str(to))) = entries.iter().find(|(k, _)| k == "to") {
                                check(&chain, to, true)?;
                            }
                        }
                    }
                }
            }
            _ => {}
        }
        Ok(())
    }

    fn builtin(&mut self, name: &str, args: &[Expr]) -> Result<()> {
        if name == "KZG_VERIFY" {
            self.check_kzg_setup(args)?;
        }
        let (min, max) = match builtin_arity(name) {
            Some(range) => range,
            None => {
                return Err(Diagnostic::new(
                    "UOL-NAME-005",
                    format!("unknown builtin {:?}", name),
                    1,
                    1,
                ))
            }
        };
        if args.len() < min || args.len() > max {
            return Err(Diagnostic::new(
                "UOL-ARITY-001",
                format!(
                    "{} takes {} argument(s), got {}",
                    name,
                    if max > min { format!("{} to {}", min, max) } else { min.to_string() },
                    args.len()
                ),
                1,
                1,
            ));
        }
        if name == "MNEMONIC" {
            self.uses_mnemonic = true;
        }
        if name == "PLAN" && !matches!(&args[0], Expr::Spawn { .. }) {
            return Err(Diagnostic::new(
                "UOL-AGENT-014",
                "plan's argument is not a spawn: plan runs an agent to hear what it proposes".to_string(),
                1,
                1,
            )
            .with_hint("write plan(spawn name(args))"));
        }
        // a chain written in the program is checked here, not when the call runs:
        // "eth" names no network, and "eht-devnet" no chain at all
        let chain_at = match name {
            "DERIVE" | "SIGN" => Some(1),
            "ROTATE" => Some(2),
            "MUSIG_KEY" => Some(0),
            _ => None,
        };
        if let Some(Expr::Str(chain)) = chain_at.and_then(|i| args.get(i)) {
            if let Some((code, message, hint)) = crate::interp::chain_refusal(chain) {
                return Err(Diagnostic::new(code, message, 1, 1).with_hint(&hint));
            }
        }
        if name == "RAW_RPC" && self.mode == Mode::Read {
            if let Some(Expr::Str(method)) = args.get(1) {
                if crate::interp::is_write_method(method) {
                    return Err(Diagnostic::new(
                        "UOL-MODE-004",
                        format!("{:?} changes state or handles keys on the node, and a read program never does", method),
                        1,
                        1,
                    )
                    .with_hint("declare mode sign for a program that writes, or use a method that only reads"));
                }
            }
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
        // watch(address, nodes) is a read and needs no secure block; watch with
        // anything that may be a mnemonic (a secret, a mnemonic() call, a
        // literal phrase) still does. The interpreter checks the value again.
        let watch_by_address = name == "WATCH" && self.watch_is_by_address(&args[0]);
        if matches!(name, "MNEMONIC" | "SIGN" | "WATCH" | "SHAMIR_SPLIT" | "SHAMIR_COMBINE" | "GUARDIANS" | "ROTATE" | "PQ_KEY" | "PQ_SEAL" | "PQ_OPEN") && !watch_by_address && self.secure_depth == 0 {
            return Err(Diagnostic::new(
                "UOL-SEC-003",
                format!("{} touches key material and must be called inside a secure {{ ... }} block", name),
                1,
                1,
            )
            .with_hint("wrap the calls that hold a mnemonic or produce a signature in secure { ... }"));
        }
        if name == "SOFTWARE_EXPORT" {
            return Err(Diagnostic::new(
                "UOL-KEY-002",
                "a KeyHandle can never be exported into software".to_string(),
                1,
                1,
            )
            .with_hint("the handle stays opaque; signing happens through its device adapter"));
        }
        if name == "SIGN" {
            if let Expr::Call(Callee::Builtin("KEY_HANDLE"), _) = &args[0] {
                return Err(Diagnostic::new(
                    "UOL-KEY-001",
                    "signing with a KeyHandle needs a device adapter, which this build does not implement".to_string(),
                    1,
                    1,
                ));
            }
        }
        if name == "BROADCAST" {
            let node_ok = match &args[0] {
                Expr::Var(v) => self.nodes.contains_key(v) || self.node_params.contains(v),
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
                Expr::Call(Callee::Builtin("SIGN"), _) | Expr::Call(Callee::Builtin("ATTACH_SIGNATURE"), _) => true,
                Expr::Var(v) => self.signed.contains(v),
                e => self.is_rotated_sweep(e),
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
        // A secret never leaves the program for a node: not as a parameter of
        // a read, not inside a transaction (a signed transaction is public).
        // watch(phrase, nodes) is the exception the language has always had:
        // the phrase stays here and only the derived addresses are asked.
        {
            let sink_args: Vec<&Expr> = match name {
                "WATCH" => args.iter().skip(1).collect(),
                "SIGN" => args.iter().skip(2).collect(),
                "TOKENS" | "APPROVALS" | "CHECKUP" | "BALANCE" | "RAW_RPC" | "HISTORY" | "QUORUM" | "PSBT"
                | "TIP" | "REORG" | "HEALTH" | "INSPECT" | "INCLUSION" | "ACCOUNT_PROOF" | "LIGHT_CLIENT"
                | "READ_CONTRACT" | "EVENTS" | "WAIT_TX" | "EXPOSURE" | "SIGNATURES" | "BROADCAST" | "ASK"
                | "STREAM" | "SIGN_REQUEST" => args.iter().skip(1).collect(),
                _ => Vec::new(),
            };
            if sink_args.iter().any(|a| self.carries_secret(a)) {
                let what = if name == "SIGN" { "a transaction, which is public once signed" } else { "a node or a model" };
                return Err(Diagnostic::new(
                    "UOL-SECRET-004",
                    format!("{} would send a secret to {}", name.to_lowercase(), what),
                    1,
                    1,
                )
                .with_hint("key material stays on this machine: pass an address or a signed transaction instead"));
            }
        }
        let node_first = matches!(name, "TOKENS" | "APPROVALS" | "CHECKUP" | "BALANCE" | "RAW_RPC" | "HISTORY" | "QUORUM" | "PSBT" | "TIP" | "REORG" | "HEALTH" | "INSPECT" | "INCLUSION" | "ACCOUNT_PROOF" | "LIGHT_CLIENT" | "READ_CONTRACT" | "EVENTS" | "WAIT_TX" | "EXPOSURE" | "SIGNATURES");
        if node_first || name == "WATCH" {
            // balance(node, ...) - the node must be declared; watch takes a list of nodes
            if node_first {
                let node_ok = match &args[0] {
                    Expr::Var(v) => self.nodes.contains_key(v) || self.node_params.contains(v),
                    _ => false,
                };
                if !node_ok {
                    return Err(Diagnostic::new(
                        "UOL-NODE-001",
                        format!("{}'s first argument must be a declared node name", name.to_lowercase()),
                        1,
                        1,
                    ));
                }
            }
        }
        if name == "SEND" {
            // a message is a plain value handed to another agent: a secret
            // never travels in one, as it never reaches an agent through spawn
            for a in args {
                if self.carries_secret(a) {
                    return Err(Diagnostic::new(
                        "UOL-AGENT-022",
                        "a message carries a secret, and a message is a plain value".to_string(),
                        1,
                        1,
                    )
                    .with_hint("send what the other agent needs to read, never key material: a signature stays outside agents"));
                }
            }
        }
        if name == "SCHEDULE" {
            // the agents a schedule runs are written where it is called, as
            // plan's agent is: each one checked as a spawn, each one once,
            // since its mailbox is keyed by its name
            let why = match &args[0] {
                Expr::List(items) if items.is_empty() => Some("it names no agent".to_string()),
                Expr::List(items) if items.len() > MAX_SCHEDULED => {
                    Some(format!("it names {} agents, and a schedule runs at most {}", items.len(), MAX_SCHEDULED))
                }
                Expr::List(items) => {
                    let mut seen: Vec<&str> = Vec::new();
                    let mut why = None;
                    for item in items {
                        match item {
                            Expr::Spawn { name: agent, .. } if seen.contains(&agent.as_str()) => {
                                why = Some(format!("it names agent {:?} twice, and an agent has one mailbox", agent));
                                break;
                            }
                            Expr::Spawn { name: agent, .. } => seen.push(agent),
                            _ => {
                                why = Some("an item of its list is not a spawn".to_string());
                                break;
                            }
                        }
                    }
                    why
                }
                _ => Some("its first argument is not a list written where it is called".to_string()),
            };
            if let Some(why) = why {
                return Err(Diagnostic::new(
                    "UOL-AGENT-026",
                    format!("schedule's first argument is not a list of spawns of distinct agents: {}", why),
                    1,
                    1,
                )
                .with_hint("write schedule([spawn a(...), spawn b(...)], rounds)"));
            }
            if let Expr::Int(n) = &args[1] {
                if *n < 1 || *n > MAX_ROUNDS as i64 {
                    return Err(Diagnostic::new(
                        "UOL-AGENT-026",
                        format!("a schedule runs 1 to {} rounds, and this one asks for {}", MAX_ROUNDS, n),
                        1,
                        1,
                    ));
                }
            }
        }
        if name == "REMEMBER" || name == "RECALL" {
            // an agent's memory belongs to the agent: a program has no name to
            // file it under, and a secret never goes to disk this way
            if !self.in_agent {
                return Err(Diagnostic::new(
                    "UOL-AGENT-010",
                    format!("{} keeps an agent's memory, and this is not inside an agent", name.to_lowercase()),
                    1,
                    1,
                )
                .with_hint("call it in an agent's body; spawn the agent to run it"));
            }
            if name == "REMEMBER" {
                // the key is written to disk as well as the value
                for a in args {
                    if self.carries_secret(a) {
                        return Err(Diagnostic::new(
                            "UOL-AGENT-011",
                            "a secret may not be used in an agent's memory, which is written to disk".to_string(),
                            1,
                            1,
                        ));
                    }
                }
            }
        }
        if name == "ASK" {
            let model_ok = matches!(&args[0], Expr::Var(v) if self.models.contains(v));
            if !model_ok {
                return Err(Diagnostic::new(
                    "UOL-MODEL-002",
                    "ask's first argument must be a declared model name".to_string(),
                    1,
                    1,
                )
                .with_hint("declare one first: model m = local(\"http://127.0.0.1:11434\")"));
            }
        }
        self.check_addresses(name, args)?;
        Ok(())
    }
}

impl Ctx {
    /// `r["tx"]` where `r` was bound to rotate(...): the sweep, signed here.
    fn is_rotated_sweep(&self, e: &Expr) -> bool {
        match e {
            Expr::Index(base, idx) => {
                matches!((&**base, &**idx), (Expr::Var(v), Expr::Str(k)) if k == "tx" && self.rotated.contains(v))
            }
            _ => false,
        }
    }
}

fn is_signed_expr(e: &Expr) -> bool {
    // attach_signature checks the signature against the request's own address
    // before it returns a transaction, so its result is a signed transaction too
    matches!(e, Expr::Call(Callee::Builtin("SIGN"), _) | Expr::Call(Callee::Builtin("ATTACH_SIGNATURE"), _))
}

/// Values that carry key material.
fn is_sensitive_expr(e: &Expr) -> bool {
    matches!(
        e,
        Expr::Call(Callee::Builtin("MNEMONIC"), _)
            | Expr::Call(Callee::Builtin("KEY_HANDLE"), _)
            | Expr::Call(Callee::Builtin("SHAMIR_SPLIT"), _)
            | Expr::Call(Callee::Builtin("SHAMIR_COMBINE"), _)
            | Expr::Call(Callee::Builtin("GUARDIANS"), _)
            | Expr::Call(Callee::Builtin("PQ_OPEN"), _)
    )
}

/// Every name an expression reads and every user function it calls.
fn names_in_expr(e: &Expr, vars: &mut HashSet<String>, fns: &mut HashSet<String>) {
    match e {
        Expr::Var(n) => {
            vars.insert(n.clone());
        }
        Expr::Unary(_, a) | Expr::Field(a, _) => names_in_expr(a, vars, fns),
        Expr::Binary(_, a, b) | Expr::Index(a, b) => {
            names_in_expr(a, vars, fns);
            names_in_expr(b, vars, fns);
        }
        Expr::List(items) => items.iter().for_each(|i| names_in_expr(i, vars, fns)),
        Expr::Map(entries) => entries.iter().for_each(|(_, v)| names_in_expr(v, vars, fns)),
        Expr::Call(c, args) => {
            if let Callee::Fn(f) = c {
                fns.insert(f.clone());
            }
            args.iter().for_each(|a| names_in_expr(a, vars, fns));
        }
        Expr::Spawn { args, .. } => args.iter().for_each(|a| names_in_expr(a, vars, fns)),
        Expr::Int(_) | Expr::Float(_) | Expr::Str(_) | Expr::Bool(_) => {}
    }
}

/// Every name a block reads and every user function it calls, at any depth.
fn names_in_body(body: &[Stmt], vars: &mut HashSet<String>, fns: &mut HashSet<String>) {
    for s in body {
        match s {
            Stmt::Let { value, .. } | Stmt::Assign { value, .. } => names_in_expr(value, vars, fns),
            Stmt::If { cond, then_body, else_body, .. } => {
                names_in_expr(cond, vars, fns);
                names_in_body(then_body, vars, fns);
                names_in_body(else_body, vars, fns);
            }
            Stmt::While { cond, body, invariant, variant, .. } => {
                names_in_expr(cond, vars, fns);
                for e in invariant.iter().chain(variant.iter()) {
                    names_in_expr(e, vars, fns);
                }
                names_in_body(body, vars, fns);
            }
            Stmt::For { iter, body, .. } => {
                names_in_expr(iter, vars, fns);
                names_in_body(body, vars, fns);
            }
            Stmt::Return(Some(e), _) | Stmt::Print(e, _) | Stmt::ExprStmt(e, _) | Stmt::Assert(e, _) => {
                names_in_expr(e, vars, fns)
            }
            Stmt::Secure(b, _) => names_in_body(b, vars, fns),
            Stmt::Try { body, handler, .. } => {
                names_in_body(body, vars, fns);
                names_in_body(handler, vars, fns);
            }
            // a nested function is checked where it is called; an agent cannot
            // reach the caller's names
            _ => {}
        }
    }
}

/// The first @secret name an expression mentions, if any.
fn secret_in(e: &Expr, secrets: &HashSet<String>) -> Option<String> {
    if let Expr::Call(Callee::Builtin(b), _) = e {
        if is_sensitive_expr(e) {
            return Some(format!("{}(...)", b.to_lowercase()));
        }
    }
    match e {
        Expr::Var(n) => {
            if secrets.contains(n) {
                Some(n.clone())
            } else {
                None
            }
        }
        Expr::Unary(_, inner) => secret_in(inner, secrets),
        Expr::Binary(_, l, r) => secret_in(l, secrets).or_else(|| secret_in(r, secrets)),
        Expr::Index(b, i) => secret_in(b, secrets).or_else(|| secret_in(i, secrets)),
        Expr::Field(b, _) => secret_in(b, secrets),
        Expr::List(items) => items.iter().find_map(|i| secret_in(i, secrets)),
        Expr::Map(entries) => entries.iter().find_map(|(_, v)| secret_in(v, secrets)),
        Expr::Call(_, args) => args.iter().find_map(|a| secret_in(a, secrets)),
        _ => None,
    }
}

/// Every unit's capabilities: what it declares and what it needs, directly
/// and through every function it calls and agent it spawns. A unit that
/// declares `@capability(...)` and needs something it did not list is refused
/// (`UOL-CAP-003`), naming the builtin and the calls that reach it. A unit
/// that declares nothing is bounded by its mode alone, as before.
fn capabilities(prog: &Program, mode: Mode) -> Result<Vec<UnitCapabilities>> {
    use crate::capability::{declared, listed, names, Unit};
    let inference = crate::capability::infer(prog);
    let mut out = Vec::new();
    let program_needs = inference.units.get(&Unit::Program).cloned().unwrap_or_default();
    out.push(UnitCapabilities {
        kind: "program",
        name: String::new(),
        line: 1,
        declared: None,
        inferred: program_needs.iter().map(|(c, p)| (c.name().to_string(), p.join(" -> "))).collect(),
        secure_zone: false,
        mode: mode.name(),
    });
    for (unit, line, annotations) in &inference.order {
        let decl = declared(annotations).unwrap_or_default();
        let needs = inference.units.get(unit).cloned().unwrap_or_default();
        if let Some(caps) = &decl.caps {
            for (cap, path) in &needs {
                if !caps.contains(cap) {
                    let builtin = path.last().cloned().unwrap_or_default();
                    let route = if path.len() > 1 { format!(" through {}", path[..path.len() - 1].join(" -> ")) } else { String::new() };
                    return Err(Diagnostic::new(
                        "UOL-CAP-003",
                        format!(
                            "{} calls {}{}, which needs capability {}, and it declares {}",
                            unit.label(),
                            builtin,
                            route,
                            cap.name(),
                            listed(caps)
                        ),
                        *line,
                        1,
                    )
                    .with_hint(&format!("add {} to its @capability(...), or move the call out of it", cap.name())));
                }
            }
        }
        let (kind, name) = match unit {
            Unit::Fn(n) => ("fn", n.clone()),
            Unit::Agent(n) => ("agent", n.clone()),
            Unit::Program => continue,
        };
        let ceiling = match unit {
            Unit::Agent(n) => prog
                .body
                .iter()
                .find_map(|s| match s {
                    Stmt::Agent { name, mode: Some(m), .. } if name == n => Mode::parse(m),
                    _ => None,
                })
                .unwrap_or(mode),
            _ => mode,
        };
        out.push(UnitCapabilities {
            kind,
            name,
            line: *line,
            declared: decl.caps.as_ref().map(names),
            inferred: needs.iter().map(|(c, p)| (c.name().to_string(), p.join(" -> "))).collect(),
            secure_zone: decl.secure_zone,
            mode: ceiling.name(),
        });
    }
    Ok(out)
}

/// How many arguments each builtin takes, as (fewest, most). `None` is a name
/// that is not a builtin. The interpreter asks the same table before `act`
/// calls a builtin a plan names, because a plan's step is not checked here.
pub(crate) fn builtin_arity(name: &str) -> Option<(usize, usize)> {
    Some(match name {
        "MNEMONIC" => (0, 1),
        "DERIVE" => (2, 3),
        "SIGN" => (3, 4),
        "BROADCAST" => (2, 2),
        "WATCH" => (2, 2),
        "AUDIT" => (1, 1),
        "BALANCE" => (2, 2),
        "RAW_RPC" => (2, 3),
        "QUORUM" => (2, 3),
        "HISTORY" => (2, 3),
        "PSBT" => (3, 3),
        "TIP" | "HEALTH" => (1, 1),
        "REMEMBER" => (2, 2),
        "EXPOSURE" => (2, 2),
        "SIGNATURES" => (2, 2),
        "PATCH" => (1, 1),
        "RECALL" => (1, 1),
        "REORG" => (2, 2),
        "LOOKALIKE" => (2, 2),
        "INSPECT" => (2, 2),
        "WAIT_TX" => (2, 4),
        "INCLUSION" => (2, 3),
        "ACCOUNT_PROOF" => (2, 4),
        "LIGHT_CLIENT" => (2, 3),
        "READ_CONTRACT" => (3, 4),
        "EVENTS" => (5, 5),
        "CALLDATA" => (1, 2),
        "MUSIG_KEY" => (2, 2),
        "SHAMIR_SPLIT" => (3, 4),
        "SHAMIR_COMBINE" => (1, 2),
        "GUARDIANS" => (2, 3),
        "ROTATE" => (3, 4),
        "STREAM" => (2, 3),
        "SIGN_REQUEST" => (3, 3),
        "TOKENS" => (2, 3),
        "APPROVALS" => (2, 3),
        "ASK" => (2, 3),
        "CHECKUP" => (2, 3),
        "ATTACH_SIGNATURE" => (2, 2),
        "VERIFY_ROTATION" => (1, 1),
        "ZK_VERIFY" => (3, 3),
        "KZG_VERIFY" => (5, 6),
        "PQ_KEY" => (1, 2),
        "PQ_SEAL" => (2, 2),
        "PQ_OPEN" => (2, 3),
        "ADDRESS" | "LEN" | "STR" | "INT" | "KEYS" | "TYPE" => (1, 1),
        "KEY_HANDLE" => (1, 2),
        "SOFTWARE_EXPORT" => (1, 1),
        "RANGE" => (1, 2),
        "PLAN" | "ACT" => (1, 1),
        "SEND" | "SCHEDULE" => (2, 2),
        "RECEIVE" => (0, 0),
        _ => return None,
    })
}

/// The name an agent sends to when it writes to the program that runs it.
pub(crate) const PROGRAM_MAILBOX: &str = "program";
/// The most agents one schedule runs, and the most rounds.
pub(crate) const MAX_SCHEDULED: usize = 16;
pub(crate) const MAX_ROUNDS: usize = 100;

/// How much an agent is allowed to do, relative to the program that spawns it.
fn rank(m: Mode) -> u8 {
    match m {
        Mode::Read => 1,
        Mode::Audit => 1,
        Mode::Sign => 2,
    }
}
