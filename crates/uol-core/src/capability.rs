//! Capabilities: what a function, an agent or the program may do.
//!
//! One table says which effect each builtin has (`of_builtin`), and one table
//! says which mode allows which effect (`Cap::refusal`). The mode check
//! (`Mode::forbidden`), the per-function check (`@capability(...)`, here and in
//! the interpreter) and what `uol describe` prints are all read from these two
//! tables, so there is no second list to drift from the first.
//!
//! A builtin with no entry is pure: it computes on its arguments and touches
//! no node, no key, no model, no file and no other agent.

use std::collections::{BTreeMap, BTreeSet};

use crate::ast::*;
use crate::sema::Mode;

/// The closed set of capabilities. A name outside it is refused
/// (`UOL-CAP-002`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Cap {
    /// asks a node something: a balance, a block, a proof, a read-only RPC
    NetRead,
    /// changes state on a node: broadcast, a raw_rpc method that writes
    NetWrite,
    /// makes a signature with a key this program holds
    WalletSign,
    /// derives addresses or handles from key material it is given
    KeyDerive,
    /// splits, combines, seals or opens key material
    KeyMaterial,
    /// draws fresh key material from the declared entropy source
    Entropy,
    /// asks the local language model
    Model,
    /// starts an agent: spawn, plan, act, schedule
    AgentSpawn,
    /// reads or writes this machine's files: an agent's memory, the local
    /// index, a program read from a path
    Fs,
}

/// Every capability, in the order they are listed.
pub const ALL: &[Cap] = &[
    Cap::NetRead,
    Cap::NetWrite,
    Cap::WalletSign,
    Cap::KeyDerive,
    Cap::KeyMaterial,
    Cap::Entropy,
    Cap::Model,
    Cap::AgentSpawn,
    Cap::Fs,
];

impl Cap {
    pub fn name(self) -> &'static str {
        match self {
            Cap::NetRead => "net.read",
            Cap::NetWrite => "net.write",
            Cap::WalletSign => "wallet.sign",
            Cap::KeyDerive => "key.derive",
            Cap::KeyMaterial => "key.material",
            Cap::Entropy => "entropy",
            Cap::Model => "model",
            Cap::AgentSpawn => "agent.spawn",
            Cap::Fs => "fs",
        }
    }

    pub fn parse(name: &str) -> Option<Cap> {
        ALL.iter().copied().find(|c| c.name() == name)
    }

    /// Why a program (or an agent) in this mode may not have this effect, or
    /// `None` when it may. This is the mode table: `Mode::forbidden` is this
    /// applied to a builtin's effects.
    pub fn refusal(self, mode: Mode) -> Option<&'static str> {
        match (mode, self) {
            (Mode::Read, Cap::NetWrite) => Some("read programs never broadcast"),
            (Mode::Read, Cap::WalletSign) => Some("read programs do not sign"),
            (Mode::Read, Cap::KeyMaterial) => Some("read programs do not handle key material"),
            (Mode::Sign, Cap::Model) => {
                Some("a model's answer never decides what is signed: ask in a read program")
            }
            (Mode::Audit, Cap::NetRead)
            | (Mode::Audit, Cap::NetWrite)
            | (Mode::Audit, Cap::Model) => Some("audit programs have no network access"),
            (Mode::Audit, Cap::WalletSign) => Some("audit programs do not sign"),
            (Mode::Audit, Cap::Entropy) => Some("audit programs do not create key material"),
            (Mode::Audit, Cap::KeyMaterial) => Some("audit programs do not handle key material"),
            _ => None,
        }
    }

    /// The modes that allow this capability, by name.
    pub fn modes(self) -> Vec<&'static str> {
        [Mode::Read, Mode::Sign, Mode::Audit]
            .iter()
            .filter(|m| self.refusal(**m).is_none())
            .map(|m| m.name())
            .collect()
    }
}

/// The effects of a builtin, by its canonical name. Two builtins have one more
/// effect that depends on an argument, which `extra_effect` adds when the
/// argument is written in the program and the interpreter adds when it is
/// computed: `raw_rpc` with a method that writes (`net.write`), and `watch`
/// given a phrase rather than an address (`key.derive`).
pub fn of_builtin(name: &str) -> &'static [Cap] {
    match name {
        "BALANCE" | "WATCH" | "RAW_RPC" | "QUORUM" | "PSBT" | "TIP" | "REORG" | "HEALTH"
        | "INSPECT" | "INCLUSION" | "ACCOUNT_PROOF" | "LIGHT_CLIENT" | "READ_CONTRACT"
        | "EVENTS" | "WAIT_TX" | "STREAM" | "SIGN_REQUEST" | "TOKENS" | "APPROVALS" | "CHECKUP"
        | "EXPOSURE" | "SIGNATURES" => &[Cap::NetRead],
        "BROADCAST" => &[Cap::NetWrite],
        "SIGN" | "ROTATE" => &[Cap::WalletSign],
        "DERIVE" | "KEY_HANDLE" | "SOFTWARE_EXPORT" => &[Cap::KeyDerive],
        "SHAMIR_SPLIT" | "SHAMIR_COMBINE" | "GUARDIANS" | "PQ_KEY" | "PQ_SEAL" | "PQ_OPEN" => {
            &[Cap::KeyMaterial]
        }
        "MNEMONIC" => &[Cap::Entropy],
        "ASK" => &[Cap::Model],
        "PLAN" | "ACT" | "SCHEDULE" => &[Cap::AgentSpawn],
        "REMEMBER" | "RECALL" | "HISTORY" | "PATCH" => &[Cap::Fs],
        _ => &[],
    }
}

/// The effect a builtin has because of an argument written in the program:
/// `raw_rpc(node, "eth_sendRawTransaction", ...)` writes, and
/// `watch("word word ...", nodes)` derives from a phrase.
fn extra_effect(name: &str, args: &[Expr]) -> Option<Cap> {
    match (name, args) {
        ("RAW_RPC", [_, Expr::Str(method), ..]) if crate::interp::is_write_method(method) => {
            Some(Cap::NetWrite)
        }
        ("WATCH", [Expr::Str(first), ..]) if first.trim().contains(char::is_whitespace) => {
            Some(Cap::KeyDerive)
        }
        ("WATCH", [Expr::Call(Callee::Builtin("MNEMONIC"), _), ..]) => Some(Cap::KeyDerive),
        _ => None,
    }
}

/// What a function's or an agent's annotations declare.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Declared {
    /// `None`: no `@capability`, so only the mode bounds it. `Some(empty)`:
    /// `@capability()`, which declares no effect at all.
    pub caps: Option<BTreeSet<Cap>>,
    /// `@zone(secure)`
    pub secure_zone: bool,
}

/// A refusal of an annotation, as (code, message, hint).
pub type Refusal = (&'static str, String, &'static str);

/// Read the annotations of a `let`, `fn` or `agent`. `@capability(a, b)` may
/// be repeated, and the sets are joined; `@capability()` declares none.
pub fn declared(annotations: &[String]) -> std::result::Result<Declared, Refusal> {
    let mut out = Declared::default();
    for a in annotations {
        if a == "capability" || a.starts_with("capability(") {
            let inner = a
                .strip_prefix("capability(")
                .and_then(|r| r.strip_suffix(')'))
                .ok_or_else(|| {
                    (
                        "UOL-CAP-002",
                        "@capability names no capability".to_string(),
                        "write @capability(net.read, wallet.sign), or @capability() for a function with no effect",
                    )
                })?;
            let set = out.caps.get_or_insert_with(BTreeSet::new);
            for part in inner.split(',').map(str::trim).filter(|p| !p.is_empty()) {
                let cap = Cap::parse(part).ok_or_else(|| {
                    (
                        "UOL-CAP-002",
                        format!("unknown capability {:?}", part),
                        "known: net.read, net.write, wallet.sign, key.derive, key.material, entropy, model, agent.spawn, fs",
                    )
                })?;
                set.insert(cap);
            }
        } else if a == "zone" || a.starts_with("zone(") {
            if a != "zone(secure)" {
                return Err((
                    "UOL-CAP-006",
                    format!("@{} is not a zone this build knows", a),
                    "the one zone is @zone(secure)",
                ));
            }
            out.secure_zone = true;
        }
    }
    Ok(out)
}

/// Capabilities as their names, in order.
pub fn names(caps: &BTreeSet<Cap>) -> Vec<String> {
    caps.iter().map(|c| c.name().to_string()).collect()
}

/// What a declaration covers, as one phrase: "net.read, fs" or "none".
pub fn listed(caps: &BTreeSet<Cap>) -> String {
    if caps.is_empty() {
        "none".to_string()
    } else {
        names(caps).join(", ")
    }
}

/// Who an effect belongs to in the call graph.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Unit {
    Program,
    Fn(String),
    Agent(String),
}

impl Unit {
    pub fn label(&self) -> String {
        match self {
            Unit::Program => "the program".to_string(),
            Unit::Fn(name) => format!("fn {}", name),
            Unit::Agent(name) => format!("agent {}", name),
        }
    }
}

/// Each capability a unit needs, with how: the chain of calls that reaches
/// the builtin, ending in the builtin's name (`["g", "balance"]`).
pub type Effects = BTreeMap<Cap, Vec<String>>;

/// What every function, every agent and the program's own statements need,
/// directly and through what they call and spawn.
#[derive(Clone, Debug, Default)]
pub struct Inference {
    pub units: BTreeMap<Unit, Effects>,
    /// every unit in source order, with its line and its annotations
    pub order: Vec<(Unit, usize, Vec<String>)>,
}

/// Infer the effects of every unit of a program. A call to a function adds
/// what that function needs; a spawn adds `agent.spawn` and what the agent
/// needs. Recursion is a fixpoint, not a loop.
pub fn infer(program: &Program) -> Inference {
    let mut direct: BTreeMap<Unit, Effects> = BTreeMap::new();
    let mut edges: BTreeMap<Unit, Vec<Unit>> = BTreeMap::new();
    let mut order = Vec::new();
    fn units(body: &[Stmt], order: &mut Vec<(Unit, usize, Vec<String>)>, top: bool) {
        for s in body {
            match s {
                Stmt::Fn {
                    name,
                    body,
                    annotations,
                    line,
                    ..
                } => {
                    order.push((Unit::Fn(name.clone()), *line, annotations.clone()));
                    units(body, order, false);
                }
                Stmt::Agent {
                    name,
                    annotations,
                    line,
                    body,
                    ..
                } => {
                    if top {
                        order.push((Unit::Agent(name.clone()), *line, annotations.clone()));
                    }
                    units(body, order, false);
                }
                Stmt::If {
                    then_body,
                    else_body,
                    ..
                } => {
                    units(then_body, order, false);
                    units(else_body, order, false);
                }
                Stmt::While { body, .. } | Stmt::For { body, .. } | Stmt::Secure(body, _) => {
                    units(body, order, false)
                }
                Stmt::Try { body, handler, .. } => {
                    units(body, order, false);
                    units(handler, order, false);
                }
                _ => {}
            }
        }
    }
    units(&program.body, &mut order, true);
    let bodies = bodies_of(program);
    direct.insert(Unit::Program, Effects::new());
    edges.insert(Unit::Program, Vec::new());
    {
        let (e, g) = (
            direct.get_mut(&Unit::Program).unwrap(),
            edges.get_mut(&Unit::Program).unwrap(),
        );
        walk_body(&program.body, e, g);
    }
    for (unit, body) in &bodies {
        // two functions of one name (one inside an agent's body) are counted
        // together: a need is never dropped because a name was reused
        let e = direct.entry(unit.clone()).or_default();
        let g = edges.entry(unit.clone()).or_default();
        walk_body(body, e, g);
    }
    // the fixpoint: a unit needs what everything it reaches needs
    let mut needs = direct;
    loop {
        let mut changed = false;
        let keys: Vec<Unit> = needs.keys().cloned().collect();
        for unit in &keys {
            for target in edges.get(unit).cloned().unwrap_or_default() {
                let Some(theirs) = needs.get(&target).cloned() else {
                    continue;
                };
                let step = match &target {
                    Unit::Fn(name) => name.clone(),
                    Unit::Agent(name) => format!("spawn {}", name),
                    Unit::Program => continue,
                };
                let mine = needs.get_mut(unit).unwrap();
                for (cap, path) in theirs {
                    if let std::collections::btree_map::Entry::Vacant(slot) = mine.entry(cap) {
                        let mut via = vec![step.clone()];
                        via.extend(path);
                        slot.insert(via);
                        changed = true;
                    }
                }
            }
        }
        if !changed {
            break;
        }
    }
    Inference {
        units: needs,
        order,
    }
}

/// Every function's and every agent's body, by unit. Functions are found at
/// any depth, an agent's body included; agents at the top level, where they
/// are declared.
fn bodies_of(program: &Program) -> Vec<(Unit, Vec<Stmt>)> {
    fn walk(body: &[Stmt], out: &mut Vec<(Unit, Vec<Stmt>)>, top: bool) {
        for s in body {
            match s {
                Stmt::Fn { name, body, .. } => {
                    out.push((Unit::Fn(name.clone()), body.clone()));
                    walk(body, out, false);
                }
                Stmt::Agent { name, body, .. } => {
                    if top {
                        out.push((Unit::Agent(name.clone()), body.clone()));
                    }
                    walk(body, out, false);
                }
                Stmt::If {
                    then_body,
                    else_body,
                    ..
                } => {
                    walk(then_body, out, false);
                    walk(else_body, out, false);
                }
                Stmt::While { body, .. } | Stmt::For { body, .. } | Stmt::Secure(body, _) => {
                    walk(body, out, false)
                }
                Stmt::Try { body, handler, .. } => {
                    walk(body, out, false);
                    walk(handler, out, false);
                }
                _ => {}
            }
        }
    }
    let mut out = Vec::new();
    walk(&program.body, &mut out, true);
    out
}

/// The effects a block has by itself, and the units it calls or spawns. A
/// function or an agent declared in the block is not run by declaring it.
fn walk_body(body: &[Stmt], effects: &mut Effects, edges: &mut Vec<Unit>) {
    for s in body {
        match s {
            Stmt::Let { value, .. } | Stmt::Assign { value, .. } => {
                walk_expr(value, effects, edges)
            }
            Stmt::If {
                cond,
                then_body,
                else_body,
                ..
            } => {
                walk_expr(cond, effects, edges);
                walk_body(then_body, effects, edges);
                walk_body(else_body, effects, edges);
            }
            Stmt::While {
                cond,
                body,
                invariant,
                variant,
                ..
            } => {
                walk_expr(cond, effects, edges);
                for e in invariant.iter().chain(variant.iter()) {
                    walk_expr(e, effects, edges);
                }
                walk_body(body, effects, edges);
            }
            Stmt::For { iter, body, .. } => {
                walk_expr(iter, effects, edges);
                walk_body(body, effects, edges);
            }
            Stmt::Return(Some(e), _)
            | Stmt::Print(e, _)
            | Stmt::ExprStmt(e, _)
            | Stmt::Assert(e, _) => walk_expr(e, effects, edges),
            Stmt::Secure(b, _) => walk_body(b, effects, edges),
            Stmt::Try { body, handler, .. } => {
                walk_body(body, effects, edges);
                walk_body(handler, effects, edges);
            }
            _ => {}
        }
    }
}

fn walk_expr(e: &Expr, effects: &mut Effects, edges: &mut Vec<Unit>) {
    let mut note = |cap: Cap, what: &str| {
        effects.entry(cap).or_insert_with(|| vec![what.to_string()]);
    };
    match e {
        Expr::Call(Callee::Builtin(b), args) => {
            let what = b.to_lowercase();
            for cap in of_builtin(b) {
                note(*cap, &what);
            }
            if let Some(cap) = extra_effect(b, args) {
                note(cap, &what);
            }
            args.iter().for_each(|a| walk_expr(a, effects, edges));
        }
        Expr::Call(Callee::Fn(f), args) => {
            edges.push(Unit::Fn(f.clone()));
            args.iter().for_each(|a| walk_expr(a, effects, edges));
        }
        Expr::Spawn { name, args, .. } => {
            note(Cap::AgentSpawn, "spawn");
            edges.push(Unit::Agent(name.clone()));
            args.iter().for_each(|a| walk_expr(a, effects, edges));
        }
        Expr::Unary(_, a) | Expr::Field(a, _) => walk_expr(a, effects, edges),
        Expr::Binary(_, a, b) | Expr::Index(a, b) => {
            walk_expr(a, effects, edges);
            walk_expr(b, effects, edges);
        }
        Expr::List(items) => items.iter().for_each(|i| walk_expr(i, effects, edges)),
        Expr::Map(entries) => entries
            .iter()
            .for_each(|(_, v)| walk_expr(v, effects, edges)),
        Expr::Int(_) | Expr::Float(_) | Expr::Str(_) | Expr::Bool(_) | Expr::Var(_) => {}
    }
}

/// The first function a program declares `@zone(secure)`, at any depth, with
/// its line: a compiled target and the bindings refuse it as they refuse a
/// `secure { }` block, because its body holds key material.
pub fn secure_zone_fn(program: &Program) -> Option<(String, usize)> {
    fn walk(body: &[Stmt]) -> Option<(String, usize)> {
        for s in body {
            let found = match s {
                Stmt::Fn {
                    name,
                    annotations,
                    line,
                    body,
                    ..
                } => {
                    if annotations.iter().any(|a| a == "zone(secure)") {
                        Some((name.clone(), *line))
                    } else {
                        walk(body)
                    }
                }
                Stmt::If {
                    then_body,
                    else_body,
                    ..
                } => walk(then_body).or_else(|| walk(else_body)),
                Stmt::While { body, .. }
                | Stmt::For { body, .. }
                | Stmt::Secure(body, _)
                | Stmt::Agent { body, .. } => walk(body),
                Stmt::Try { body, handler, .. } => walk(body).or_else(|| walk(handler)),
                _ => None,
            };
            if found.is_some() {
                return found;
            }
        }
        None
    }
    walk(&program.body)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_name_parses_back() {
        for cap in ALL {
            assert_eq!(Cap::parse(cap.name()), Some(*cap));
        }
        assert_eq!(Cap::parse("net.raed"), None);
    }

    #[test]
    fn the_mode_table_is_the_capability_table() {
        // a read program reads and asks the model; a sign program signs and
        // broadcasts; an audit program has neither network nor keys
        assert_eq!(Cap::NetRead.modes(), vec!["read", "sign"]);
        assert_eq!(Cap::NetWrite.modes(), vec!["sign"]);
        assert_eq!(Cap::WalletSign.modes(), vec!["sign"]);
        assert_eq!(Cap::KeyMaterial.modes(), vec!["sign"]);
        assert_eq!(Cap::Entropy.modes(), vec!["read", "sign"]);
        assert_eq!(Cap::Model.modes(), vec!["read"]);
        assert_eq!(Cap::KeyDerive.modes(), vec!["read", "sign", "audit"]);
        assert_eq!(Cap::AgentSpawn.modes(), vec!["read", "sign", "audit"]);
        assert_eq!(Cap::Fs.modes(), vec!["read", "sign", "audit"]);
        for (mode, builtin) in [
            (Mode::Read, "SIGN"),
            (Mode::Audit, "BALANCE"),
            (Mode::Sign, "ASK"),
        ] {
            assert!(mode.forbidden(builtin).is_some(), "{:?} {}", mode, builtin);
        }
        assert!(Mode::Read.forbidden("BALANCE").is_none());
    }

    #[test]
    fn annotations_are_read_and_joined() {
        let d = declared(&[
            "capability(net.read, fs)".to_string(),
            "capability(net.read)".to_string(),
        ])
        .unwrap();
        assert_eq!(
            d.caps.map(|c| names(&c)),
            Some(vec!["net.read".to_string(), "fs".to_string()])
        );
        assert_eq!(
            declared(&["capability()".to_string()]).unwrap().caps,
            Some(BTreeSet::new())
        );
        assert_eq!(
            declared(&["secret".to_string()]).unwrap(),
            Declared::default()
        );
        assert_eq!(
            declared(&["capability(net.raed)".to_string()])
                .unwrap_err()
                .0,
            "UOL-CAP-002"
        );
        assert_eq!(
            declared(&["capability".to_string()]).unwrap_err().0,
            "UOL-CAP-002"
        );
        assert_eq!(
            declared(&["zone(public)".to_string()]).unwrap_err().0,
            "UOL-CAP-006"
        );
        assert!(declared(&["zone(secure)".to_string()]).unwrap().secure_zone);
    }
}
