//! Tree-walking interpreter for the Phase 1 subset.

use std::collections::{BTreeSet, HashMap};

use serde_json::json;
use serde_json::Value as J;

use crate::address;
use crate::ast::*;
use crate::capability::Cap;
use crate::diag::{Diagnostic, Result};
use crate::nodes::NodeConfig;
use crate::sidecar::Backend;
use crate::value::Value;

/// A chain is always a family plus a network. The bare family name is not a
/// chain, because "bitcoin" with no network is exactly how someone signs on
/// mainnet by accident.
pub const FAMILIES: &[&str] = &[
    "btc", "ltc", "doge", "eth", "bnb", "polygon", "arbitrum", "optimism", "base", "avalanche", "sol", "beacon",
];

pub const CHAINS: &[&str] = &[
    "btc-mainnet", "btc-testnet", "btc-regtest",
    "ltc-mainnet", "ltc-testnet", "ltc-regtest",
    "doge-mainnet", "doge-testnet", "doge-regtest",
    "eth-mainnet", "eth-sepolia", "eth-devnet", "eth-gethdev",
    "bnb-mainnet", "bnb-testnet", "bnb-devnet",
    "polygon-mainnet", "polygon-amoy", "polygon-devnet",
    "arbitrum-mainnet", "arbitrum-testnet", "arbitrum-devnet",
    "optimism-mainnet", "optimism-testnet", "optimism-devnet",
    "base-mainnet", "base-testnet", "base-devnet",
    "avalanche-mainnet", "avalanche-fuji", "avalanche-testnet", "avalanche-devnet",
    "sol-mainnet", "sol-testnet", "sol-devnet", "sol-local",
    // Ethereum's consensus layer, read only by light_client: mainnet's schedule
    // is built in, a devnet brings its own configuration
    "beacon-mainnet", "beacon-devnet",
];

/// The network part of a chain key: everything after the family.
pub fn chain_network(chain: &str) -> Option<String> {
    let lower = chain.to_lowercase();
    match lower.split_once('-') {
        Some((_, network)) if !network.is_empty() => Some(network.to_string()),
        _ => None,
    }
}

/// A refusal of uol-signer's zero-knowledge verifiers, `"UOL-ZK-NNN: message"`,
/// as a diagnostic with its own code.
fn zk_refusal(e: String) -> Diagnostic {
    const CODES: &[&str] = &["UOL-ZK-001", "UOL-ZK-002", "UOL-ZK-003", "UOL-ZK-004", "UOL-ZK-005"];
    match e.split_once(": ").and_then(|(c, m)| CODES.iter().find(|k| **k == c).map(|k| (*k, m))) {
        Some((code, msg)) => Diagnostic::new(code, msg.to_string(), 1, 1),
        None => Diagnostic::new("UOL-ZK-001", e, 1, 1),
    }
}

/// Where a light client's verified state is kept between runs: one file per
/// chain and trusted root, in the user's state directory (`UOL_STATE_DIR`, or
/// `$XDG_STATE_HOME/uol`, or `~/.local/state/uol`), under `lightclient/`.
pub fn light_client_state_path(chain: &str, root: &str) -> Option<std::path::PathBuf> {
    Some(state_dir()?.join("lightclient").join(format!("{}.json", short_hash(&format!("{}:{}", chain, root)))))
}

/// The user's state directory: UOL_STATE_DIR, or $XDG_STATE_HOME/uol, or
/// ~/.local/state/uol.
fn state_dir() -> Option<std::path::PathBuf> {
    std::env::var_os("UOL_STATE_DIR").map(std::path::PathBuf::from).or_else(|| {
        std::env::var_os("XDG_STATE_HOME")
            .map(std::path::PathBuf::from)
            .or_else(|| std::env::var_os("HOME").map(|h| std::path::PathBuf::from(h).join(".local").join("state")))
            .map(|p| p.join("uol"))
    })
}

fn short_hash(text: &str) -> String {
    use sha2::{Digest, Sha256};
    Sha256::digest(text.as_bytes()).iter().take(20).map(|b| format!("{:02x}", b)).collect()
}

/// Where an agent's memory lives: one file per agent name, on this machine.
pub fn agent_memory_path(agent: &str) -> Option<std::path::PathBuf> {
    Some(state_dir()?.join("agents").join(format!("{}.json", short_hash(&format!("agent:{}", agent)))))
}

/// The most an agent may keep, written out: a memory is a few records, not a
/// database, and a runaway agent should fill its budget, not the disk.
pub const AGENT_MEMORY_MAX: usize = 64 * 1024;

/// Write a file only the user can read, all at once: a reader sees the old
/// state or the new one. A failure to save loses nothing but the next run's head start.
fn save_private(path: &std::path::Path, text: &str) -> std::io::Result<()> {
    let dir = path.parent().ok_or_else(|| std::io::Error::other("no directory"))?;
    std::fs::create_dir_all(dir)?;
    let tmp = path.with_extension("json.tmp");
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
        let mut f = std::fs::OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(&tmp)?;
        f.write_all(text.as_bytes())?;
        f.sync_all()?;
    }
    #[cfg(not(unix))]
    std::fs::write(&tmp, text)?;
    std::fs::rename(&tmp, path)
}

/// An agent's memory as it is on disk; nothing yet is an empty memory. A file
/// that is not this agent's memory is refused rather than overwritten.
fn read_agent_memory(path: &std::path::Path, agent: &str) -> Result<serde_json::Map<String, serde_json::Value>> {
    let bad = |why: String| {
        Diagnostic::new("UOL-AGENT-012", format!("agent {:?}'s memory at {} {}", agent, path.display(), why), 1, 1)
            .with_hint("move the file away to start the agent with an empty memory")
    };
    let text = match std::fs::read_to_string(path) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(serde_json::Map::new()),
        Err(e) => return Err(bad(format!("could not be read: {}", e))),
    };
    if text.len() > AGENT_MEMORY_MAX {
        return Err(bad(format!("is larger than {} bytes", AGENT_MEMORY_MAX)));
    }
    let doc: serde_json::Value = serde_json::from_str(&text).map_err(|e| bad(format!("is not JSON: {}", e)))?;
    if doc.get("version").and_then(|v| v.as_i64()) != Some(1) || doc.get("agent").and_then(|v| v.as_str()) != Some(agent) {
        return Err(bad("is not this agent's memory, or of another version".to_string()));
    }
    match doc.get("memory") {
        Some(serde_json::Value::Object(m)) => Ok(m.clone()),
        _ => Err(bad("holds no memory map".to_string())),
    }
}

/// The families whose chains speak Ethereum's JSON-RPC and block format.
pub fn is_evm_family(family: &str) -> bool {
    matches!(family, "eth" | "bnb" | "polygon" | "arbitrum" | "optimism" | "base" | "avalanche")
}

pub fn known_chain(chain: &str) -> bool {
    CHAINS.contains(&chain.to_lowercase().as_str())
}

/// Why a chain key is not usable, if it is not. `None` means the key names a
/// family and a network, which is what the language requires.
pub fn chain_refusal(chain: &str) -> Option<(&'static str, String, String)> {
    let c = chain.to_lowercase();
    if CHAINS.contains(&c.as_str()) {
        return None;
    }
    if FAMILIES.contains(&c.as_str()) {
        return Some((
            "UOL-CHAIN-005",
            format!("chain {:?} names no network", chain),
            format!(
                "a chain is a family plus a network: write {:?}, {:?} or another of its networks, never the bare family",
                format!("{}-mainnet", c),
                match c.as_str() {
                    "btc" => "btc-regtest".to_string(),
                    "eth" => "eth-devnet".to_string(),
                    "sol" => "sol-devnet".to_string(),
                    other => format!("{}-testnet", other),
                }
            ),
        ));
    }
    Some((
        "UOL-NODE-003",
        format!("unknown chain {:?}", chain),
        format!("known chains: {}", CHAINS.join(", ")),
    ))
}

#[derive(Debug)]
pub enum Flow {
    Normal,
    Return(Value),
    Break,
    Continue,
}

#[derive(Clone)]
struct FnDef {
    params: Vec<String>,
    body: Vec<Stmt>,
    /// each parameter's declared type and the result's, checked at the call
    types: Vec<Option<String>>,
    ret: Option<String>,
    /// what `@capability(...)` lists; `None` when it lists nothing, and the
    /// mode alone bounds the function
    caps: Option<BTreeSet<Cap>>,
    /// `@zone(secure)`: called only from a secure zone, and its body is one
    zone: bool,
}

/// A declared type checked against a value. The six value types and `Node` are
/// checked, and so are the shaped types (`Hash`, `GenesisHash`, `Finality`,
/// `Network`, `Amount`, `ChainId`, `Signature`, `FeeRate`, `Address[chain]`),
/// contents included; the nominal ones (`Address`, `PublicKey`, ...) name what a value is
/// for, and their contents are checked by the builtins that take them. An Int
/// given to a Float widens, as arithmetic does. `Err` carries the value's type.
fn conform(value: Value, declared: &str) -> std::result::Result<Value, String> {
    // an address bound to a chain (section 136): the same validation every
    // builtin that reads or pays an address applies (section 40)
    if let Some(chain) = crate::typing::address_chain(declared) {
        return match &value {
            Value::Str(s) => match address::validate(&chain, s, false) {
                Ok(Some(_)) => Ok(value),
                Ok(None) => Err(format!("Str that this build cannot check on {}", chain)),
                Err(r) => Err(format!("Str that is not an address on {} ({}: {})", chain, r.code, r.message)),
            },
            other => Err(other.type_name().to_string()),
        };
    }
    fn field<'a>(v: &'a Value, key: &str) -> crate::typing::Field<'a> {
        use crate::typing::Field;
        match v.get(key) {
            None => Field::Missing,
            Some(Value::Str(s)) => Field::Str(s),
            Some(Value::Int(i)) => Field::Int(*i),
            Some(Value::Float(f)) => Field::Float(*f),
            Some(Value::Bool(b)) => Field::Bool(*b),
            Some(_) => Field::Other,
        }
    }
    let fits = match (declared.to_lowercase().as_str(), &value) {
        ("int", Value::Int(_)) => true,
        ("float", Value::Int(i)) => return Ok(Value::Float(*i as f64)),
        ("float", Value::Float(_)) => true,
        ("str", Value::Str(_)) => true,
        ("bool", Value::Bool(_)) => true,
        ("list", Value::List(_)) => true,
        ("map", Value::Map(_)) => true,
        ("node", Value::NodeRef { .. }) => true,
        ("int" | "float" | "str" | "bool" | "list" | "map" | "node", _) => false,
        // the shaped types (section 132): a string with the right contents,
        // and for an amount also a whole number that is not negative
        ("amount", Value::Int(i)) if *i < 0 => return Err("negative Int".to_string()),
        ("amount", Value::Int(_)) => true,
        // a signature and a fee rate are maps (section 136), and a fee rate
        // is never a bare number: its unit is part of it
        ("signature", Value::Map(_)) => match crate::typing::signature_wrong(&|k| field(&value, k)) {
            Some(wrong) => return Err(wrong),
            None => true,
        },
        ("feerate", Value::Map(_)) => match crate::typing::fee_rate_wrong(&|k| field(&value, k)) {
            Some(wrong) => return Err(wrong),
            None => true,
        },
        ("feerate", Value::Int(_) | Value::Float(_)) => return Err(crate::typing::FEE_NO_UNIT.to_string()),
        ("signature" | "feerate", _) => false,
        (shaped, Value::Str(s)) if crate::typing::SHAPED_TYPES.contains(&shaped) => {
            match crate::typing::shape_of_text(shaped, s) {
                Some(wrong) => return Err(format!("Str {}", wrong)),
                None => true,
            }
        }
        (shaped, _) if crate::typing::SHAPED_TYPES.contains(&shaped) => false,
        _ => true,
    };
    if fits {
        Ok(value)
    } else {
        Err(value.type_name().to_string())
    }
}

/// "a Str", "an Int": the type of a value as the messages name it.
fn a_type(name: &str) -> String {
    let article = if name.starts_with(['A', 'E', 'I', 'O', 'U']) { "an" } else { "a" };
    format!("{} {}", article, name)
}

fn mistyped(what: String) -> Diagnostic {
    Diagnostic::new("UOL-TYPE-003", what, 1, 1)
        .with_hint("a declared type is a promise the program keeps: give the value its type, or drop the annotation")
}

#[derive(Clone)]
struct AgentDef {
    params: Vec<String>,
    budget: usize,
    body: Vec<Stmt>,
    /// the agent's mode, its own or the program's: the ceiling of what it,
    /// and every step of a plan it proposes, may do
    mode: crate::sema::Mode,
    /// the agent runs in mode read, its own or the program's
    read: bool,
    /// what `@capability(...)` before `agent` lists: its body, and every step
    /// of a plan it proposes, stays inside it
    caps: Option<BTreeSet<Cap>>,
}

/// The step budget an agent gets when it does not declare one.
const DEFAULT_AGENT_BUDGET: usize = 200;

/// One agent run: declared and spawned, then finished or failed. There is no
/// `running` state to observe because an agent body runs to completion inside the
/// spawn that started it, and pretending otherwise would be a lie about threads.
#[derive(Clone, Debug, PartialEq)]
pub struct AgentRun {
    pub name: String,
    /// `spawn`, `plan` (the agent proposed), `act` (one step of a plan),
    /// `schedule` (one turn of a scheduled agent) or `message` (one message,
    /// whose `name` is its sender)
    pub phase: &'static str,
    /// for an act step: its number, of how many, and the action it names; for
    /// a turn, its round (`round 2/3`); for a message, `to` and its recipient
    pub action: Option<String>,
    pub status: &'static str,
    pub steps: usize,
    pub code: Option<String>,
    pub message: Option<String>,
    /// what the agent printed, captured instead of written to the program's
    /// output: the record of a run is worth keeping only if it says what happened
    pub output: Vec<String>,
    /// the value the agent returned, displayed
    pub value: String,
}

pub struct Interp<'a> {
    backend: &'a mut dyn Backend,
    nodes: HashMap<String, Value>,
    /// declared models: name to the local endpoint that answers `ask`
    models: HashMap<String, String>,
    /// per node, the methods its declaration allows through `raw_rpc`.
    /// `None` means the declaration did not say, which keeps today's behaviour.
    allow: HashMap<String, Option<Vec<String>>>,
    /// `--read-only`: refuse every method that is not on the read table
    pub read_only: bool,
    /// The mode the code now running declared is read: the program's, or the
    /// running agent's own. raw_rpc then refuses a method that writes.
    read_mode: bool,
    /// What the program declared with `budget`, by chain (lowercase): the
    /// most it may sign away in this run, and what it has signed so far.
    budgets: HashMap<String, (u128, u128)>,
    /// The chain of the signature being made, set inside sign and
    /// sign_request so that what they return can be charged to its budget.
    signed_chain: Option<String>,
    charging: bool,
    /// light_client's {"fresh": true}: start from the root, ignoring a saved state
    lc_fresh: bool,
    /// `--agent-steps`: the whole run's budget across every agent. `None` means
    /// no run-wide limit, which is what every program had before the flag existed.
    pub agent_steps: Option<usize>,
    /// how much of that budget has been spent
    pub agent_steps_used: usize,
    /// every agent run, in order: what it was, how it ended, and how many steps
    /// it took. This is the lifecycle record `uol dbg` prints.
    pub lifecycle: Vec<AgentRun>,
    functions: HashMap<String, FnDef>,
    scopes: Vec<HashMap<String, Value>>,
    /// beside each scope, the declared type of each binding that has one, so
    /// that a later assignment is checked against it
    types: Vec<HashMap<String, String>>,
    entropy: Option<crate::ast::EntropyDecl>,
    agents: HashMap<String, AgentDef>,
    /// set while an agent body runs: a step budget, its captured output, and
    /// the depth that stops an agent from spawning another
    steps: usize,
    budget: Option<usize>,
    capture: Option<Vec<String>>,
    depth: usize,
    /// the agent whose body is running, whose memory remember/recall reach
    agent_name: Option<String>,
    /// set while an agent proposes a plan: it may read, and not write its memory
    proposing: bool,
    /// set while `act` runs a plan's steps: the agent's mode, the ceiling of
    /// every builtin a step calls, directly or through a function
    acting: Option<crate::sema::Mode>,
    /// the capabilities declared by every function and agent now running, the
    /// innermost last, each with who declared them: a builtin they do not all
    /// allow is refused where it is called (`UOL-CAP-004`)
    cap_frames: Vec<(String, BTreeSet<Cap>)>,
    /// every plan this run proposed, in order: `act` runs these, not the value
    /// it is handed, and only once
    plans: Vec<StoredPlan>,
    /// messages sent in the turn now running, delivered when it ends: the end
    /// of a spawn, of an act, or of a schedule's round
    pending: Vec<Message>,
    /// messages delivered and not yet received, by the agent they are for
    /// (`program` for the program's own)
    mailboxes: HashMap<String, Vec<Message>>,
    /// how many messages this run has sent
    messages_sent: usize,
    /// the text of every @secret value bound so far, so that no diagnostic,
    /// trace or agent report repeats it
    secret_texts: Vec<String>,
    /// when Some, every binding is recorded as it happens: this is what
    /// `uol dbg` prints
    pub trace: Option<Vec<String>>,
    pub output: Vec<String>,
    /// how many `secure { ... }` blocks enclose the statement running now: a
    /// mnemonic reaches `watch` only inside one, checked again at run time
    secure_depth: usize,
    /// how many user function calls are running, and how many expressions and
    /// blocks are being evaluated inside one another: a program that recurses
    /// without end is refused (`UOL-RUN-016`) before it exhausts the stack,
    /// which would abort the process with no code and no line
    calls: usize,
    nesting: usize,
    /// a debugger asked before each statement whether to stop there; it sees
    /// the program's names with every secret scrubbed (`uol dbg --break`)
    pub debugger: Option<Box<dyn DebugHook>>,
    /// the user functions running, outermost first, for the debugger's `where`
    frames: Vec<String>,
    /// how much of `output` the debugger has already shown
    shown: usize,
}

/// What the debugger sees where the program stopped. Every value is the text
/// `print` would show, with each secret the program bound replaced by
/// `[secret]`, so a debugger can never be the way a phrase leaves the process.
pub struct DebugView {
    pub line: usize,
    /// the functions running, outermost first; empty at the top level
    pub frames: Vec<String>,
    /// the names in sight, innermost scope first, each once
    pub names: Vec<(String, String)>,
    /// how many of `names`, at their end, are the outermost scope's: the
    /// program's top level, or an agent's own scope inside an agent
    pub outer: usize,
    /// the agent whose body is running, if one is
    pub agent: Option<String>,
    /// what the program printed since the last stop
    pub output: Vec<String>,
}

/// What the program does after a stop.
pub enum DebugAction {
    Continue,
    Quit,
}

/// A debugger: `wants` is asked before every statement and must be cheap;
/// `stop` is called only where it said yes.
pub trait DebugHook {
    fn wants(&mut self, line: usize, depth: usize) -> bool;
    fn stop(&mut self, view: &DebugView) -> DebugAction;
}

/// The most items a `range` may hold: it is a list in memory.
pub const MAX_RANGE: usize = 1_000_000;

/// The deepest chain of user function calls a program may make.
pub const MAX_CALL_DEPTH: usize = 1000;
/// The deepest nesting of expressions and blocks the interpreter evaluates at
/// once, calls included. The entry points run on a thread with a stack sized
/// for it (`STACK_BYTES`).
pub const MAX_NESTING: usize = 20_000;
/// The stack the `uol` command and the C ABI give the thread that runs a
/// program: enough for `MAX_NESTING` frames in a debug build, with room left.
/// It is reserved, not committed: pages are touched only as deep as a program
/// goes.
pub const STACK_BYTES: usize = 1 << 30;

fn too_deep(what: String) -> Diagnostic {
    Diagnostic::new("UOL-RUN-016", what, 1, 1)
        .with_hint("a recursion needs a case that stops it; a loop with while does the same work without nesting")
}

impl<'a> Interp<'a> {
    pub fn new(backend: &'a mut dyn Backend, config: &[NodeConfig]) -> Self {
        let mut nodes = HashMap::new();
        for n in config {
            let mut urls = n.urls.clone();
            urls.extend(n.fallback.iter().cloned());
            nodes.insert(
                n.name.clone(),
                Value::NodeRef { name: n.name.clone(), chain: n.chain.clone(), network: n.network.clone(), urls },
            );
        }
        Interp {
            backend,
            nodes,
            models: HashMap::new(),
            allow: HashMap::new(),
            read_only: false,
            read_mode: false,
            budgets: HashMap::new(),
            signed_chain: None,
            charging: false,
            lc_fresh: false,
            lifecycle: Vec::new(),
        agent_steps: None,
        agent_steps_used: 0,
            functions: HashMap::new(),
            scopes: vec![HashMap::new()],
            types: vec![HashMap::new()],
            entropy: None,
            agents: HashMap::new(),
            steps: 0,
            budget: None,
            capture: None,
            depth: 0,
            agent_name: None,
            proposing: false,
            acting: None,
            cap_frames: Vec::new(),
            plans: Vec::new(),
            pending: Vec::new(),
            mailboxes: HashMap::new(),
            messages_sent: 0,
            secret_texts: Vec::new(),
            trace: None,
            output: Vec::new(),
            secure_depth: 0,
            calls: 0,
            nesting: 0,
            debugger: None,
            frames: Vec::new(),
            shown: 0,
        }
    }

    pub fn run(&mut self, prog: &Program) -> Result<()> {
        self.entropy = prog.entropy.clone();
        let mode_of = |m: &Option<String>| m.as_deref().and_then(crate::sema::Mode::parse);
        let program_mode = mode_of(&prog.mode).unwrap_or(crate::sema::Mode::Read);
        self.read_mode = mode_of(&prog.mode) == Some(crate::sema::Mode::Read);
        for stmt in &prog.body {
            if let Stmt::Budget { chain, amount, .. } = stmt {
                if let Ok(limit) = amount.parse::<u128>() {
                    self.budgets.insert(chain.to_lowercase(), (limit, 0));
                }
            }
        }
        for stmt in &prog.body {
            if let Stmt::Agent { name, params, budget, body, mode, annotations, .. } = stmt {
                self.agents.insert(
                    name.clone(),
                    AgentDef {
                        params: params.iter().map(|(n, _)| n.clone()).collect(),
                        budget: budget.unwrap_or(DEFAULT_AGENT_BUDGET),
                        body: body.clone(),
                        mode: mode_of(mode).unwrap_or(program_mode),
                        read: if mode.is_some() { mode_of(mode) == Some(crate::sema::Mode::Read) } else { self.read_mode },
                        caps: crate::capability::declared(annotations).unwrap_or_default().caps,
                    },
                );
            }
        }
        match self.exec_block(&prog.body) {
            Ok(_) => Ok(()),
            Err(mut d) => {
                d.message = self.scrub(&d.message);
                d.hint = d.hint.map(|h| self.scrub(&h));
                Err(d)
            }
        }
    }

    /// The text with every secret this run has bound replaced by `[secret]`.
    pub fn scrub(&self, text: &str) -> String {
        let mut out = text.to_string();
        for s in &self.secret_texts {
            if out.contains(s.as_str()) {
                out = out.replace(s.as_str(), "[secret]");
            }
        }
        out
    }

    fn keep_secret_texts(&mut self, v: &Value) {
        match v {
            // short strings are not scrubbed: "1" or "eth" would blank half a message
            Value::Str(s) if s.len() >= 8 => {
                if !self.secret_texts.contains(s) {
                    self.secret_texts.push(s.clone());
                    // longest first, so a phrase is replaced whole before any part of it
                    self.secret_texts.sort_by_key(|t| std::cmp::Reverse(t.len()));
                }
            }
            Value::List(items) => items.iter().for_each(|i| self.keep_secret_texts(i)),
            Value::Map(entries) => entries.iter().for_each(|(_, v)| self.keep_secret_texts(v)),
            _ => {}
        }
    }

    fn push_scope(&mut self) {
        self.scopes.push(HashMap::new());
        self.types.push(HashMap::new());
    }

    fn pop_scope(&mut self) {
        self.scopes.pop();
        self.types.pop();
    }

    /// The declared type of the binding a name reaches, if it has one.
    fn declared_type(&self, name: &str) -> Option<String> {
        for (scope, types) in self.scopes.iter().zip(self.types.iter()).rev() {
            if scope.contains_key(name) {
                return types.get(name).cloned();
            }
        }
        None
    }

    fn lookup(&self, name: &str) -> Option<Value> {
        for scope in self.scopes.iter().rev() {
            if let Some(v) = scope.get(name) {
                return Some(v.clone());
            }
        }
        None
    }

    fn assign(&mut self, name: &str, value: Value, line: usize) -> Result<()> {
        for scope in self.scopes.iter_mut().rev() {
            if scope.contains_key(name) {
                scope.insert(name.to_string(), value);
                return Ok(());
            }
        }
        Err(Diagnostic::new("UOL-NAME-002", format!("assignment to undeclared name {:?}", name), line, 1))
    }

    fn declare(&mut self, name: &str, value: Value) {
        self.scopes.last_mut().unwrap().insert(name.to_string(), value);
        if let Some(types) = self.types.last_mut() {
            types.remove(name);
        }
    }

    fn exec_block(&mut self, stmts: &[Stmt]) -> Result<Flow> {
        self.nesting += 1;
        if self.nesting > MAX_NESTING {
            self.nesting -= 1;
            return Err(too_deep(format!("blocks and expressions nested more than {} deep", MAX_NESTING)));
        }
        let flow = self.exec_block_inner(stmts);
        self.nesting -= 1;
        flow
    }

    fn exec_block_inner(&mut self, stmts: &[Stmt]) -> Result<Flow> {
        for stmt in stmts {
            if self.debugger.is_some() && !matches!(stmt, Stmt::Fn { .. }) {
                self.debug_at(stmt.line())?;
            }
            // a refusal raised without a position takes the line of the
            // statement that raised it: the innermost one, since it is set first
            let flow = self.exec_stmt(stmt).map_err(|mut d| {
                if d.line <= 1 {
                    d.line = stmt.line();
                }
                d
            });
            match flow? {
                Flow::Normal => {}
                other => return Ok(other),
            }
        }
        Ok(Flow::Normal)
    }

    /// What the program printed that no debugger stop has shown yet, scrubbed.
    pub fn unshown_output(&mut self) -> Vec<String> {
        let start = self.shown.min(self.output.len());
        self.shown = self.output.len();
        self.output[start..].iter().map(|o| self.scrub(o)).collect()
    }

    /// Ask the debugger whether to stop before the statement at `line`, and
    /// stop there if it says so.
    fn debug_at(&mut self, line: usize) -> Result<()> {
        let Some(mut hook) = self.debugger.take() else { return Ok(()) };
        let mut quit = false;
        if hook.wants(line, self.frames.len()) {
            let mut names: Vec<(String, String)> = Vec::new();
            let mut outer = 0;
            let count = self.scopes.len();
            for (i, scope) in self.scopes.iter().rev().enumerate() {
                let mut here: Vec<(&String, &Value)> = scope.iter().collect();
                here.sort_by(|a, b| a.0.cmp(b.0));
                for (name, value) in here {
                    if !names.iter().any(|(n, _)| n == name) {
                        let shown = match value {
                            Value::KeyHandle { .. } => "KeyHandle".to_string(),
                            other => self.scrub(&other.display()),
                        };
                        names.push((name.clone(), shown));
                        if i + 1 == count {
                            outer += 1;
                        }
                    }
                }
            }
            let start = self.shown.min(self.output.len());
            let output = self.output[start..].iter().map(|o| self.scrub(o)).collect();
            self.shown = self.output.len();
            let view = DebugView {
                line,
                frames: self.frames.clone(),
                names,
                output,
                outer,
                agent: self.agent_name.clone(),
            };
            quit = matches!(hook.stop(&view), DebugAction::Quit);
        }
        self.debugger = Some(hook);
        if quit {
            return Err(Diagnostic::new("UOL-DBG-001", "the run was stopped from the debugger", line, 1));
        }
        Ok(())
    }

    fn exec_stmt(&mut self, stmt: &Stmt) -> Result<Flow> {
        if self.read_only {
            match stmt {
                Stmt::Entropy { line, .. } | Stmt::Secure(_, line) => {
                    return Err(Diagnostic::new(
                        "UOL-RPC-022",
                        "key material is not a read, and this run is --read-only".to_string(),
                        *line,
                        1,
                    ))
                }
                Stmt::Agent { name, line, .. } => {
                    return Err(Diagnostic::new(
                        "UOL-RPC-023",
                        format!("agent {:?} is not a read, and this run is --read-only", name),
                        *line,
                        1,
                    ))
                }
                _ => {}
            }
        }
        if let Some(limit) = self.budget {
            self.steps += 1;
            if self.steps > limit {
                return Err(Diagnostic::new(
                    "UOL-AGENT-001",
                    format!("an agent used more than its budget of {} steps", limit),
                    stmt.line(),
                    1,
                )
                .with_hint("raise it with: agent name(...) budget N"));
            }
        }
        match stmt {
            // declarations run when they are spawned, not where they are written
            Stmt::Agent { .. } => Ok(Flow::Normal),
            Stmt::Let { name, value, line, annotations, ty } => {
                let mut v = self.eval(value)?;
                if let Some(t) = ty {
                    v = conform(v, t).map_err(|got| {
                        mistyped(format!("{} is declared {} and is given {}", name, t, a_type(&got)))
                    })?;
                }
                if annotations.iter().any(|a| a == "secret") {
                    self.keep_secret_texts(&v);
                }
                if self.trace.is_some() {
                    let shown = self.scrub(&v.display());
                    if let Some(trace) = &mut self.trace {
                        trace.push(format!("line {}: let {} = {}", line, name, shown));
                    }
                }
                self.declare(name, v);
                if let Some(t) = ty {
                    self.types.last_mut().expect("a scope").insert(name.clone(), t.clone());
                } else {
                    // a new binding without a type shadows any typed one
                    self.types.last_mut().expect("a scope").remove(name);
                }
                Ok(Flow::Normal)
            }
            Stmt::Assign { name, value, line } => {
                let mut v = self.eval(value)?;
                if let Some(t) = self.declared_type(name) {
                    v = conform(v, &t).map_err(|got| {
                        mistyped(format!("{} is declared {} and is given {}", name, t, a_type(&got)))
                    })?;
                }
                if self.trace.is_some() {
                    let shown = self.scrub(&v.display());
                    if let Some(trace) = &mut self.trace {
                        trace.push(format!("line {}: {} = {}", line, name, shown));
                    }
                }
                self.assign(name, v, *line)?;
                Ok(Flow::Normal)
            }
            Stmt::Print(e, _) => {
                let v = self.eval(e)?;
                if let Value::KeyHandle { .. } = v {
                    return Err(Diagnostic::new(
                        "UOL-KEY-002",
                        "a KeyHandle is opaque and cannot be printed or serialised".to_string(),
                        1,
                        1,
                    ));
                }
                match &mut self.capture {
                    Some(buf) => buf.push(v.display()),
                    None => self.output.push(v.display()),
                }
                Ok(Flow::Normal)
            }
            Stmt::Assert(e, line) => {
                let v = self.eval(e)?;
                if !v.truthy() {
                    return Err(Diagnostic::new(
                        "UOL-RUN-001",
                        format!("assertion failed: {}", expr_source(e)),
                        *line,
                        1,
                    ));
                }
                Ok(Flow::Normal)
            }
            Stmt::ExprStmt(e, _) => {
                self.eval(e)?;
                Ok(Flow::Normal)
            }
            Stmt::If { cond, then_body, else_body, .. } => {
                let c = self.eval(cond)?;
                self.push_scope();
                let flow = if c.truthy() {
                    self.exec_block(then_body)
                } else {
                    self.exec_block(else_body)
                };
                self.pop_scope();
                flow
            }
            Stmt::While { cond, body, invariant, variant, line } => {
                // An invariant is a claim the program makes about every
                // iteration, so the interpreter checks it rather than trusting
                // it: on entry, after each iteration, and it must be true when
                // the loop exits. A variant must be a non-negative integer that
                // strictly decreases, which is what makes the loop terminate.
                if let Some(inv) = invariant {
                    if !self.eval(inv)?.truthy() {
                        return Err(Diagnostic::new(
                            "UOL-LOOP-001",
                            "the loop invariant does not hold on entry".to_string(),
                            *line,
                            1,
                        ));
                    }
                }
                let mut previous_variant: Option<i64> = match variant {
                    Some(v) => match self.eval(v)? {
                        Value::Int(i) => Some(i),
                        other => {
                            return Err(Diagnostic::new(
                                "UOL-LOOP-002",
                                format!("a loop variant must be an Int, got a {}", other.type_name()),
                                *line,
                                1,
                            ))
                        }
                    },
                    None => None,
                };
                loop {
                    let c = self.eval(cond)?;
                    if let Some(trace) = &mut self.trace {
                        trace.push(format!("line {}: while -> {}", line, c.truthy()));
                    }
                    if !c.truthy() {
                        break;
                    }
                    self.push_scope();
                    let flow = self.exec_block(body);
                    self.pop_scope();
                    match flow? {
                        Flow::Break => break,
                        Flow::Return(v) => return Ok(Flow::Return(v)),
                        _ => {}
                    }
                    if let Some(inv) = invariant {
                        if !self.eval(inv)?.truthy() {
                            return Err(Diagnostic::new(
                                "UOL-LOOP-001",
                                "the loop invariant does not hold after an iteration".to_string(),
                                *line,
                                1,
                            ));
                        }
                    }
                    if let Some(v) = variant {
                        let now = match self.eval(v)? {
                            Value::Int(i) => i,
                            other => {
                                return Err(Diagnostic::new(
                                    "UOL-LOOP-002",
                                    format!("a loop variant must be an Int, got a {}", other.type_name()),
                                    *line,
                                    1,
                                ))
                            }
                        };
                        match previous_variant {
                            Some(prev) if now < prev && now >= 0 => previous_variant = Some(now),
                            Some(prev) => {
                                return Err(Diagnostic::new(
                                    "UOL-LOOP-003",
                                    format!("the loop variant did not decrease ({} then {})", prev, now),
                                    *line,
                                    1,
                                ))
                            }
                            None => previous_variant = Some(now),
                        }
                    }
                }
                Ok(Flow::Normal)
            }
            Stmt::For { var, iter, body, .. } => {
                let it = self.eval(iter)?;
                if let Value::Stream { spec } = it {
                    return self.run_stream(var, body, spec);
                }
                let items = match it {
                    Value::List(items) => items,
                    Value::Map(entries) => entries.into_iter().map(|(k, _)| Value::Str(k)).collect(),
                    Value::Str(s) => s.chars().map(|c| Value::Str(c.to_string())).collect(),
                    other => {
                        return Err(Diagnostic::new(
                            "UOL-RUN-002",
                            format!("cannot loop over a {}", other.type_name()),
                            1,
                            1,
                        ))
                    }
                };
                for item in items {
                    self.push_scope();
                    self.declare(var, item);
                    let flow = self.exec_block(body);
                    self.pop_scope();
                    match flow? {
                        Flow::Break => break,
                        Flow::Return(v) => return Ok(Flow::Return(v)),
                        _ => {}
                    }
                }
                Ok(Flow::Normal)
            }
            Stmt::Fn { name, params, body, ret, annotations, .. } => {
                let declared = crate::capability::declared(annotations).unwrap_or_default();
                self.functions.insert(
                    name.clone(),
                    FnDef {
                        params: params.iter().map(|(n, _)| n.clone()).collect(),
                        body: body.clone(),
                        types: params.iter().map(|(_, t)| t.clone()).collect(),
                        ret: ret.clone(),
                        caps: declared.caps,
                        zone: declared.secure_zone,
                    },
                );
                Ok(Flow::Normal)
            }
            Stmt::Return(e, _) => {
                let v = match e {
                    Some(e) => self.eval(e)?,
                    None => Value::Null,
                };
                Ok(Flow::Return(v))
            }
            Stmt::Break(_) => Ok(Flow::Break),
            Stmt::Continue(_) => Ok(Flow::Continue),
            Stmt::Try { body, var, handler, line } => {
                // whatever the body left half-done in the interpreter's own
                // state (scopes, the secure depth) is put back before the
                // handler runs; what it did outside, it did
                let scopes = self.scopes.len();
                let secure = self.secure_depth;
                self.push_scope();
                let flow = self.exec_block(body);
                match flow {
                    Ok(f) => {
                        self.pop_scope();
                        Ok(f)
                    }
                    Err(d) => {
                        self.scopes.truncate(scopes);
                        self.types.truncate(scopes);
                        self.secure_depth = secure;
                        let code = crate::locale::code_in(&format!("{}: {}", d.code, d.message))
                            .unwrap_or(&d.code)
                            .to_string();
                        if !catchable(&d.code) || !catchable(&code) {
                            return Err(d);
                        }
                        if let Some(trace) = self.trace.as_mut() {
                            trace.push(format!("line {}: caught {}", line, code));
                        }
                        // a sidecar refusal arrives wrapped (UOL-RPC-007 ... UOL-ABI-004:
                        // why); the program gets the inner code and its own words
                        let message = match d.message.find(&format!("{}: ", code)) {
                            Some(at) if code != d.code => d.message[at + code.len() + 2..].to_string(),
                            _ => d.message.clone(),
                        };
                        let err = Value::Map(vec![
                            ("code".to_string(), Value::Str(code)),
                            ("message".to_string(), Value::Str(message)),
                            ("line".to_string(), Value::Int(d.line as i64)),
                        ]);
                        self.push_scope();
                        self.declare(var, err);
                        let flow = self.exec_block(handler);
                        self.pop_scope();
                        flow
                    }
                }
            }
            Stmt::Secure(body, _) => {
                self.push_scope();
                self.secure_depth += 1;
                let flow = self.exec_block(body);
                self.secure_depth -= 1;
                self.pop_scope();
                flow
            }
            Stmt::Mode(_, _) | Stmt::Entropy { .. } | Stmt::Budget { .. } => Ok(Flow::Normal),
            Stmt::Model { name, url, .. } => {
                self.models.insert(name.clone(), url.clone());
                Ok(Flow::Normal)
            }
            Stmt::Node(n) => {
                self.allow.insert(n.name.clone(), n.allow.clone());
                let mut urls = n.urls.clone();
                urls.extend(n.fallback.iter().cloned());
                self.nodes.insert(
                    n.name.clone(),
                    Value::NodeRef { name: n.name.clone(), chain: n.chain.clone(), network: n.network.clone(), urls },
                );
                Ok(Flow::Normal)
            }
        }
    }

    fn eval(&mut self, e: &Expr) -> Result<Value> {
        self.nesting += 1;
        if self.nesting > MAX_NESTING {
            self.nesting -= 1;
            return Err(too_deep(format!("blocks and expressions nested more than {} deep", MAX_NESTING)));
        }
        let value = self.eval_inner(e);
        self.nesting -= 1;
        value
    }

    fn eval_inner(&mut self, e: &Expr) -> Result<Value> {
        match e {
            Expr::Int(v) => Ok(Value::Int(*v)),
            Expr::Float(v) => Ok(Value::Float(*v)),
            Expr::Str(s) => Ok(Value::Str(s.clone())),
            Expr::Bool(b) => Ok(Value::Bool(*b)),
            Expr::List(items) => {
                let mut out = Vec::with_capacity(items.len());
                for i in items {
                    out.push(self.eval(i)?);
                }
                Ok(Value::List(out))
            }
            Expr::Map(entries) => {
                let mut out = Vec::with_capacity(entries.len());
                for (k, v) in entries {
                    out.push((k.clone(), self.eval(v)?));
                }
                Ok(Value::Map(out))
            }
            Expr::Spawn { name, args, line } => self.spawn(name, args, *line, false),
            Expr::Var(name) => {
                if let Some(v) = self.lookup(name) {
                    return Ok(v);
                }
                if let Some(v) = self.nodes.get(name) {
                    return Ok(v.clone());
                }
                Err(Diagnostic::new("UOL-NAME-003", format!("unknown name {:?}", name), 1, 1))
            }
            Expr::Unary(op, inner) => {
                let v = self.eval(inner)?;
                match op {
                    UnOp::Neg => match v {
                        Value::Int(i) => i.checked_neg().map(Value::Int).ok_or_else(|| {
                            Diagnostic::new(
                                "UOL-RUN-015",
                                format!("integer overflow: -({}) does not fit in a 64-bit Int", i),
                                1,
                                1,
                            )
                        }),
                        Value::Float(f) => Ok(Value::Float(-f)),
                        other => Err(Diagnostic::new(
                            "UOL-RUN-003",
                            format!("cannot negate a {}", other.type_name()),
                            1,
                            1,
                        )),
                    },
                    UnOp::Not => Ok(Value::Bool(!v.truthy())),
                }
            }
            Expr::Binary(op, l, r) => {
                // short circuit
                if matches!(op, BinOp::And) {
                    let lv = self.eval(l)?;
                    if !lv.truthy() {
                        return Ok(Value::Bool(false));
                    }
                    let rv = self.eval(r)?;
                    return Ok(Value::Bool(rv.truthy()));
                }
                if matches!(op, BinOp::Or) {
                    let lv = self.eval(l)?;
                    if lv.truthy() {
                        return Ok(Value::Bool(true));
                    }
                    let rv = self.eval(r)?;
                    return Ok(Value::Bool(rv.truthy()));
                }
                let lv = self.eval(l)?;
                let rv = self.eval(r)?;
                binary(op, lv, rv)
            }
            Expr::Index(base, idx) => {
                let b = self.eval(base)?;
                let i = self.eval(idx)?;
                match (&b, &i) {
                    (Value::List(items), Value::Int(n)) => {
                        let n = *n;
                        if n < 0 || n as usize >= items.len() {
                            return Err(Diagnostic::new(
                                "UOL-RUN-004",
                                format!("index {} out of range for a list of {}", n, items.len()),
                                1,
                                1,
                            ));
                        }
                        Ok(items[n as usize].clone())
                    }
                    (Value::Map(_), Value::Str(k)) => Ok(b.get(k).cloned().unwrap_or(Value::Null)),
                    (Value::Str(s), Value::Int(n)) => s
                        .chars()
                        .nth(*n as usize)
                        .map(|c| Value::Str(c.to_string()))
                        .ok_or_else(|| Diagnostic::new("UOL-RUN-004", format!("index {} out of range", n), 1, 1)),
                    (b, i) => Err(Diagnostic::new(
                        "UOL-RUN-005",
                        format!("cannot index a {} with a {}", b.type_name(), i.type_name()),
                        1,
                        1,
                    )),
                }
            }
            Expr::Field(base, name) => {
                let b = self.eval(base)?;
                Ok(b.get(name).cloned().unwrap_or(Value::Null))
            }
            Expr::Call(callee, args) => match callee {
                Callee::Fn(name) => self.call_fn(name, args),
                Callee::Builtin(name) => self.call_builtin(name, args),
            },
        }
    }

    fn call_fn(&mut self, name: &str, args: &[Expr]) -> Result<Value> {
        if self.calls >= MAX_CALL_DEPTH {
            return Err(too_deep(format!(
                "{} is called more than {} calls deep",
                name, MAX_CALL_DEPTH
            )));
        }
        self.calls += 1;
        let value = self.call_fn_inner(name, args);
        self.calls -= 1;
        value
    }

    fn call_fn_inner(&mut self, name: &str, args: &[Expr]) -> Result<Value> {
        let def = match self.functions.get(name) {
            Some(d) => d.clone(),
            None => {
                return Err(Diagnostic::new("UOL-NAME-004", format!("call to unknown function {:?}", name), 1, 1))
            }
        };
        if def.params.len() != args.len() {
            return Err(Diagnostic::new(
                "UOL-ARITY-001",
                format!("{} takes {} argument(s), got {}", name, def.params.len(), args.len()),
                1,
                1,
            ));
        }
        let mut values = Vec::with_capacity(args.len());
        for a in args {
            values.push(self.eval(a)?);
        }
        self.invoke(name, &def, values)
    }

    /// Call a function with arguments that are already values.
    ///
    /// This is the same path `call_fn` takes, minus the evaluation: the
    /// bindings need it because their arguments arrive from another language
    /// rather than from an expression in this program. The checks are the same
    /// ones, so the codes are the same ones.
    pub fn call_values(&mut self, name: &str, values: Vec<Value>) -> Result<Value> {
        let def = match self.functions.get(name) {
            Some(d) => d.clone(),
            None => {
                return Err(Diagnostic::new("UOL-NAME-004", format!("call to unknown function {:?}", name), 1, 1))
            }
        };
        if def.params.len() != values.len() {
            return Err(Diagnostic::new(
                "UOL-ARITY-001",
                format!("{} takes {} argument(s), got {}", name, def.params.len(), values.len()),
                1,
                1,
            ));
        }
        self.invoke(name, &def, values)
    }

    /// Run a function's body on values already counted against its arity: each
    /// argument and the result are checked against their declared types
    /// (`UOL-TYPE-003`), as a `let` with a type is.
    fn invoke(&mut self, name: &str, def: &FnDef, values: Vec<Value>) -> Result<Value> {
        let mut bound = Vec::with_capacity(values.len());
        for (index, (value, ty)) in values.into_iter().zip(def.types.iter()).enumerate() {
            bound.push(match ty {
                Some(t) => conform(value, t).map_err(|got| {
                    mistyped(format!(
                        "argument {} of {} ({}) is declared {} and is given {}",
                        index + 1,
                        name,
                        def.params[index],
                        t,
                        a_type(&got)
                    ))
                })?,
                None => value,
            });
        }
        // A function sees the program's top level and its own names, never
        // its caller's: the caller's scopes are set aside for the call. Without
        // this, `fee` in a function meant the caller's `fee` when it had one,
        // and the program's otherwise.
        let caller_scopes = self.scopes.split_off(1.min(self.scopes.len()));
        let caller_types = self.types.split_off(1.min(self.types.len()));
        self.push_scope();
        for ((p, v), ty) in def.params.iter().zip(bound).zip(def.types.iter()) {
            self.declare(p, v);
            if let Some(t) = ty {
                self.types.last_mut().expect("a scope").insert(p.clone(), t.clone());
            }
        }
        // a secure-zone function is entered from a secure zone only, and its
        // body is one; a function that declares capabilities runs inside them
        if def.zone && self.secure_depth == 0 {
            self.scopes.truncate(1);
            self.types.truncate(1);
            self.scopes.extend(caller_scopes);
            self.types.extend(caller_types);
            return Err(Diagnostic::new(
                "UOL-CAP-005",
                format!("{} is @zone(secure), and this call is outside a secure zone", name),
                1,
                1,
            )
            .with_hint("call it inside secure { ... } or from another @zone(secure) function"));
        }
        let zone = usize::from(def.zone);
        self.secure_depth += zone;
        let framed = def.caps.is_some();
        if let Some(caps) = &def.caps {
            self.cap_frames.push((format!("fn {}", name), caps.clone()));
        }
        self.frames.push(name.to_string());
        let flow = self.exec_block(&def.body);
        self.frames.pop();
        if framed {
            self.cap_frames.pop();
        }
        self.secure_depth -= zone;
        // a refusal may leave scopes the body pushed: the function's own go
        self.scopes.truncate(1);
        self.types.truncate(1);
        self.scopes.extend(caller_scopes);
        self.types.extend(caller_types);
        let (value, returned) = match flow? {
            Flow::Return(v) => (v, true),
            _ => (Value::Null, false),
        };
        match &def.ret {
            Some(t) => conform(value, t).map_err(|got| {
                if returned {
                    mistyped(format!("{} is declared to return {} and returns {}", name, t, a_type(&got)))
                } else {
                    mistyped(format!("{} is declared to return {} and ends without a return", name, t))
                }
            }),
            None => Ok(value),
        }
    }

    /// The functions this program declares, in source order, with their
    /// parameter names and declared types.
    pub fn signatures(program: &Program) -> Vec<(String, Vec<(String, Option<String>)>, Option<String>)> {
        let mut out = Vec::new();
        for stmt in &program.body {
            if let Stmt::Fn { name, params, ret, .. } = stmt {
                out.push((name.clone(), params.clone(), ret.clone()));
            }
        }
        out
    }

    /// What a program may ask of a node: its own allowlist first, then the
    /// read-only table when the run asked for one.
    /// Charge a signature to its chain's budget: the value it moves to others
    /// and the most it can pay in fees. A chain with no budget is not charged.
    /// A signature whose amount cannot be read is refused on a budgeted chain,
    /// because a limit that cannot be checked is not a limit.
    fn charge_budget(&mut self, chain: &str, signed: &Value) -> Result<()> {
        let key = chain.to_lowercase();
        let Some(&(limit, spent)) = self.budgets.get(&key) else { return Ok(()) };
        let cost = spend_of(&key, signed).ok_or_else(|| {
            Diagnostic::new(
                "UOL-SPEND-003",
                format!("this signature on {} moves an amount UOL cannot read, and {} has a budget", chain, chain),
                1,
                1,
            )
            .with_hint("a budgeted chain signs transfers whose value is known: a transaction map, a PSBT or a sign request; bytes and typed data are refused there")
        })?;
        let total = spent.saturating_add(cost);
        if total > limit {
            return Err(Diagnostic::new(
                "UOL-SPEND-001",
                format!(
                    "this signature would bring what the run signs away on {} to {} (value and fee), over its budget of {}; nothing was returned or sent",
                    chain, total, limit
                ),
                1,
                1,
            )
            .with_hint("raise the program's budget if that is intended, or send less"));
        }
        self.budgets.insert(key, (limit, total));
        Ok(())
    }

    fn check_method(&self, node: &str, method: &str) -> Result<()> {
        if is_write_method(method) {
            self.need(Cap::NetWrite, &format!("raw_rpc {:?}, which writes,", method))?;
        }
        if let Some(Some(allowed)) = self.allow.get(node) {
            let star = allowed.iter().any(|m| m == "*");
            if !star && !allowed.iter().any(|m| m == method) {
                return Err(Diagnostic::new(
                    "UOL-RPC-020",
                    format!("{:?} is not in node {:?}'s allowlist", method, node),
                    1,
                    1,
                )
                .with_hint("add it to the declaration's `allow` clause, or `allow *` to permit every method"));
            }
        }
        if self.read_mode && is_write_method(method) {
            return Err(Diagnostic::new(
                "UOL-MODE-004",
                format!("{:?} changes state or handles keys on the node, and a read program never does", method),
                1,
                1,
            )
            .with_hint("declare mode sign for a program that writes, or use a method that only reads"));
        }
        if self.read_only && !is_read_method(method) {
            return Err(Diagnostic::new(
                "UOL-RPC-021",
                format!("{:?} is not a read, and this run is --read-only", method),
                1,
                1,
            )
            .with_hint("run without --read-only, or use a method on the read table"));
        }
        Ok(())
    }

    fn node_of(&self, e: &Expr, argname: &str) -> Result<(String, String, Vec<String>)> {
        let (name, chain, _network, urls) = self.node_full(e, argname)?;
        Ok((name, chain, urls))
    }

    /// A for loop over a stream: ask the sidecar for what is new, run the body
    /// for each item, and ask again only when those are used up, so a slow
    /// body slows the reading (the backpressure). The stream ends after its
    /// count of items, after its seconds, or at a break.
    fn run_stream(&mut self, var: &str, body: &[Stmt], spec: serde_json::Value) -> Result<Flow> {
        let started = std::time::Instant::now();
        let seconds = spec["seconds"].as_u64().unwrap_or(60) as f64;
        let count = spec["count"].as_u64().unwrap_or(10);
        let targets = spec["targets"].clone();
        let n = targets.as_array().map(|a| a.len()).unwrap_or(0);
        let mut cursors = json!(vec![serde_json::Value::Null; n]);
        let mut buffer: std::collections::VecDeque<serde_json::Value> = std::collections::VecDeque::new();
        let mut given = 0u64;
        let mut asked = false;
        while given < count {
            if buffer.is_empty() {
                let elapsed = started.elapsed().as_secs_f64();
                if asked && elapsed >= seconds {
                    break;
                }
                let wait = (seconds - elapsed).clamp(0.0, 30.0);
                let params = json!({"targets": targets, "cursors": cursors, "options": spec, "wait": wait,
                                    "most": count - given});
                let out = self.backend.call("stream.next", params)?;
                asked = true;
                cursors = out["cursors"].clone();
                if let Some(items) = out["items"].as_array() {
                    buffer.extend(items.iter().cloned());
                }
                continue;
            }
            let item = buffer.pop_front().expect("the buffer holds an item");
            given += 1;
            self.push_scope();
            self.declare(var, Value::from_json(&item));
            let flow = self.exec_block(body);
            self.pop_scope();
            match flow? {
                Flow::Break => break,
                Flow::Return(v) => return Ok(Flow::Return(v)),
                _ => {}
            }
        }
        Ok(Flow::Normal)
    }

    /// `{"beacon": node, "checkpoint": root[, "config": ...]}`, written in the
    /// call: run the light client and give the finalized execution block it
    /// verified (number, hash and state root).
    fn anchor_of(&mut self, opts: &Expr, who: &str) -> Result<serde_json::Value> {
        let entries = match opts {
            Expr::Map(entries) => entries.clone(),
            _ => {
                return Err(Diagnostic::new(
                    "UOL-LC-008",
                    format!("{}'s anchor is written in the call: {{\"beacon\": node, \"checkpoint\": root}}", who),
                    1,
                    1,
                ))
            }
        };
        let get = |k: &str| entries.iter().find(|(key, _)| key == k).map(|(_, e)| e.clone());
        let beacon = get("beacon")
            .ok_or_else(|| Diagnostic::new("UOL-LC-008", format!("{}'s anchor names its beacon node", who), 1, 1))?;
        let checkpoint = get("checkpoint")
            .ok_or_else(|| Diagnostic::new("UOL-LC-008", format!("{}'s anchor names its checkpoint", who), 1, 1))?;
        if entries.iter().any(|(k, _)| !matches!(k.as_str(), "beacon" | "checkpoint" | "config")) {
            return Err(Diagnostic::new(
                "UOL-LC-008",
                format!("{}'s anchor takes beacon, checkpoint and, on a devnet, config", who),
                1,
                1,
            ));
        }
        let config = match get("config") {
            Some(e) => Some(self.eval(&e)?.to_json()),
            None => None,
        };
        let light = self.light_client(&beacon, &checkpoint, config)?;
        let exec = &light["finalized"]["execution"];
        if exec.is_null() {
            return Err(Diagnostic::new(
                "UOL-LC-008",
                "the verified header is from before Capella and names no execution block",
                1,
                1,
            ));
        }
        Ok(json!({"block_number": exec["block_number"], "block_hash": exec["block_hash"], "state_root": exec["state_root"]}))
    }

    /// Run a consensus light client against a beacon node: the node's answers
    /// are fetched by the sidecar and every one of them is checked here.
    fn light_client(&mut self, node: &Expr, checkpoint: &Expr, config: Option<serde_json::Value>) -> Result<serde_json::Value> {
        const CODES: &[&str] = &["UOL-LC-001", "UOL-LC-002", "UOL-LC-003", "UOL-LC-004", "UOL-LC-005", "UOL-LC-006", "UOL-LC-007"];
        let lc = |e: String| match e.split_once(": ").and_then(|(c, m)| CODES.iter().find(|k| **k == c).map(|k| (*k, m))) {
            Some((code, msg)) => Diagnostic::new(code, msg.to_string(), 1, 1),
            None => Diagnostic::new("UOL-LC-001", e, 1, 1),
        };
        let (_name, chain, network, urls) = self.node_full(node, "light_client's node")?;
        let chain_l = chain.to_lowercase();
        if !chain_l.starts_with("beacon-") {
            return Err(Diagnostic::new(
                "UOL-LC-008",
                format!("light_client reads a beacon node, and this node is on {:?}", chain),
                1,
                1,
            ));
        }
        let root = self.str_arg(checkpoint, "the checkpoint")?;
        let raw = root.strip_prefix("0x").unwrap_or("");
        let trusted: [u8; 32] = match uol_signer::unhex(raw) {
            Ok(b) if b.len() == 32 && root.starts_with("0x") => b.as_slice().try_into().unwrap(),
            _ => {
                return Err(Diagnostic::new(
                    "UOL-LC-008",
                    "a checkpoint is a beacon block root: 0x and 64 hex digits",
                    1,
                    1,
                ))
            }
        };
        let cfg = match (chain_l.as_str(), config) {
            ("beacon-mainnet", None) => uol_signer::beacon::Config::mainnet(),
            ("beacon-mainnet", Some(_)) => {
                return Err(Diagnostic::new(
                    "UOL-LC-008",
                    "mainnet's configuration is built in and cannot be replaced",
                    1,
                    1,
                ))
            }
            (_, Some(c)) => uol_signer::beacon::Config::from_json(&c).map_err(lc)?,
            (_, None) => {
                return Err(Diagnostic::new(
                    "UOL-LC-008",
                    format!("{} brings its own configuration: light_client(node, root, {{\"config\": ...}})", chain),
                    1,
                    1,
                ))
            }
        };
        // a store an earlier run verified from the same root is carried on from,
        // so a root weeks old is not asked for again
        let path = light_client_state_path(&chain_l, &root.to_lowercase());
        let saved: Option<serde_json::Value> = if self.lc_fresh {
            None
        } else {
            path.as_ref()
                .and_then(|p| std::fs::read_to_string(p).ok())
                .and_then(|t| serde_json::from_str(&t).ok())
        };
        let mut params = json!({"chain": chain, "network": network, "urls": urls, "checkpoint": root.to_lowercase(),
                                "slots_per_period": cfg.slots_per_period()});
        if let Some(s) = &saved {
            let slot: u64 = s["finalized"]["beacon"]["slot"].as_str().and_then(|v| v.parse().ok()).unwrap_or(0);
            params["start_period"] = json!(slot / cfg.slots_per_period().max(1));
        }
        let data = self.backend.call("beacon.light_client", params)?;
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let slot = cfg.current_slot(now);
        let (mut out, store) = uol_signer::beacon::run_from(cfg, &trusted, &data, slot, saved.as_ref()).map_err(lc)?;
        if let Some(p) = &path {
            // a failure to save loses nothing but the next run's head start
            let _ = save_private(p, &store.to_string());
        }
        out["checkpoint"] = json!(root.to_lowercase());
        out["source"] = data["source"].clone();
        Ok(out)
    }

    fn node_full(&self, e: &Expr, argname: &str) -> Result<(String, String, String, Vec<String>)> {
        let v = match e {
            Expr::Var(name) => self
                .lookup(name)
                .or_else(|| self.nodes.get(name).cloned())
                .ok_or_else(|| Diagnostic::new("UOL-NODE-001", format!("unknown node {:?}", name), 1, 1))?,
            _ => return Err(Diagnostic::new("UOL-NODE-001", format!("{} must be a node name", argname), 1, 1)),
        };
        match v {
            Value::NodeRef { name, chain, network, urls } => Ok((name, chain, network, urls)),
            other => Err(Diagnostic::new(
                "UOL-NODE-001",
                format!("{} must be a node, got a {}", argname, other.type_name()),
                1,
                1,
            )),
        }
    }

    /// Endpoints of the first declared node for this chain. Signing a
    /// transaction needs a node to read the nonce, the chain id and the base
    /// fee from, so a program without one is told to declare it.
    fn urls_for_chain(&self, chain: &str) -> Result<Vec<String>> {
        let want = chain.to_lowercase();
        for value in self.nodes.values() {
            if let Value::NodeRef { chain: c, urls, .. } = value {
                if c.to_lowercase() == want {
                    return Ok(urls.clone());
                }
            }
        }
        Err(Diagnostic::new(
            "UOL-NODE-004",
            format!("signing a transaction on {:?} needs a declared node for that chain", chain),
            1,
            1,
        )
        .with_hint("declare one: node eth = rpc(\"http://127.0.0.1:8545\") chain \"eth\""))
    }

    fn int_arg(&mut self, e: &Expr, what: &str) -> Result<i64> {
        match self.eval(e)? {
            Value::Int(i) => Ok(i),
            other => Err(Diagnostic::new(
                "UOL-RUN-006",
                format!("{} must be an integer, got a {}", what, other.type_name()),
                1,
                1,
            )),
        }
    }

    fn str_arg(&mut self, e: &Expr, what: &str) -> Result<String> {
        let v = self.eval(e)?;
        match v {
            Value::Str(s) => Ok(s),
            other => Err(Diagnostic::new(
                "UOL-RUN-006",
                format!("{} must be a string, got a {}", what, other.type_name()),
                1,
                1,
            )),
        }
    }

    /// Refuse an effect that a function or agent now running did not declare:
    /// what the static check could not see, because a plan's step, a computed
    /// `raw_rpc` method or a computed `watch` argument decided it.
    fn need(&self, cap: Cap, what: &str) -> Result<()> {
        if let Some((who, caps)) = self.cap_frames.iter().rev().find(|(_, caps)| !caps.contains(&cap)) {
            return Err(Diagnostic::new(
                "UOL-CAP-004",
                format!(
                    "{} needs capability {}, and {} declares {}, so it was refused as it ran",
                    what,
                    cap.name(),
                    who,
                    crate::capability::listed(caps)
                ),
                1,
                1,
            )
            .with_hint("add it to the @capability(...) of the function or agent, or do not do this there"));
        }
        Ok(())
    }

    fn call_builtin(&mut self, name: &'static str, args: &[Expr]) -> Result<Value> {
        // while a plan acts, every builtin a step reaches is held to the
        // agent's mode, and none signs: the check before the plan ran read the
        // functions' text, and this is the same rule where the call happens
        if let Some(mode) = self.acting {
            if let Some((code, why)) = act_refusal(name, mode) {
                return Err(Diagnostic::new(code, format!("an act step {}", why), 1, 1));
            }
        }
        for cap in crate::capability::of_builtin(name) {
            self.need(*cap, &name.to_lowercase())?;
        }
        if self.proposing && name == "REMEMBER" {
            return Err(Diagnostic::new(
                "UOL-AGENT-020",
                "remember writes the agent's memory, and an agent that proposes a plan only reads".to_string(),
                1,
                1,
            )
            .with_hint("propose a step {\"action\": \"remember\", \"args\": [key, value]}: it is written when the program acts the plan"));
        }
        if self.proposing && matches!(name, "SEND" | "RECEIVE") {
            return Err(Diagnostic::new(
                "UOL-AGENT-020",
                format!("{} moves a message, and an agent that proposes a plan only reads", name.to_lowercase()),
                1,
                1,
            )
            .with_hint("propose a step {\"action\": \"send\", \"args\": [agent, value]}: it is sent when the program acts the plan"));
        }
        // `--read-only` is a closed boundary, not a filter on the obvious calls:
        // an allowlist of builtins, so a builtin added later is refused until
        // somebody decides it is a read. raw_rpc is the one exception, and it is
        // checked against the read table inside.
        // watch is a read when it is given an address, which it decides itself
        if self.read_only
            && !is_read_builtin(name)
            && !matches!(
                name,
                "RAW_RPC" | "WATCH" | "QUORUM" | "PSBT" | "TIP" | "REORG" | "HEALTH" | "INSPECT" | "BALANCE" | "HISTORY"
                    | "INCLUSION"
                    | "ACCOUNT_PROOF"
                    | "LIGHT_CLIENT"
                    | "MUSIG_KEY"
                    | "READ_CONTRACT"
                    | "EVENTS"
                    | "CALLDATA"
                    | "WAIT_TX"
                    | "VERIFY_ROTATION"
                    | "ZK_VERIFY"
                    | "KZG_VERIFY"
                    | "STREAM"
                    | "SIGN_REQUEST"
                    | "ATTACH_SIGNATURE"
                    | "TOKENS"
                    | "APPROVALS"
                    | "CHECKUP"
                    | "EXPOSURE"
                    | "SIGNATURES"
                    | "ASK"
            )
        {
            return Err(Diagnostic::new(
                "UOL-RPC-022",
                format!("{} is not a read, and this run is --read-only", name.to_lowercase()),
                1,
                1,
            )
            .with_hint("run without --read-only for a program that needs it"));
        }
        // A declared budget is charged with what a signature moves, read from
        // what the signer returns (the amount a sweep really sends included),
        // before the program sees the signed transaction.
        if matches!(name, "SIGN" | "SIGN_REQUEST") && !self.budgets.is_empty() && !self.charging {
            self.charging = true;
            self.signed_chain = None;
            let out = self.call_builtin(name, args);
            self.charging = false;
            let signed = out?;
            if let Some(chain) = self.signed_chain.take() {
                self.charge_budget(&chain, &signed)?;
            }
            return Ok(signed);
        }
        match name {
            "PLAN" => match &args[0] {
                Expr::Spawn { name: agent, args: agent_args, line } => {
                    if self.depth > 0 {
                        return Err(Diagnostic::new(
                            "UOL-AGENT-013",
                            "plan runs inside an agent or an act step, and only the program plans".to_string(),
                            *line,
                            1,
                        ));
                    }
                    self.spawn(agent, agent_args, *line, true)
                }
                _ => Err(Diagnostic::new(
                    "UOL-AGENT-014",
                    "plan's argument is not a spawn: plan runs an agent to hear what it proposes".to_string(),
                    1,
                    1,
                )),
            },
            "ACT" => {
                let plan = self.eval(&args[0])?;
                self.act(plan)
            }
            "SEND" => self.send(args),
            "RECEIVE" => self.receive(),
            "SCHEDULE" => self.schedule(args),
            "MNEMONIC" => {
                let words = if args.is_empty() { 12 } else { self.eval(&args[0])?.as_int()? };
                let source = match &self.entropy {
                    Some(e) => json!({"kind": e.kind, "arg": e.arg, "test_only": e.test_only}),
                    None => {
                        return Err(Diagnostic::new(
                            "UOL-ENTROPY-001",
                            "this program generates key material without declaring an entropy source".to_string(),
                            1,
                            1,
                        )
                        .with_hint("add: entropy hardware   (or seed_file(\"path\"), or @test-only entropy deterministic(\"seed\"))"))
                    }
                };
                let r = self.backend.call("crypto.mnemonic", json!({"words": words, "source": source}))?;
                Ok(Value::from_json(r.get("mnemonic").unwrap_or(&json!(""))))
            }
            "DERIVE" => {
                let mnemonic = self.str_arg(&args[0], "derive's mnemonic")?;
                let chain = self.str_arg(&args[1], "derive's chain")?;
                let mut params = json!({"mnemonic": mnemonic, "chain": chain});
                if args.len() == 3 {
                    params["path"] = json!(self.str_arg(&args[2], "derive's path")?);
                }
                Ok(Value::from_json(&self.backend.call("wallet.derive", params)?))
            }
            "SIGN" => {
                if let Value::KeyHandle { device, .. } = self.eval(&args[0])? {
                    return Err(Diagnostic::new(
                        "UOL-KEY-001",
                        format!("signing with a KeyHandle needs the device adapter for {:?}, which this build does not have", device),
                        1,
                        1,
                    )
                    .with_hint("documented refusal: the handle type exists so a program can be written for a device; no adapter is implemented"));
                }
                // several keys sign together (MuSig2): a list of mnemonics spends
                // the Taproot address of their public keys, with one signature
                if let Value::List(items) = self.eval(&args[0])? {
                    let mut phrases = Vec::new();
                    for item in items {
                        match item {
                            Value::Str(s) => phrases.push(s),
                            other => {
                                return Err(Diagnostic::new(
                                    "UOL-RUN-006",
                                    format!("sign's keys must be mnemonics, got a {}", other.type_name()),
                                    1,
                                    1,
                                ))
                            }
                        }
                    }
                    let chain = self.str_arg(&args[1], "sign's chain")?;
                self.signed_chain = Some(chain.clone());
                    let payload = self.eval(&args[2])?;
                    if !matches!(payload, Value::Map(_)) || payload.get("psbt").is_some() {
                        return Err(Diagnostic::new(
                            "UOL-MUSIG-003",
                            "several keys sign a transaction map ({\"to\": ..., \"amount\": ...}) together; bytes and PSBTs are signed by one key".to_string(),
                            1,
                            1,
                        ));
                    }
                    if let Some(Value::Str(to)) = payload.get("to") {
                        check_address(&chain, to, true)?;
                    }
                    check_known(&payload)?;
                    let urls = self.urls_for_chain(&chain)?;
                    let params = json!({"mnemonic": phrases, "chain": chain, "tx": payload.to_json(), "urls": urls});
                    return Ok(Value::from_json(&self.backend.call("tx.build", params)?));
                }
                let mnemonic = self.str_arg(&args[0], "sign's mnemonic")?;
                let chain = self.str_arg(&args[1], "sign's chain")?;
                self.signed_chain = Some(chain.clone());
                // A string payload signs bytes. A map payload is a transaction
                // description: the sidecar builds and signs it, and broadcast
                // can then send it.
                let payload = self.eval(&args[2])?;
                match payload {
                    Value::Map(_) if payload.get("typed_data").is_some() => {
                        // EIP-712 typed data: read, checked against the chain
                        // and the approval rules, then signed (uol_typed)
                        let typed = payload.get("typed_data").map(|t| t.to_json()).unwrap_or(json!(null));
                        let params = json!({"mnemonic": mnemonic, "chain": chain, "typed_data": typed, "opts": payload.to_json()});
                        Ok(Value::from_json(&self.backend.call("crypto.sign_typed", params)?))
                    }
                    Value::Map(_) if payload.get("request").is_some() => {
                        // an eth-sign-request (ERC-4527) is signed offline: the
                        // key signs what the request says, after it is checked,
                        // and no node is asked anything (this runs under --airgap)
                        // one UR, or the list of the parts of an animated QR code
                        let request = match payload.get("request").and_then(ur_text) {
                            Some(r) => r,
                            None => {
                                return Err(Diagnostic::new(
                                    "UOL-UR-001",
                                    "the request field given to sign must be the request's text (ur:...), or the list of its parts".to_string(),
                                    1,
                                    1,
                                ))
                            }
                        };
                        let params = json!({"mnemonic": mnemonic, "chain": chain, "request": request, "tx": payload.to_json()});
                        Ok(Value::from_json(&self.backend.call("airgap.sign", params)?))
                    }
                    Value::Map(_) if payload.get("psbt").is_some() => {
                        // A PSBT is signed offline: the key signs what the PSBT
                        // says it spends, and no node is asked anything, so this
                        // runs under --airgap.
                        let psbt = match payload.get("psbt") {
                            Some(Value::Str(p)) => p.clone(),
                            _ => {
                                return Err(Diagnostic::new(
                                    "UOL-PSBT-008",
                                    "the psbt field given to sign must be the PSBT's base64 text".to_string(),
                                    1,
                                    1,
                                ))
                            }
                        };
                        let params = json!({"mnemonic": mnemonic, "chain": chain, "psbt": psbt, "tx": payload.to_json()});
                        Ok(Value::from_json(&self.backend.call("psbt.sign", params)?))
                    }
                    Value::Map(_) => {
                        // the recipient is checked before any node is asked
                        if let Some(Value::Str(to)) = payload.get("to") {
                            check_address(&chain, to, true)?;
                        }
                        check_known(&payload)?;
                        let urls = self.urls_for_chain(&chain)?;
                        let params = json!({
                            "mnemonic": mnemonic,
                            "chain": chain,
                            "tx": payload.to_json(),
                            "urls": urls,
                        });
                        Ok(Value::from_json(&self.backend.call("tx.build", params)?))
                    }
                    Value::Str(payload_hex) => {
                        let mut params = json!({"mnemonic": mnemonic, "chain": chain, "payload_hex": payload_hex});
                        if args.len() == 4 {
                            params["path"] = json!(self.str_arg(&args[3], "sign's path")?);
                        }
                        Ok(Value::from_json(&self.backend.call("crypto.sign", params)?))
                    }
                    other => Err(Diagnostic::new(
                        "UOL-RUN-006",
                        format!("sign's payload must be hex or a transaction map, got a {}", other.type_name()),
                        1,
                        1,
                    )),
                }
            }
            "BROADCAST" => {
                let (node, node_chain, urls) = self.node_of(&args[0], "broadcast's node")?;
                let signed = self.eval(&args[1])?;
                if let Some(Value::Str(raw_tx)) = signed.get("raw_tx") {
                    let expect = match signed.get("chain_id") {
                        Some(Value::Int(id)) => Some(*id),
                        _ => None,
                    };
                    let expect_chain = if node_chain.to_lowercase().starts_with("btc") {
                        Some(signed.get("network").and_then(|v| match v {
                            Value::Str(s) => Some(s.clone()),
                            _ => None,
                        }))
                    } else {
                        None
                    };
                    let params = json!({
                        "urls": urls,
                        "raw_tx": raw_tx,
                        "chain": node_chain,
                        "expect_chain_id": expect,
                        "expect_chain": expect_chain.flatten(),
                    });
                    let out = self.backend.call("node.send_raw", params)?;
                    return Ok(Value::from_json(&out));
                }
                if signed.get("signature").is_none() {
                    return Err(Diagnostic::new(
                        "UOL-SEC-002",
                        "broadcast refuses a value that carries no local signature".to_string(),
                        1,
                        1,
                    ));
                }
                // Phase 1 signs locally and stops there: assembling and sending a
                // raw transaction is Phase 2 work. Saying so beats a stub that
                // pretends to have sent something.
                Ok(Value::Map(vec![
                    ("broadcast".to_string(), Value::Bool(false)),
                    ("node".to_string(), Value::Str(node)),
                    (
                        "reason".to_string(),
                        Value::Str(
                            "Phase 1 signs locally and does not assemble or transmit raw transactions; transmission is Phase 2".to_string(),
                        ),
                    ),
                ]))
            }
            "BALANCE" => {
                let (_node, chain, network, urls) = self.node_full(&args[0], "balance's node")?;
                let address = self.str_arg(&args[1], "balance's address")?;
                check_address(&chain, &address, false)?;
                let params = json!({"chain": chain, "address": address, "urls": urls, "network": network});
                Ok(Value::from_json(&self.backend.call("node.balance", params)?))
            }
            "RAW_RPC" => {
                // The escape hatch. It still names its chain, because its first
                // argument is a node and a node carries a chain: there is no way
                // to reach a node through this builtin without one.
                let (node, chain, network, urls) = self.node_full(&args[0], "raw_rpc's node")?;
                let method = self.str_arg(&args[1], "raw_rpc's method")?;
                // Both checks happen before any socket is opened, so a refused
                // program cannot be used to probe what a node serves.
                self.check_method(&node, &method)?;
                let mut call_params: Vec<serde_json::Value> = Vec::new();
                if args.len() > 2 {
                    match self.eval(&args[2])? {
                        Value::List(items) => {
                            for item in items {
                                call_params.push(item.to_json());
                            }
                        }
                        other => {
                            return Err(Diagnostic::new(
                                "UOL-RUN-011",
                                format!("raw_rpc's third argument must be a list of parameters, got a {}", other.type_name()),
                                1,
                                1,
                            ))
                        }
                    }
                }
                let params = json!({"chain": chain, "network": network, "urls": urls, "method": method, "params": call_params});
                Ok(Value::from_json(&self.backend.call("node.call", params)?))
            }
            "QUORUM" => {
                // Ask every endpoint of a node the same read, and believe the
                // majority: a lagging, forked or lying node is outvoted, and the
                // answer says who agreed. Reads only, and at least two endpoints,
                // because a quorum of one is a single node with a longer name.
                let (node, chain, network, urls) = self.node_full(&args[0], "quorum's node")?;
                let method = self.str_arg(&args[1], "quorum's method")?;
                if !is_read_method(&method) {
                    return Err(Diagnostic::new(
                        "UOL-RPC-023",
                        format!("quorum asks only reads, and {:?} is not on the read table", method),
                        1,
                        1,
                    )
                    .with_hint("a write goes through sign and broadcast; quorum is for reads"));
                }
                self.check_method(&node, &method)?;
                let endpoints = urls.len();
                if endpoints < 2 {
                    return Err(Diagnostic::new(
                        "UOL-RPC-024",
                        format!("node {:?} has {} endpoint(s); a quorum needs at least two", node, endpoints),
                        1,
                        1,
                    )
                    .with_hint("give the node a fallback list: rpc(\"...\") fallback [\"...\"]"));
                }
                let mut call_params: Vec<serde_json::Value> = Vec::new();
                if args.len() > 2 {
                    match self.eval(&args[2])? {
                        Value::List(items) => {
                            for item in items {
                                call_params.push(item.to_json());
                            }
                        }
                        other => {
                            return Err(Diagnostic::new(
                                "UOL-RUN-011",
                                format!("quorum's third argument must be a list of parameters, got a {}", other.type_name()),
                                1,
                                1,
                            ))
                        }
                    }
                }
                let params = json!({"chain": chain, "network": network, "urls": urls, "method": method, "params": call_params});
                Ok(Value::from_json(&self.backend.call("node.quorum", params)?))
            }
            "ACCOUNT_PROOF" => {
                // account_proof(node, address, slots?): EIP-1186, checked here
                // against the state root of a block whose hash is recomputed
                let (_node, chain, network, urls) = self.node_full(&args[0], "account_proof's node")?;
                let addr = self.str_arg(&args[1], "account_proof's address")?;
                if !matches!(address::validate(&chain, &addr, false), Ok(Some(ref c)) if c.family == "evm") {
                    check_address(&chain, &addr, false)?;
                    return Err(Diagnostic::new(
                        "UOL-PROOF-105",
                        format!("account_proof proves EVM state, and {} is not an EVM chain", chain),
                        1,
                        1,
                    )
                    .with_hint("a Bitcoin transaction is proven with inclusion(node, txid)"));
                }
                let mut slots: Vec<serde_json::Value> = Vec::new();
                if args.len() > 2 {
                    match self.eval(&args[2])? {
                        Value::List(items) => {
                            for item in items {
                                slots.push(item.to_json());
                            }
                        }
                        other => {
                            return Err(Diagnostic::new(
                                "UOL-RUN-014",
                                format!("account_proof's slots must be a list, got a {}", other.type_name()),
                                1,
                                1,
                            ))
                        }
                    }
                }
                let mut params = json!({"chain": chain, "network": network, "address": addr, "slots": slots, "urls": urls});
                if let Some(opts) = args.get(3) {
                    // account_proof(node, address, slots, {"beacon": node, "checkpoint": root}):
                    // proven at the block a consensus light client verified
                    params["anchor"] = self.anchor_of(opts, "account_proof")?;
                }
                Ok(Value::from_json(&self.backend.call("node.account_proof", params)?))
            }
            "LIGHT_CLIENT" => {
                // light_client(beacon, checkpoint[, {"config": ...}]): Ethereum's
                // consensus, checked in uol-signer from a block root the program trusts
                // light_client(beacon, checkpoint[, {"config": ..., "fresh": true}])
                let (config, fresh) = match args.get(2) {
                    Some(e) => {
                        let opts = self.eval(e)?.to_json();
                        let known = opts.as_object().map(|o| o.keys().all(|k| k == "config" || k == "fresh")).unwrap_or(false);
                        let fresh = opts.get("fresh");
                        if !known || fresh.map(|f| !f.is_boolean()).unwrap_or(false) {
                            return Err(Diagnostic::new(
                                "UOL-LC-008",
                                "light_client's third argument is {\"config\": ... (a devnet's), \"fresh\": true or false}",
                                1,
                                1,
                            ));
                        }
                        (opts.get("config").cloned(), fresh.and_then(|f| f.as_bool()).unwrap_or(false))
                    }
                    None => (None, false),
                };
                self.lc_fresh = fresh;
                let out = self.light_client(&args[0], &args[1], config);
                self.lc_fresh = false;
                let out = out?;
                Ok(Value::from_json(&out))
            }
            "INCLUSION" => {
                // inclusion(node, txid): SPV. The merkle proof, the work and the
                // header chain are checked here; the node is believed on nothing.
                let (_node, chain, network, urls) = self.node_full(&args[0], "inclusion's node")?;
                let txid = self.str_arg(&args[1], "inclusion's txid")?;
                let family = chain.split('-').next().unwrap_or("").to_lowercase();
                if crate::interp::is_evm_family(&family) {
                    // inclusion(node, txhash[, {"beacon": b, "checkpoint": root}]): the
                    // block's transactions and receipts rebuild its roots, here
                    let mut params = json!({"chain": chain, "network": network, "txid": txid, "urls": urls});
                    if let Some(opts) = args.get(2) {
                        params["anchor"] = self.anchor_of(opts, "inclusion")?;
                    }
                    return Ok(Value::from_json(&self.backend.call("node.inclusion_evm", params)?));
                }
                if family == "sol" {
                    // inclusion(node, signature): the signatures and the signed
                    // content are checked here; the slot and the outcome stay the
                    // endpoints' word, and the answer says so
                    if args.len() > 2 {
                        return Err(Diagnostic::new(
                            "UOL-SPV-014",
                            "a Solana inclusion takes no third argument: Solana has no light client to anchor it to"
                                .to_string(),
                            1,
                            1,
                        ));
                    }
                    let params = json!({"chain": chain, "network": network, "txid": txid, "urls": urls});
                    return Ok(Value::from_json(&self.backend.call("node.inclusion_sol", params)?));
                }
                if family != "btc" {
                    return Err(Diagnostic::new(
                        "UOL-SPV-006",
                        format!("inclusion proves Bitcoin, EVM and Solana transactions, and {} is none of them", chain),
                        1,
                        1,
                    )
                    .with_hint("Litecoin and Dogecoin headers follow other consensus rules, which UOL does not check yet"));
                }
                let mut params = json!({"chain": chain, "network": network, "txid": txid, "urls": urls});
                if let Some(opts) = args.get(2) {
                    // inclusion(node, txid, {"checkpoint": {"height": ..., "hash": ...}})
                    let opts = self.eval(opts)?.to_json();
                    let cp = opts.get("checkpoint").cloned();
                    let only = opts.as_object().map(|o| o.keys().all(|k| k == "checkpoint")).unwrap_or(false);
                    match cp {
                        Some(cp) if only => params["checkpoint"] = cp,
                        _ => {
                            return Err(Diagnostic::new(
                                "UOL-SPV-007",
                                "inclusion's third argument is {\"checkpoint\": {\"height\": ..., \"hash\": ...}}"
                                    .to_string(),
                                1,
                                1,
                            ))
                        }
                    }
                }
                Ok(Value::from_json(&self.backend.call("node.inclusion", params)?))
            }
            "ASK" => {
                // ask(model, prompt[, options]): a local model's answer, as text
                // the program reads; sema keeps it out of sign programs
                let model = match &args[0] {
                    Expr::Var(v) => v.clone(),
                    _ => String::new(),
                };
                let url = self.models.get(&model).cloned().ok_or_else(|| {
                    Diagnostic::new("UOL-MODEL-002", format!("no model named {:?} is declared", model), 1, 1)
                })?;
                let prompt = self.str_arg(&args[1], "ask's prompt")?;
                let opts = match args.get(2) {
                    Some(e) => match self.eval(e)? {
                        v @ Value::Map(_) => v.to_json(),
                        other => {
                            return Err(Diagnostic::new(
                                "UOL-RUN-006",
                                format!("ask's options must be a map, got a {}", other.type_name()),
                                1,
                                1,
                            ))
                        }
                    },
                    None => json!({}),
                };
                let params = json!({"model": model, "url": url, "prompt": prompt, "options": opts});
                Ok(Value::from_json(&self.backend.call("model.ask", params)?))
            }
            "TOKENS" | "APPROVALS" | "CHECKUP" => {
                // tokens(node, address[, options]): the tokens an address holds,
                // found from the node's own logs (EVM) or token accounts (Solana);
                // approvals(...): who may move them, still in force
                let what = match name {
                    "TOKENS" => "tokens",
                    "APPROVALS" => "approvals",
                    _ => "checkup",
                };
                let (_node, chain, network, urls) = self.node_full(&args[0], &format!("{}' node", what))?;
                let addr = self.str_arg(&args[1], &format!("{}' address", what))?;
                check_address(&chain, &addr, false)?;
                let opts = match args.get(2) {
                    Some(e) => match self.eval(e)? {
                        v @ Value::Map(_) => v.to_json(),
                        other => {
                            return Err(Diagnostic::new(
                                "UOL-RUN-006",
                                format!("{}' options must be a map, got a {}", what, other.type_name()),
                                1,
                                1,
                            ))
                        }
                    },
                    None => json!({}),
                };
                let params = json!({"chain": chain, "network": network, "urls": urls, "address": addr, "options": opts});
                Ok(Value::from_json(&self.backend.call(&format!("node.{}", what), params)?))
            }
            "SIGN_REQUEST" => {
                // sign_request(node, from, tx): online, with no key, the
                // eth-sign-request (ERC-4527) an offline signer reads as a QR code
                let (_node, chain, network, urls) = self.node_full(&args[0], "sign_request's node")?;
                self.signed_chain = Some(chain.clone());
                let from = self.str_arg(&args[1], "sign_request's from address")?;
                check_address(&chain, &from, true)?;
                let tx = self.eval(&args[2])?;
                if !matches!(tx, Value::Map(_)) {
                    return Err(Diagnostic::new(
                        "UOL-RUN-006",
                        format!("sign_request's transaction must be a map, got a {}", tx.type_name()),
                        1,
                        1,
                    ));
                }
                if let Some(Value::Str(to)) = tx.get("to") {
                    check_address(&chain, to, true)?;
                }
                check_known(&tx)?;
                let params = json!({"chain": chain, "network": network, "urls": urls, "from": from, "tx": tx.to_json()});
                Ok(Value::from_json(&self.backend.call("airgap.request", params)?))
            }
            "ATTACH_SIGNATURE" => {
                // attach_signature(request, signature): the signed transaction,
                // once the signature recovers to the request's own address
                let req_value = self.eval(&args[0])?;
                let request = match &req_value {
                    m @ Value::Map(_) => m.get("request").and_then(ur_text),
                    other => ur_text(other),
                };
                let Some(request) = request else {
                    return Err(Diagnostic::new(
                        "UOL-UR-001",
                        format!(
                            "attach_signature takes the request's text (ur:...), the list of its parts, or the map sign_request returned; got a {}",
                            req_value.type_name()
                        ),
                        1,
                        1,
                    ));
                };
                let sig_value = self.eval(&args[1])?;
                let Some(signature) = ur_text(&sig_value) else {
                    return Err(Diagnostic::new(
                        "UOL-UR-001",
                        format!("attach_signature's signature must be text (ur:...) or the list of its parts, got a {}", sig_value.type_name()),
                        1,
                        1,
                    ));
                };
                Ok(Value::from_json(&self.backend.call("airgap.attach", json!({"request": request, "signature": signature}))?))
            }
            "STREAM" => {
                // stream(node or [nodes], "blocks" | "events"[, options]): new
                // blocks or events as they arrive, read by a for loop. Nothing is
                // asked here; the loop asks, item by item.
                let targets = match &args[0] {
                    Expr::List(items) => items.iter().map(|e| self.node_full(e, "a stream's node")).collect::<Result<Vec<_>>>()?,
                    e => vec![self.node_full(e, "stream's node")?],
                };
                if targets.is_empty() || targets.len() > MAX_STREAM_NODES {
                    return Err(Diagnostic::new(
                        "UOL-STREAM-002",
                        format!("a stream reads 1 to {} nodes", MAX_STREAM_NODES),
                        1,
                        1,
                    ));
                }
                let kind = self.str_arg(&args[1], "stream's kind")?;
                if kind != "blocks" && kind != "events" {
                    return Err(Diagnostic::new(
                        "UOL-STREAM-002",
                        format!("a stream is of \"blocks\" or \"events\", not {:?}", kind),
                        1,
                        1,
                    ));
                }
                let opts = match args.get(2) {
                    Some(e) => match self.eval(e)? {
                        v @ Value::Map(_) => v.to_json(),
                        other => {
                            return Err(Diagnostic::new(
                                "UOL-RUN-006",
                                format!("stream's options must be a map, got a {}", other.type_name()),
                                1,
                                1,
                            ))
                        }
                    },
                    None => json!({}),
                };
                let bounded = |name: &str, default: i64, max: i64| -> Result<i64> {
                    match opts.get(name) {
                        None => Ok(default),
                        Some(v) => match v.as_i64() {
                            Some(n) if (0..=max).contains(&n) && (name != "count" || n >= 1) => Ok(n),
                            _ => Err(Diagnostic::new(
                                "UOL-STREAM-002",
                                format!("a stream's {:?} is a whole number from {} to {}", name, if name == "count" { 1 } else { 0 }, max),
                                1,
                                1,
                            )),
                        },
                    }
                };
                let count = bounded("count", 10, MAX_STREAM_COUNT)?;
                let seconds = bounded("seconds", 60, MAX_STREAM_SECONDS)?;
                let mut spec = opts.clone();
                spec["kind"] = json!(kind);
                spec["count"] = json!(count);
                spec["seconds"] = json!(seconds);
                spec["targets"] = json!(targets
                    .iter()
                    .map(|(_n, chain, network, urls)| json!({"chain": chain, "network": network, "urls": urls}))
                    .collect::<Vec<_>>());
                Ok(Value::Stream { spec })
            }
            "ROTATE" => {
                // rotate(old, new, chain[, opts]): the proof that both keys sign
                // "old to new", and the signed sweep of old to new. Nothing is sent.
                let old = self.str_arg(&args[0], "rotate's old mnemonic")?;
                let new = self.str_arg(&args[1], "rotate's new mnemonic")?;
                let chain = self.str_arg(&args[2], "rotate's chain")?;
                let opts = if args.len() == 4 {
                    match self.eval(&args[3])? {
                        v @ Value::Map(_) => v.to_json(),
                        other => {
                            return Err(Diagnostic::new(
                                "UOL-RUN-006",
                                format!("rotate's options must be a map, got a {}", other.type_name()),
                                1,
                                1,
                            ))
                        }
                    }
                } else {
                    json!({})
                };
                let urls = self.urls_for_chain(&chain)?;
                let params = json!({"old": old, "new": new, "chain": chain, "opts": opts, "urls": urls});
                Ok(Value::from_json(&self.backend.call("wallet.rotate", params)?))
            }
            "VERIFY_ROTATION" => {
                // verify_rotation(proof): offline, public data only
                let proof = self.eval(&args[0])?;
                if !matches!(proof, Value::Map(_)) {
                    return Err(Diagnostic::new(
                        "UOL-ROTATE-002",
                        format!("verify_rotation takes the proof map rotate returned, got a {}", proof.type_name()),
                        1,
                        1,
                    ));
                }
                Ok(Value::from_json(&self.backend.call("wallet.verify_rotation", json!({"proof": proof.to_json()}))?))
            }
            "ZK_VERIFY" => {
                // zk_verify(vk, proof, public): a Groth16 proof on BN254, in the
                // format snarkjs writes, checked offline with a pairing computed here
                let vk = self.eval(&args[0])?;
                let proof = self.eval(&args[1])?;
                let public = self.eval(&args[2])?;
                if !matches!(vk, Value::Map(_)) || !matches!(proof, Value::Map(_)) || !matches!(public, Value::List(_)) {
                    return Err(Diagnostic::new(
                        "UOL-ZK-001",
                        format!(
                            "zk_verify takes a verification key (a map), a proof (a map) and the public inputs (a list), got a {}, a {} and a {}",
                            vk.type_name(),
                            proof.type_name(),
                            public.type_name()
                        ),
                        1,
                        1,
                    )
                    .with_hint("public inputs are decimal strings, as snarkjs writes them: they are larger than an Int"));
                }
                let (vk, proof, public) = (vk.to_json(), proof.to_json(), public.to_json());
                // BLS12-381 is verified here, in uol-signer; BN254 in the sidecar;
                // any other curve is refused before either is asked
                let curve = vk.get("curve").and_then(|c| c.as_str()).map(|c| c.trim().to_lowercase());
                match curve.as_deref() {
                    Some(c) if crate::zk::BLS_NAMES.contains(&c) => {
                        Ok(Value::from_json(&crate::zk::groth16_verify(&vk, &proof, &public).map_err(zk_refusal)?))
                    }
                    None => {
                        let params = json!({"vk": vk, "proof": proof, "public": public});
                        Ok(Value::from_json(&self.backend.call("zk.verify_groth16", params)?))
                    }
                    Some(c) if crate::zk::BN_NAMES.contains(&c) => {
                        let params = json!({"vk": vk, "proof": proof, "public": public});
                        Ok(Value::from_json(&self.backend.call("zk.verify_groth16", params)?))
                    }
                    Some(c) => Err(Diagnostic::new(
                        "UOL-ZK-003",
                        format!("the verification key is on {:?}; BN254 (bn128) and BLS12-381 (bls12381) are verified", c),
                        1,
                        1,
                    )),
                }
            }
            "KZG_VERIFY" => {
                // kzg_verify(setup, commitment, z, y, proof[, versioned_hash]):
                // EIP-4844's point evaluation, under the trusted setup the program
                // declares (specification 1.1, section 12), verified in uol-signer
                let setup = self.eval(&args[0])?;
                if !matches!(setup, Value::Map(_)) {
                    return Err(Diagnostic::new(
                        "UOL-ZK-005",
                        format!("kzg_verify's first argument is the trusted setup it rests on, a map; got a {}", setup.type_name()),
                        1,
                        1,
                    )
                    .with_hint("declare it like a verifying key: let setup = {\"protocol\": \"kzg\", \"tau_g2\": \"0x...\"}"));
                }
                let mut text = Vec::with_capacity(5);
                for (arg, what) in args[1..].iter().zip(["commitment", "z", "y", "proof", "versioned hash"]) {
                    match self.eval(arg)? {
                        Value::Str(s) => text.push(s),
                        other => {
                            return Err(Diagnostic::new(
                                "UOL-ZK-001",
                                format!("kzg_verify's {} is a 0x hex string, got a {}", what, other.type_name()),
                                1,
                                1,
                            ))
                        }
                    }
                }
                let out = crate::zk::kzg_verify(
                    &setup.to_json(),
                    &text[0],
                    &text[1],
                    &text[2],
                    &text[3],
                    text.get(4).map(|s| s.as_str()),
                )
                .map_err(zk_refusal)?;
                Ok(Value::from_json(&out))
            }
            "PQ_KEY" => {
                // pq_key(phrase[, passphrase]): a vault's post-quantum public key
                // (ML-KEM-768 + secp256k1), derived from its phrase in uol-signer
                let phrase = self.str_arg(&args[0], "pq_key's phrase")?;
                let mut params = json!({"phrase": phrase});
                if args.len() == 2 {
                    params["passphrase"] = json!(self.str_arg(&args[1], "pq_key's passphrase")?);
                }
                Ok(Value::from_json(&self.backend.call("pqbox.key", params)?))
            }
            "PQ_SEAL" => {
                // pq_seal(public, text): text (a phrase, a share) sealed to a vault's key
                let public = self.str_arg(&args[0], "pq_seal's vault key")?;
                let text = self.str_arg(&args[1], "pq_seal's text")?;
                Ok(Value::from_json(&self.backend.call("pqbox.seal", json!({"public": public, "text": text}))?))
            }
            "PQ_OPEN" => {
                // pq_open(phrase, box[, passphrase]): the text, opened with the vault's phrase
                let phrase = self.str_arg(&args[0], "pq_open's phrase")?;
                let sealed = self.str_arg(&args[1], "pq_open's box")?;
                let mut params = json!({"phrase": phrase, "box": sealed});
                if args.len() == 3 {
                    params["passphrase"] = json!(self.str_arg(&args[2], "pq_open's passphrase")?);
                }
                Ok(Value::from_json(&self.backend.call("pqbox.open", params)?))
            }
            "SHAMIR_SPLIT" => {
                // shamir_split(phrase, threshold, count[, passphrase]): SLIP-39
                // shares of a BIP-39 phrase, made by uol-signer
                let phrase = self.str_arg(&args[0], "shamir_split's phrase")?;
                let threshold = self.int_arg(&args[1], "shamir_split's threshold")?;
                let count = self.int_arg(&args[2], "shamir_split's count")?;
                let mut params = json!({"phrase": phrase, "threshold": threshold, "count": count});
                if args.len() == 4 {
                    params["passphrase"] = json!(self.str_arg(&args[3], "shamir_split's passphrase")?);
                }
                Ok(Value::from_json(&self.backend.call("shamir.split", params)?))
            }
            "GUARDIANS" => {
                // guardians(phrase, plan[, passphrase]): social recovery, the
                // phrase split among groups of guardians (SLIP-39 groups)
                let phrase = self.str_arg(&args[0], "guardians' phrase")?;
                let plan = match self.eval(&args[1])? {
                    v @ Value::Map(_) => v.to_json(),
                    other => {
                        return Err(Diagnostic::new(
                            "UOL-SHARE-004",
                            format!("guardians' plan is a map ({{\"need\": k, \"groups\": [...]}}), got a {}", other.type_name()),
                            1,
                            1,
                        ))
                    }
                };
                let mut params = json!({"phrase": phrase, "plan": plan});
                if args.len() == 3 {
                    params["passphrase"] = json!(self.str_arg(&args[2], "guardians' passphrase")?);
                }
                Ok(Value::from_json(&self.backend.call("shamir.guardians", params)?))
            }
            "SHAMIR_COMBINE" => {
                let shares = match self.eval(&args[0])? {
                    Value::List(items) => items
                        .into_iter()
                        .map(|v| match v {
                            Value::Str(s) => Ok(s),
                            other => Err(Diagnostic::new(
                                "UOL-RUN-006",
                                format!("shamir_combine's shares must be strings, got a {}", other.type_name()),
                                1,
                                1,
                            )),
                        })
                        .collect::<Result<Vec<_>>>()?,
                    other => {
                        return Err(Diagnostic::new(
                            "UOL-RUN-006",
                            format!("shamir_combine takes a list of shares, got a {}", other.type_name()),
                            1,
                            1,
                        ))
                    }
                };
                let mut params = json!({"shares": shares});
                if args.len() == 2 {
                    params["passphrase"] = json!(self.str_arg(&args[1], "shamir_combine's passphrase")?);
                }
                Ok(Value::from_json(&self.backend.call("shamir.combine", params)?))
            }
            "MUSIG_KEY" => {
                // musig_key(chain, [public keys]): the Taproot address that the
                // signers hold together (MuSig2, BIP-327). Public keys only, no
                // node, so it runs in every mode.
                let chain = self.str_arg(&args[0], "musig_key's chain")?;
                let keys = match self.eval(&args[1])? {
                    Value::List(items) => items
                        .into_iter()
                        .map(|v| match v {
                            Value::Str(s) => Ok(s),
                            other => Err(Diagnostic::new(
                                "UOL-RUN-006",
                                format!("musig_key's public keys must be hex strings, got a {}", other.type_name()),
                                1,
                                1,
                            )),
                        })
                        .collect::<Result<Vec<_>>>()?,
                    other => {
                        return Err(Diagnostic::new(
                            "UOL-RUN-006",
                            format!("musig_key's second argument must be a list of public keys, got a {}", other.type_name()),
                            1,
                            1,
                        ))
                    }
                };
                let params = json!({"chain": chain, "pubkeys": keys});
                Ok(Value::from_json(&self.backend.call("musig.key", params)?))
            }
            "READ_CONTRACT" | "EVENTS" => {
                // read_contract(node, address, signature[, args]): eth_call on the
                // user's node; events(node, address, event, from, to): eth_getLogs.
                // The ABI is the signature the program gives; encoding and
                // decoding happen locally, so no explorer is asked anything.
                let what = if name == "EVENTS" { "events" } else { "read_contract" };
                let (_node, chain, network, urls) = self.node_full(&args[0], &format!("{}'s node", what))?;
                let addr = self.str_arg(&args[1], &format!("{}'s address", what))?;
                if !matches!(address::validate(&chain, &addr, false), Ok(Some(ref c)) if c.family == "evm") {
                    check_address(&chain, &addr, false)?;
                    return Err(Diagnostic::new(
                        "UOL-ABI-005",
                        format!("{} reads EVM contracts, and {} is not an EVM chain", what, chain),
                        1,
                        1,
                    ));
                }
                let signature = self.str_arg(&args[2], &format!("{}'s signature", what))?;
                let mut params = json!({"chain": chain, "network": network, "address": addr, "urls": urls,
                                        "signature": signature});
                if name == "EVENTS" {
                    params["from"] = self.eval(&args[3])?.to_json();
                    params["to"] = self.eval(&args[4])?.to_json();
                    Ok(Value::from_json(&self.backend.call("abi.events", params)?))
                } else {
                    params["args"] = match args.get(3) {
                        Some(a) => self.eval(a)?.to_json(),
                        None => json!([]),
                    };
                    Ok(Value::from_json(&self.backend.call("abi.read", params)?))
                }
            }
            "CALLDATA" => {
                // calldata(signature[, args]): the data of a transaction that calls
                // a contract, for sign's map; encoded locally, nothing is asked
                let signature = self.str_arg(&args[0], "calldata's signature")?;
                let values = match args.get(1) {
                    Some(a) => self.eval(a)?.to_json(),
                    None => json!([]),
                };
                let out = self.backend.call("abi.calldata", json!({"signature": signature, "args": values}))?;
                Ok(Value::from_json(&out["data"]))
            }
            "PATCH" => {
                // patch(source): the repairs a program can be offered, checked
                // again; it writes nothing and runs nothing
                // patch(file or source): a path to a .uol file is read from this
                // machine, since a program held in a string is itself held to the
                // egress rule; anything else is the source itself
                let given = self.str_arg(&args[0], "patch's program")?;
                let source = if given.ends_with(".uol") && !given.contains('\n') {
                    let meta = std::fs::metadata(&given).map_err(|e| {
                        Diagnostic::new("UOL-PATCH-001", format!("{} could not be read: {}", given, e), 1, 1)
                    })?;
                    if meta.len() > 1024 * 1024 {
                        return Err(Diagnostic::new(
                            "UOL-PATCH-001",
                            format!("{} is larger than 1 MiB, which is not a program UOL patches", given),
                            1,
                            1,
                        ));
                    }
                    std::fs::read_to_string(&given).map_err(|e| {
                        Diagnostic::new("UOL-PATCH-001", format!("{} could not be read: {}", given, e), 1, 1)
                    })?
                } else {
                    given
                };
                Ok(Value::from_json(&crate::patch::propose(&source)))
            }
            "SIGNATURES" => {
                // signatures(node, [txhashes]): what an account's own ECDSA
                // signatures give away (a reused nonce, no chain id, a high s)
                let (_node, chain, network, urls) = self.node_full(&args[0], "signatures' node")?;
                if !is_evm_family(chain.split('-').next().unwrap_or("")) {
                    return Err(Diagnostic::new(
                        "UOL-SCAM-011",
                        format!("signatures reads EVM transactions, and {} is not an EVM chain", chain),
                        1,
                        1,
                    ));
                }
                let txids: Vec<String> = match self.eval(&args[1])? {
                    Value::List(items) => items
                        .into_iter()
                        .map(|v| match v {
                            Value::Str(s) => Ok(s),
                            other => Err(Diagnostic::new(
                                "UOL-RUN-013",
                                format!("signatures' transactions must be hashes, got a {}", other.type_name()),
                                1,
                                1,
                            )),
                        })
                        .collect::<Result<_>>()?,
                    other => {
                        return Err(Diagnostic::new(
                            "UOL-RUN-013",
                            format!("signatures' second argument must be a list of transaction hashes, got a {}", other.type_name()),
                            1,
                            1,
                        ))
                    }
                };
                let params = json!({"chain": chain, "network": network, "urls": urls, "txids": txids});
                Ok(Value::from_json(&self.backend.call("node.signatures", params)?))
            }
            "EXPOSURE" => {
                // exposure(node, [addresses]): whose public key is already public.
                // Taproot and Solana addresses carry the key; an EVM account shows
                // it once it signs on chain; a hashed Bitcoin address shows it once
                // it spends, which a node without an address index cannot tell.
                let (_node, chain, network, urls) = self.node_full(&args[0], "exposure's node")?;
                let list = match self.eval(&args[1])? {
                    Value::List(items) => items,
                    other => {
                        return Err(Diagnostic::new(
                            "UOL-RUN-013",
                            format!("exposure's second argument must be a list of addresses, got a {}", other.type_name()),
                            1,
                            1,
                        ))
                    }
                };
                let mut checked = Vec::new();
                for item in list {
                    let addr = match item {
                        Value::Str(s) => s,
                        other => {
                            return Err(Diagnostic::new(
                                "UOL-RUN-013",
                                format!("exposure's addresses must be strings, got a {}", other.type_name()),
                                1,
                                1,
                            ))
                        }
                    };
                    let kind = address::validate(&chain, &addr, false)
                        .map_err(|r| Diagnostic::new(r.code, r.message, 1, 1))?
                        .map(|c| (c.family, c.kind))
                        .ok_or_else(|| {
                            Diagnostic::new("UOL-PQ-005", format!("exposure does not know the addresses of {}", chain), 1, 1)
                        })?;
                    checked.push((addr, kind));
                }
                let evm: Vec<String> = checked.iter().filter(|(_, k)| k.0 == "evm").map(|(a, _)| a.clone()).collect();
                let accounts = if evm.is_empty() {
                    serde_json::Value::Null
                } else {
                    self.backend.call(
                        "node.exposure",
                        json!({"chain": chain, "network": network, "urls": urls, "addresses": evm}),
                    )?
                };
                let (mut exposed, mut hidden, mut unknown) = (0i64, 0i64, 0i64);
                let mut rows = Vec::new();
                for (addr, (family, kind)) in checked {
                    let (status, why): (&str, String) = match (family, kind) {
                        ("sol", _) => ("exposed", "a Solana address is its public key".to_string()),
                        (_, "p2tr") => ("exposed", "a Taproot address carries its public key".to_string()),
                        ("evm", _) => {
                            let a = &accounts[addr.as_str()];
                            let nonce = a["nonce"].as_i64().unwrap_or(0);
                            match a["code"].as_str().unwrap_or("account") {
                                "contract" => ("no_key", "a contract has no private key".to_string()),
                                "delegated" => ("exposed", "it signed an EIP-7702 delegation, which shows its key".to_string()),
                                _ if nonce > 0 => ("exposed", format!("it has sent {} transaction(s), each signed with its key", nonce)),
                                _ => ("not_seen", "it has sent nothing; a signature given off the chain is not visible here".to_string()),
                            }
                        }
                        (_, "p2pkh") | (_, "p2wpkh") => (
                            "unknown",
                            "its key shows once it spends, and a node without an address index cannot tell whether it has".to_string(),
                        ),
                        _ => (
                            "unknown",
                            "a script address shows its keys once it spends, which this node cannot tell".to_string(),
                        ),
                    };
                    match status {
                        "exposed" => exposed += 1,
                        "not_seen" => hidden += 1,
                        "unknown" => unknown += 1,
                        _ => {}
                    }
                    rows.push(Value::Map(vec![
                        ("address".to_string(), Value::Str(addr)),
                        ("kind".to_string(), Value::Str(kind.to_string())),
                        ("status".to_string(), Value::Str(status.to_string())),
                        ("why".to_string(), Value::Str(why)),
                    ]));
                }
                Ok(Value::Map(vec![
                    ("chain".to_string(), Value::Str(chain)),
                    ("addresses".to_string(), Value::List(rows)),
                    ("exposed".to_string(), Value::Int(exposed)),
                    ("not_seen".to_string(), Value::Int(hidden)),
                    ("unknown".to_string(), Value::Int(unknown)),
                ]))
            }
            "INSPECT" => {
                // inspect(node, address): the code at an EVM address, read on the
                // user's node and analysed locally (no explorer, no list)
                let (_node, chain, network, urls) = self.node_full(&args[0], "inspect's node")?;
                let addr = self.str_arg(&args[1], "inspect's address")?;
                if !matches!(address::validate(&chain, &addr, false), Ok(Some(ref c)) if c.family == "evm") {
                    check_address(&chain, &addr, false)?;
                    return Err(Diagnostic::new(
                        "UOL-SCAM-002",
                        format!("inspect reads EVM contract code, and {} is not an EVM chain", chain),
                        1,
                        1,
                    ));
                }
                let params = json!({"chain": chain, "network": network, "address": addr, "urls": urls});
                Ok(Value::from_json(&self.backend.call("node.inspect", params)?))
            }
            "WAIT_TX" => {
                // wait_tx(node, hash[, confirmations[, seconds]]): ask the node
                // until the transaction is that deep, failed, or time is up.
                // A timeout is an answer (confirmed: false), not a refusal.
                let (_node, chain, network, urls) = self.node_full(&args[0], "wait_tx's node")?;
                let hash = self.str_arg(&args[1], "wait_tx's transaction hash")?;
                let confirmations = if args.len() > 2 { self.int_arg(&args[2], "wait_tx's confirmations")? } else { 1 };
                let seconds = if args.len() > 3 { self.int_arg(&args[3], "wait_tx's seconds")? } else { 60 };
                let params = json!({"chain": chain, "network": network, "urls": urls, "tx_hash": hash,
                                    "confirmations": confirmations, "seconds": seconds});
                Ok(Value::from_json(&self.backend.call("node.wait", params)?))
            }
            "REMEMBER" | "RECALL" => {
                // an agent's memory: a map kept on this machine under the
                // agent's name, read and written whole, only the user can read it
                let agent = self.agent_name.clone().ok_or_else(|| {
                    Diagnostic::new("UOL-AGENT-010", format!("{} runs only inside an agent", name.to_lowercase()), 1, 1)
                })?;
                let key = self.str_arg(&args[0], "the memory key")?;
                let path = agent_memory_path(&agent).ok_or_else(|| {
                    Diagnostic::new("UOL-AGENT-012", "there is no state directory to keep an agent's memory in".to_string(), 1, 1)
                        .with_hint("set UOL_STATE_DIR, XDG_STATE_HOME or HOME")
                })?;
                let mut memory = read_agent_memory(&path, &agent)?;
                if name == "RECALL" {
                    return Ok(memory.get(&key).map(Value::from_json).unwrap_or(Value::Null));
                }
                let value = self.eval(&args[1])?.to_json();
                if value.is_null() {
                    memory.remove(&key);
                } else {
                    memory.insert(key, value);
                }
                let text = json!({"version": 1, "agent": agent, "memory": memory}).to_string();
                if text.len() > AGENT_MEMORY_MAX {
                    return Err(Diagnostic::new(
                        "UOL-AGENT-012",
                        format!("agent {:?} would keep {} bytes, and an agent keeps at most {}", agent, text.len(), AGENT_MEMORY_MAX),
                        1,
                        1,
                    )
                    .with_hint("remember less, or forget a key with remember(key, null)"));
                }
                save_private(&path, &text).map_err(|e| {
                    Diagnostic::new("UOL-AGENT-012", format!("agent {:?}'s memory could not be written: {}", agent, e), 1, 1)
                })?;
                Ok(Value::Null)
            }
            "TIP" | "HEALTH" => {
                // tip(node): height, hash and the hashes just below, for reorg.
                // health(node): every endpoint asked on its own and classified.
                let (_node, chain, _network, urls) = self.node_full(&args[0], "the node")?;
                let method = if name == "TIP" { "node.tip" } else { "node.health" };
                Ok(Value::from_json(&self.backend.call(method, json!({"chain": chain, "urls": urls}))?))
            }
            "REORG" => {
                // reorg(node, earlier_tip): did the chain replace blocks since then?
                let (_node, chain, _network, urls) = self.node_full(&args[0], "reorg's node")?;
                let record = self.eval(&args[1])?;
                if !matches!(record, Value::Map(_)) || record.get("hashes").is_none() {
                    return Err(Diagnostic::new(
                        "UOL-REORG-002",
                        "reorg needs a record returned by tip(node)".to_string(),
                        1,
                        1,
                    )
                    .with_hint("let before = tip(btc) ... reorg(btc, before)"));
                }
                let params = json!({"chain": chain, "urls": urls, "record": record.to_json()});
                Ok(Value::from_json(&self.backend.call("node.reorg", params)?))
            }
            "PSBT" => {
                // psbt(node, from, tx): an unsigned PSBT built online, with no
                // key, for an offline machine to sign. It reads the sender's
                // UTXOs, so it is a read, and it runs in mode read.
                let (_node, chain, _network, urls) = self.node_full(&args[0], "psbt's node")?;
                let from = self.str_arg(&args[1], "psbt's sender")?;
                check_address(&chain, &from, false)?;
                let tx = self.eval(&args[2])?;
                if !matches!(tx, Value::Map(_)) {
                    return Err(Diagnostic::new(
                        "UOL-RUN-006",
                        format!("psbt's third argument must be a transaction map, got a {}", tx.type_name()),
                        1,
                        1,
                    ));
                }
                if let Some(Value::Str(to)) = tx.get("to") {
                    check_address(&chain, to, true)?;
                }
                check_known(&tx)?;
                let params = json!({"chain": chain, "from": from, "tx": tx.to_json(), "urls": urls});
                Ok(Value::from_json(&self.backend.call("psbt.create", params)?))
            }
            "HISTORY" => {
                // a local index read, not a node call: the node is named so the
                // chain is named, and the index must agree with it
                let (_node, chain, network, urls) = self.node_full(&args[0], "history's node")?;
                let _ = (network, urls);
                let address = self.str_arg(&args[1], "history's address")?;
                check_address(&chain, &address, false)?;
                let mut params = json!({"chain": chain, "address": address});
                if args.len() > 2 {
                    match self.eval(&args[2])? {
                        Value::Int(n) => params["limit"] = json!(n),
                        other => {
                            return Err(Diagnostic::new(
                                "UOL-RUN-012",
                                format!("history's third argument must be a limit, got a {}", other.type_name()),
                                1,
                                1,
                            ))
                        }
                    }
                }
                Ok(Value::from_json(&self.backend.call("indexer.history", params)?))
            }
            "WATCH" => {
                // watch(address, nodes) is a read: no key, no secure block. A
                // mnemonic in the first place derives each chain's address and
                // is key material, so it is accepted only inside secure { }.
                let who = self.str_arg(&args[0], "watch's first argument")?;
                let by_address = !who.trim().contains(char::is_whitespace);
                if self.read_only && !by_address {
                    return Err(Diagnostic::new(
                        "UOL-RPC-022",
                        "watch with a mnemonic is not a read, and this run is --read-only".to_string(),
                        1,
                        1,
                    )
                    .with_hint("watch an address instead, or run without --read-only"));
                }
                if !by_address {
                    self.need(Cap::KeyDerive, "watch of a phrase, which derives its addresses,")?;
                }
                if !by_address && self.secure_depth == 0 {
                    return Err(Diagnostic::new(
                        "UOL-SEC-003",
                        "watch was given a mnemonic outside a secure { ... } block".to_string(),
                        1,
                        1,
                    )
                    .with_hint("watch an address in read mode, or move the mnemonic and the call into secure { ... }"));
                }
                let list = self.eval(&args[1])?;
                let nodes = match list {
                    Value::List(items) => items,
                    other => {
                        return Err(Diagnostic::new(
                            "UOL-RUN-007",
                            format!("watch's second argument must be a list of nodes, got a {}", other.type_name()),
                            1,
                            1,
                        ))
                    }
                };
                let mut targets = Vec::new();
                for n in nodes {
                    match n {
                        Value::NodeRef { chain, network, urls, .. } => {
                            targets.push(json!({"chain": chain, "network": network, "urls": urls}));
                        }
                        other => {
                            return Err(Diagnostic::new(
                                "UOL-NODE-001",
                                format!("watch takes nodes, found a {}", other.type_name()),
                                1,
                                1,
                            ))
                        }
                    }
                }
                let params = if by_address {
                    for t in &targets {
                        check_address(t["chain"].as_str().unwrap_or(""), who.trim(), false)?;
                    }
                    json!({"address": who.trim(), "targets": targets})
                } else {
                    json!({"mnemonic": who, "targets": targets})
                };
                let r = self.backend.call("node.watch", params)?;
                Ok(Value::from_json(r.get("balances").unwrap_or(&json!([]))))
            }
            "AUDIT" => {
                let curve = self.str_arg(&args[0], "audit's curve")?;
                Ok(Value::from_json(&self.backend.call("audit.curve", json!({"curve": curve}))?))
            }
            "ADDRESS" => {
                let v = self.eval(&args[0])?;
                match &v {
                    Value::Str(s) => Ok(Value::Str(s.clone())),
                    Value::Map(_) => Ok(v.get("address").cloned().unwrap_or(Value::Null)),
                    other => Err(Diagnostic::new(
                        "UOL-RUN-008",
                        format!("address() expects a string or a derived account, got a {}", other.type_name()),
                        1,
                        1,
                    )),
                }
            }
            "LOOKALIKE" => {
                // lookalike(address, known): pure, local, no node, any mode
                let addr = self.str_arg(&args[0], "lookalike's address")?;
                let known: Vec<String> = match self.eval(&args[1])? {
                    Value::List(items) => items
                        .into_iter()
                        .map(|v| match v {
                            Value::Str(s) => Ok(s),
                            other => Err(Diagnostic::new(
                                "UOL-RUN-013",
                                format!("lookalike's known addresses must be strings, got a {}", other.type_name()),
                                1,
                                1,
                            )),
                        })
                        .collect::<Result<_>>()?,
                    other => {
                        return Err(Diagnostic::new(
                            "UOL-RUN-013",
                            format!("lookalike's second argument must be a list of addresses, got a {}", other.type_name()),
                            1,
                            1,
                        ))
                    }
                };
                let (exact, matches) = address::lookalikes(&addr, &known);
                let list = matches
                    .into_iter()
                    .map(|m| {
                        Value::Map(vec![
                            ("known".to_string(), Value::Str(m.known)),
                            ("prefix".to_string(), Value::Int(m.prefix as i64)),
                            ("suffix".to_string(), Value::Int(m.suffix as i64)),
                            ("distance".to_string(), Value::Int(m.distance as i64)),
                        ])
                    })
                    .collect::<Vec<_>>();
                Ok(Value::Map(vec![
                    ("exact".to_string(), Value::Bool(exact)),
                    ("suspicious".to_string(), Value::Bool(!exact && !list.is_empty())),
                    ("matches".to_string(), Value::List(list)),
                ]))
            }
            "LEN" => {
                let v = self.eval(&args[0])?;
                let n = match &v {
                    Value::List(l) => l.len(),
                    Value::Str(s) => s.chars().count(),
                    Value::Map(m) => m.len(),
                    other => {
                        return Err(Diagnostic::new(
                            "UOL-RUN-009",
                            format!("len() does not apply to a {}", other.type_name()),
                            1,
                            1,
                        ))
                    }
                };
                Ok(Value::Int(n as i64))
            }
            "STR" => Ok(Value::Str(self.eval(&args[0])?.display())),
            "INT" => {
                let v = self.eval(&args[0])?;
                match v {
                    Value::Int(i) => Ok(Value::Int(i)),
                    Value::Float(f) => Ok(Value::Int(f as i64)),
                    Value::Str(s) => s
                        .trim()
                        .parse::<i64>()
                        .map(Value::Int)
                        .map_err(|_| Diagnostic::new("UOL-RUN-010", format!("{:?} is not an integer", s), 1, 1)),
                    other => Err(Diagnostic::new(
                        "UOL-RUN-010",
                        format!("cannot convert a {} to Int", other.type_name()),
                        1,
                        1,
                    )),
                }
            }
            "RANGE" => {
                let a = self.eval(&args[0])?.as_int()?;
                let (start, end) = if args.len() == 2 { (a, self.eval(&args[1])?.as_int()?) } else { (0, a) };
                // a range is a list in memory: range(0, 9223372036854775807)
                // asked for more than any machine holds and stopped the process
                let count = (end as i128 - start as i128).max(0);
                if count > MAX_RANGE as i128 {
                    return Err(Diagnostic::new(
                        "UOL-RUN-017",
                        format!("range({}, {}) has {} items, more than the {} a range may hold", start, end, count, MAX_RANGE),
                        1,
                        1,
                    )
                    .with_hint("count with while for a loop this long"));
                }
                Ok(Value::List((start..end).map(Value::Int).collect()))
            }
            "KEYS" => {
                let v = self.eval(&args[0])?;
                match v {
                    Value::Map(entries) => Ok(Value::List(entries.into_iter().map(|(k, _)| Value::Str(k)).collect())),
                    other => Err(Diagnostic::new(
                        "UOL-RUN-011",
                        format!("keys() expects a map, got a {}", other.type_name()),
                        1,
                        1,
                    )),
                }
            }
            "TYPE" => Ok(Value::Str(self.eval(&args[0])?.type_name().to_string())),
            "KEY_HANDLE" => {
                let device = self.str_arg(&args[0], "key_handle's device")?;
                let label = if args.len() > 1 { self.str_arg(&args[1], "key_handle's label")? } else { "default".to_string() };
                Ok(Value::KeyHandle { device, label })
            }
            "SOFTWARE_EXPORT" => Err(Diagnostic::new(
                "UOL-KEY-002",
                "a KeyHandle can never be exported into software: that is the point of the type".to_string(),
                1,
                1,
            )
            .with_hint("sign with the handle through its device adapter; this build has no adapters yet")),
            other => Err(Diagnostic::new("UOL-NAME-005", format!("unknown builtin {:?}", other), 1, 1)),
        }
    }
}

impl Value {
    fn as_int(&self) -> Result<i64> {
        match self {
            Value::Int(i) => Ok(*i),
            Value::Float(f) => Ok(*f as i64),
            other => Err(Diagnostic::new(
                "UOL-RUN-012",
                format!("expected an integer, got a {}", other.type_name()),
                1,
                1,
            )),
        }
    }
}

/// The numeric view of a value, for arithmetic that mixes ints and floats.
fn as_number(v: &Value) -> Option<f64> {
    match v {
        Value::Int(i) => Some(*i as f64),
        Value::Float(f) => Some(*f),
        _ => None,
    }
}

/// The refusal for an Int result that does not fit in 64 bits.
fn overflow(op: &BinOp, a: i64, b: i64) -> Diagnostic {
    Diagnostic::new(
        "UOL-RUN-015",
        format!("integer overflow: {} {:?} {} does not fit in a 64-bit Int", a, op, b),
        1,
        1,
    )
    .with_hint("an Int holds -9223372036854775808 to 9223372036854775807; a larger amount is written as a string of digits, as tx and budget take it")
}

/// Binary operators, with one deliberate rule for numbers (spec section 5):
/// arithmetic that mixes an int and a float widens to float, comparisons across
/// the two compare numerically, and `Int op Int` stays integer arithmetic, so
/// `7 / 2` is `3` and `7.0 / 2` is `3.5`.
fn binary(op: &BinOp, l: Value, r: Value) -> Result<Value> {
    use BinOp::*;
    // Integer with integer keeps integer semantics for every arithmetic operator.
    if let (Value::Int(a), Value::Int(b)) = (&l, &r) {
        match op {
            // An Int is 64 bits. A result that does not fit is refused, never
            // wrapped: an amount that wraps past the top comes back negative or
            // small, and a wallet language must not let a sum quietly shrink.
            Add => return a.checked_add(*b).map(Value::Int).ok_or_else(|| overflow(op, *a, *b)),
            Sub => return a.checked_sub(*b).map(Value::Int).ok_or_else(|| overflow(op, *a, *b)),
            Mul => return a.checked_mul(*b).map(Value::Int).ok_or_else(|| overflow(op, *a, *b)),
            Div => {
                if *b == 0 {
                    return Err(Diagnostic::new("UOL-RUN-013", "division by zero", 1, 1));
                }
                // the one quotient that does not fit: the smallest Int over -1
                return a.checked_div(*b).map(Value::Int).ok_or_else(|| overflow(op, *a, *b));
            }
            Mod => {
                if *b == 0 {
                    return Err(Diagnostic::new("UOL-RUN-013", "modulo by zero", 1, 1));
                }
                // the remainder always fits; the smallest Int modulo -1 is 0
                return Ok(Value::Int(a.wrapping_rem(*b)));
            }
            Lt => return Ok(Value::Bool(a < b)),
            Gt => return Ok(Value::Bool(a > b)),
            Le => return Ok(Value::Bool(a <= b)),
            Ge => return Ok(Value::Bool(a >= b)),
            Eq => return Ok(Value::Bool(a == b)),
            Ne => return Ok(Value::Bool(a != b)),
            And | Or => {}
        }
    }
    // Any other numeric pair widens to float.
    if let (Some(a), Some(b)) = (as_number(&l), as_number(&r)) {
        if !matches!(l, Value::Int(_)) || !matches!(r, Value::Int(_)) {
            match op {
                Add => return Ok(Value::Float(a + b)),
                Sub => return Ok(Value::Float(a - b)),
                Mul => return Ok(Value::Float(a * b)),
                Div => return Ok(Value::Float(a / b)),
                Mod => return Ok(Value::Float(a % b)),
                Lt => return Ok(Value::Bool(a < b)),
                Gt => return Ok(Value::Bool(a > b)),
                Le => return Ok(Value::Bool(a <= b)),
                Ge => return Ok(Value::Bool(a >= b)),
                Eq => return Ok(Value::Bool(a == b)),
                Ne => return Ok(Value::Bool(a != b)),
                And | Or => {}
            }
        }
    }
    match (op, &l, &r) {
        (Add, Value::Str(a), Value::Str(b)) => Ok(Value::Str(format!("{}{}", a, b))),
        (Add, Value::Str(a), other) => Ok(Value::Str(format!("{}{}", a, other.display()))),
        (Add, other, Value::Str(b)) => Ok(Value::Str(format!("{}{}", other.display(), b))),
        (Eq, a, b) => Ok(Value::Bool(a == b)),
        (Ne, a, b) => Ok(Value::Bool(a != b)),
        (Lt, Value::Str(a), Value::Str(b)) => Ok(Value::Bool(a < b)),
        (Gt, Value::Str(a), Value::Str(b)) => Ok(Value::Bool(a > b)),
        (Le, Value::Str(a), Value::Str(b)) => Ok(Value::Bool(a <= b)),
        (Ge, Value::Str(a), Value::Str(b)) => Ok(Value::Bool(a >= b)),
        (op, a, b) => Err(Diagnostic::new(
            "UOL-RUN-014",
            format!("operator {:?} does not apply to {} and {}", op, a.type_name(), b.type_name()),
            1,
            1,
        )),
    }
}

/// The builtins `--read-only` permits: the ones that touch nothing. Everything
/// else, including anything added later, is refused until someone decides it is a
/// read, because a closed boundary is one that does not need updating to stay
/// closed.
/// A stream's bounds: nodes read at once, items in all, and seconds in all.
const MAX_STREAM_NODES: usize = 16;
const MAX_STREAM_COUNT: i64 = 10_000;
const MAX_STREAM_SECONDS: i64 = 3_600;

/// One step of a plan, as `plan` checked it: the action it names and the
/// arguments it passes.
#[derive(Clone, Debug)]
struct PlanStep {
    action: String,
    args: Vec<Value>,
}

/// A plan this run proposed, kept where the program cannot reach it: what the
/// agent proposed, its digest, and whether it has been acted. `act` runs these
/// steps, never the ones in the value it is handed, so a plan changed after it
/// was proposed is refused rather than half-believed.
#[derive(Clone, Debug)]
struct StoredPlan {
    agent: String,
    mode: crate::sema::Mode,
    budget: usize,
    steps: Vec<PlanStep>,
    digest: String,
    acted: bool,
}

/// What an act step may call by itself: builtins that read a node, compute, or
/// keep the agent's memory. A builtin added later is not on it until somebody
/// decides that an agent may act it.
const ACT_BUILTINS: &[&str] = &[
    "LEN", "STR", "INT", "TYPE", "KEYS", "RANGE", "LOOKALIKE", "PATCH", "AUDIT", "BALANCE", "HISTORY", "TIP",
    "REORG", "HEALTH", "INSPECT", "INCLUSION", "ACCOUNT_PROOF", "LIGHT_CLIENT", "READ_CONTRACT", "EVENTS",
    "CALLDATA", "VERIFY_ROTATION", "ZK_VERIFY", "KZG_VERIFY", "TOKENS", "APPROVALS", "CHECKUP", "EXPOSURE", "SIGNATURES",
    "QUORUM", "RAW_RPC", "REMEMBER", "RECALL", "SEND", "RECEIVE",
];

/// What no act step does, in any mode: sign, broadcast, or touch key
/// material. Specification 1.1, section 9: a signature an agent proposes needs
/// a human confirmation outside the agent, and `act` is inside it.
const NEVER_ACTED: &[&str] = &[
    "SIGN", "SIGN_REQUEST", "ATTACH_SIGNATURE", "BROADCAST", "ROTATE", "PSBT", "MUSIG_KEY", "MNEMONIC", "DERIVE",
    "KEY_HANDLE", "SOFTWARE_EXPORT", "SHAMIR_SPLIT", "SHAMIR_COMBINE", "GUARDIANS", "PQ_KEY", "PQ_SEAL", "PQ_OPEN",
];

/// Why an act step may not call this builtin under this mode, with the code,
/// or `None` when it may.
fn act_refusal(name: &str, mode: crate::sema::Mode) -> Option<(&'static str, String)> {
    let lower = name.to_lowercase();
    if NEVER_ACTED.contains(&name) {
        return Some((
            "UOL-AGENT-017",
            format!("{} signs, broadcasts or handles key material, and nothing an agent acts does", lower),
        ));
    }
    if let Some(why) = mode.forbidden(name) {
        return Some(("UOL-AGENT-017", format!("{} is above the agent's mode {}: {}", lower, mode.name(), why)));
    }
    if !ACT_BUILTINS.contains(&name) {
        return Some(("UOL-AGENT-018", format!("{} is not an action act runs", lower)));
    }
    None
}

/// A plan's value, written so that two different values never write the same
/// text: every string carries its length, every list and map its size, and a
/// map keeps its order and any repeated key. The digest is over this.
fn canonical(v: &Value, out: &mut String) {
    use std::fmt::Write;
    match v {
        Value::Null => out.push('n'),
        Value::Int(i) => {
            let _ = write!(out, "i{};", i);
        }
        Value::Float(f) => {
            let _ = write!(out, "f{};", f.to_bits());
        }
        Value::Bool(b) => out.push(if *b { 'T' } else { 'F' }),
        Value::Str(s) => {
            let _ = write!(out, "s{}:{}", s.len(), s);
        }
        Value::List(items) => {
            let _ = write!(out, "l{}[", items.len());
            items.iter().for_each(|item| canonical(item, out));
            out.push(']');
        }
        Value::Map(entries) => {
            let _ = write!(out, "m{}{{", entries.len());
            for (k, item) in entries {
                let _ = write!(out, "s{}:{}", k.len(), k);
                canonical(item, out);
            }
            out.push('}');
        }
        Value::NodeRef { name, chain, network, urls } => {
            let _ = write!(out, "r{}:{}{}:{}{}:{}", name.len(), name, chain.len(), chain, network.len(), network);
            canonical(&Value::List(urls.iter().map(|u| Value::Str(u.clone())).collect()), out);
        }
        Value::KeyHandle { .. } => out.push('K'),
        Value::Stream { spec } => {
            let text = spec.to_string();
            let _ = write!(out, "S{}:{}", text.len(), text);
        }
    }
}

/// The SHA-256 of a plan's identity and steps, as the program sees them.
fn plan_digest(id: &Value, agent: &Value, mode: &Value, budget: &Value, steps: &Value) -> String {
    use sha2::{Digest, Sha256};
    let mut text = String::from("uol-plan-v1:");
    for part in [id, agent, mode, budget, steps] {
        canonical(part, &mut text);
    }
    Sha256::digest(text.as_bytes()).iter().map(|b| format!("{:02x}", b)).collect()
}

fn plan_steps_value(steps: &[PlanStep]) -> Value {
    Value::List(
        steps
            .iter()
            .map(|s| {
                Value::Map(vec![
                    ("action".to_string(), Value::Str(s.action.clone())),
                    ("args".to_string(), Value::List(s.args.clone())),
                ])
            })
            .collect(),
    )
}

/// A value a plan may carry to a step: data and nodes, never a key handle or
/// a stream, which have no form a person can read and approve.
fn plain(v: &Value) -> bool {
    match v {
        Value::KeyHandle { .. } | Value::Stream { .. } => false,
        Value::List(items) => items.iter().all(plain),
        Value::Map(entries) => entries.iter().all(|(_, v)| plain(v)),
        _ => true,
    }
}

/// The steps an agent returned, checked: a list of maps, each with a text
/// `action` and a list `args` (an empty list when it gives none), and nothing
/// else. The error says which step is wrong and how.
fn read_steps(value: &Value) -> std::result::Result<Vec<PlanStep>, String> {
    let items = match value {
        Value::List(items) => items,
        other => return Err(format!("the agent returned {} where a plan is a list of steps", a_type(other.type_name()))),
    };
    let mut steps = Vec::with_capacity(items.len());
    for (index, item) in items.iter().enumerate() {
        let n = index + 1;
        let entries = match item {
            Value::Map(entries) => entries,
            other => return Err(format!("step {} is {}, not a map with an action", n, a_type(other.type_name()))),
        };
        let mut action = None;
        let mut args = None;
        for (key, v) in entries {
            match (key.as_str(), v) {
                ("action", Value::Str(a)) if action.is_none() && !a.is_empty() => action = Some(a.clone()),
                ("args", Value::List(list)) if args.is_none() => args = Some(list.clone()),
                ("action", _) | ("args", _) => {
                    return Err(format!("step {} gives {:?} twice, or not as a name or a list", n, key))
                }
                (other, _) => return Err(format!("step {} has {:?}, and a step has only action and args", n, other)),
            }
        }
        let action = action.ok_or_else(|| format!("step {} names no action", n))?;
        let args = args.unwrap_or_default();
        if !args.iter().all(plain) {
            return Err(format!("step {} passes a key handle or a stream, which a plan does not carry", n));
        }
        steps.push(PlanStep { action, args });
    }
    Ok(steps)
}

/// A step's action, resolved: a builtin, or one of the program's functions.
enum Action {
    Builtin(&'static str),
    Function(String),
}

fn error_part(error: &Value, key: &str) -> Option<String> {
    match error.get(key) {
        Some(Value::Str(s)) => Some(s.clone()),
        _ => None,
    }
}

fn error_value(code: &str, message: String) -> Value {
    Value::Map(vec![
        ("code".to_string(), Value::Str(code.to_string())),
        ("message".to_string(), Value::Str(message)),
    ])
}

/// "step 3 did not run", "steps 2 to 3 did not run"
fn not_run(from: usize, total: usize) -> String {
    if from == total {
        format!("step {} did not run", from)
    } else {
        format!("steps {} to {} did not run", from, total)
    }
}

/// The names a plan's arguments are bound to while a step runs: no program can
/// write them, so no program text can reach or shadow them.
fn act_arg(index: usize) -> String {
    format!("#act{}", index)
}

impl<'a> Interp<'a> {
    /// `spawn name(args)`, and the first half of `plan(spawn name(args))`:
    /// run the agent's body once in its sandbox and report how it ended. When
    /// `proposing`, the body may read but not write the agent's memory, and what
    /// it returns is checked as a plan and kept.
    fn spawn(&mut self, name: &str, args: &[Expr], line: usize, proposing: bool) -> Result<Value> {
        if self.read_only {
            return Err(Diagnostic::new(
                "UOL-RPC-023",
                format!("spawn {:?} is not a read, and this run is --read-only", name),
                line,
                1,
            ));
        }
        if self.depth > 0 {
            return Err(Diagnostic::new("UOL-AGENT-003", format!("agent body spawns {:?}", name), line, 1)
                .with_hint("agents do not spawn agents"));
        }
        self.need(Cap::AgentSpawn, &format!("spawn {}", name))?;
        let def = self.agents.get(name).cloned().ok_or_else(|| {
            Diagnostic::new("UOL-AGENT-004", format!("spawn of unknown agent {:?}", name), line, 1)
        })?;
        if def.params.len() != args.len() {
            return Err(Diagnostic::new(
                "UOL-AGENT-005",
                format!("agent {:?} takes {} argument(s), got {}", name, def.params.len(), args.len()),
                line,
                1,
            ));
        }
        if proposing && def.mode == crate::sema::Mode::Sign {
            return Err(Diagnostic::new(
                "UOL-AGENT-021",
                format!("agent {:?} runs in mode sign, and an agent that plans reads or audits", name),
                line,
                1,
            )
            .with_hint("declare the agent mode read or mode audit: a signature stays outside agents (specification 1.1, section 9)"));
        }
        let phase = if proposing { "plan" } else { "spawn" };
        if let Some(budget) = self.agent_steps {
            if self.agent_steps_used >= budget {
                // The run's agent budget is spent. The agent does not run,
                // and it says so as a value with a code rather than
                // silently returning nothing: a caller can branch on it.
                let message = format!(
                    "the run's agent budget is spent ({} of {} steps used), so {:?} did not run",
                    self.agent_steps_used, budget, name
                );
                self.lifecycle.push(AgentRun {
                    name: name.to_string(),
                    phase,
                    action: None,
                    status: "skipped",
                    steps: 0,
                    code: Some("UOL-AGENT-009".to_string()),
                    message: Some(message.clone()),
                    output: Vec::new(),
                    value: String::new(),
                });
                let mut report = vec![
                    ("agent".to_string(), Value::Str(name.to_string())),
                    ("status".to_string(), Value::Str("skipped".to_string())),
                    ("steps".to_string(), Value::Int(0)),
                    ("output".to_string(), Value::Str(String::new())),
                    ("value".to_string(), Value::Null),
                    ("error".to_string(), error_value("UOL-AGENT-009", message)),
                ];
                if proposing {
                    report.push(("plan".to_string(), Value::Null));
                }
                return Ok(Value::Map(report));
            }
        }
        let mut bound = Vec::with_capacity(args.len());
        for a in args {
            bound.push(self.eval(a)?);
        }
        let (flow, used, captured) = self.turn(name, &def, bound, def.budget, proposing);
        // what the agent sent reaches its recipients when its run ends
        self.deliver();
        // A failure inside an agent is a value the caller can branch on,
        // not an error that takes the program down: the sandbox exists so
        // that a runaway or a broken agent is the agent's problem.
        let (mut status, value, mut error) = match flow {
            Ok(Flow::Return(v)) => ("finished", v, Value::Null),
            Ok(_) => ("finished", Value::Null, Value::Null),
            Err(d) => ("failed", Value::Null, error_value(d.code, self.scrub(&d.message))),
        };
        self.agent_steps_used += used;
        if !proposing {
            self.lifecycle.push(AgentRun {
                name: name.to_string(),
                phase,
                action: None,
                status,
                steps: used,
                code: error_part(&error, "code"),
                output: captured.clone(),
                value: value.display(),
                message: error_part(&error, "message"),
            });
            return Ok(Value::Map(vec![
                ("agent".to_string(), Value::Str(name.to_string())),
                ("status".to_string(), Value::Str(status.to_string())),
                ("steps".to_string(), Value::Int(used as i64)),
                ("output".to_string(), Value::Str(captured.join("\n"))),
                ("value".to_string(), value),
                ("error".to_string(), error),
            ]));
        }
        // A proposal: what the agent returned must be a list of steps. A
        // proposal that is not one fails like any agent, as a value.
        let mut steps = Vec::new();
        if status == "finished" {
            match read_steps(&value) {
                Ok(read) => {
                    steps = read;
                    status = "proposed";
                }
                Err(why) => {
                    status = "failed";
                    error = error_value("UOL-AGENT-018", self.scrub(&format!("agent {:?} proposed no plan: {}", name, why)));
                }
            }
        }
        let steps_value = plan_steps_value(&steps);
        let (id, digest) = if status == "proposed" {
            let id = Value::Int(self.plans.len() as i64 + 1);
            let digest = plan_digest(
                &id,
                &Value::Str(name.to_string()),
                &Value::Str(def.mode.name().to_string()),
                &Value::Int(def.budget as i64),
                &steps_value,
            );
            self.plans.push(StoredPlan {
                agent: name.to_string(),
                mode: def.mode,
                budget: def.budget,
                steps: steps.clone(),
                digest: digest.clone(),
                acted: false,
            });
            (id, Value::Str(digest))
        } else {
            (Value::Null, Value::Null)
        };
        self.lifecycle.push(AgentRun {
            name: name.to_string(),
            phase,
            action: None,
            status,
            steps: used,
            code: error_part(&error, "code"),
            message: error_part(&error, "message"),
            output: captured.clone(),
            value: steps_value.display(),
        });
        Ok(Value::Map(vec![
            ("plan".to_string(), id),
            ("agent".to_string(), Value::Str(name.to_string())),
            ("mode".to_string(), Value::Str(def.mode.name().to_string())),
            ("budget".to_string(), Value::Int(def.budget as i64)),
            ("status".to_string(), Value::Str(status.to_string())),
            ("steps".to_string(), steps_value),
            ("digest".to_string(), digest),
            ("proposal_steps".to_string(), Value::Int(used as i64)),
            ("output".to_string(), Value::Str(captured.join("\n"))),
            ("error".to_string(), error),
        ]))
    }

    /// A step's action, resolved and checked against the agent's mode before
    /// anything runs: a builtin `act` runs, or a function of the program whose
    /// body, and every function it calls, calls only such builtins.
    fn act_action(&self, step: &PlanStep, mode: crate::sema::Mode, agent: &str) -> std::result::Result<Action, (&'static str, String)> {
        let given = step.args.len();
        if let Some(builtin) = crate::keyword::canonical_builtin(&step.action) {
            if let Some(refusal) = act_refusal(builtin, mode) {
                return Err(refusal);
            }
            if let Some(refusal) = self.act_caps(builtin, agent) {
                return Err(refusal);
            }
            let (min, max) = crate::sema::builtin_arity(builtin).unwrap_or((0, 0));
            if given < min || given > max {
                return Err((
                    "UOL-AGENT-018",
                    format!("{} takes {} to {} argument(s), and the step gives {}", builtin.to_lowercase(), min, max, given),
                ));
            }
            return Ok(Action::Builtin(builtin));
        }
        let def = self.functions.get(&step.action).ok_or_else(|| {
            ("UOL-AGENT-018", format!("{:?} is neither a function of this program nor an action act runs", step.action))
        })?;
        if def.params.len() != given {
            return Err((
                "UOL-AGENT-018",
                format!("{} takes {} argument(s), and the step gives {}", step.action, def.params.len(), given),
            ));
        }
        let mut seen = Vec::new();
        if let Some(refusal) = self.act_scan(&step.action, mode, agent, &mut seen) {
            return Err(refusal);
        }
        Ok(Action::Function(step.action.clone()))
    }

    /// What a function would do if an act step called it, read from its body
    /// and the bodies of the functions it calls.
    /// Whether an act step may call this builtin under the capabilities its
    /// agent declares: a plan does no more than the agent that proposed it.
    fn act_caps(&self, builtin: &str, agent: &str) -> Option<(&'static str, String)> {
        let caps = self.agents.get(agent).and_then(|d| d.caps.as_ref())?;
        let cap = crate::capability::of_builtin(builtin).iter().find(|c| !caps.contains(c))?;
        Some((
            "UOL-CAP-004",
            format!(
                "{} needs capability {}, and agent {} declares {}",
                builtin.to_lowercase(),
                cap.name(),
                agent,
                crate::capability::listed(caps)
            ),
        ))
    }

    fn act_scan(&self, name: &str, mode: crate::sema::Mode, agent: &str, seen: &mut Vec<String>) -> Option<(&'static str, String)> {
        if seen.iter().any(|s| s == name) {
            return None;
        }
        seen.push(name.to_string());
        let def = self.functions.get(name)?;
        let body = J::Array(def.body.iter().map(|s| s.to_json()).collect());
        let mut builtins = Vec::new();
        let mut functions = Vec::new();
        let mut kinds = Vec::new();
        fn walk(j: &J, builtins: &mut Vec<String>, functions: &mut Vec<String>, kinds: &mut Vec<String>) {
            match j {
                J::Object(map) => {
                    if let Some(J::String(kind)) = map.get("kind") {
                        kinds.push(kind.clone());
                    }
                    if let Some(J::Object(callee)) = map.get("callee") {
                        if let Some(J::String(b)) = callee.get("builtin") {
                            builtins.push(b.clone());
                        }
                        if let Some(J::String(f)) = callee.get("fn") {
                            functions.push(f.clone());
                        }
                    }
                    map.values().for_each(|v| walk(v, builtins, functions, kinds));
                }
                J::Array(items) => items.iter().for_each(|v| walk(v, builtins, functions, kinds)),
                _ => {}
            }
        }
        walk(&body, &mut builtins, &mut functions, &mut kinds);
        if def.zone || kinds.iter().any(|k| k == "secure" || k == "entropy") {
            return Some(("UOL-AGENT-017", format!("{} opens a secure zone, and nothing an agent acts handles key material", name)));
        }
        if kinds.iter().any(|k| k == "spawn") {
            return Some(("UOL-AGENT-018", format!("{} spawns an agent, and an act step does not", name)));
        }
        for b in &builtins {
            if let Some((code, why)) = act_refusal(b, mode).or_else(|| self.act_caps(b, agent)) {
                return Some((code, format!("{} calls {}", name, why)));
            }
        }
        for f in &functions {
            if let Some(refusal) = self.act_scan(f, mode, agent, seen) {
                return Some(refusal);
            }
        }
        None
    }

    /// A plan `act` refused before any step ran: it is in the record too, so
    /// the record says what was attempted as well as what ran.
    fn record_refusal(&mut self, agent: &str, code: &str, message: &str) {
        self.lifecycle.push(AgentRun {
            name: agent.to_string(),
            phase: "act",
            action: None,
            status: "refused",
            steps: 0,
            code: Some(code.to_string()),
            message: Some(self.scrub(message)),
            output: Vec::new(),
            value: String::new(),
        });
    }

    /// `act(plan)`: run an approved plan's steps in order, each under the
    /// agent's mode and within its budget, each one recorded.
    fn act(&mut self, presented: Value) -> Result<Value> {
        if self.depth > 0 {
            return Err(Diagnostic::new(
                "UOL-AGENT-013",
                "act runs inside an agent or an act step, and only the program acts".to_string(),
                1,
                1,
            ));
        }
        let not_a_plan = |why: String| {
            Diagnostic::new("UOL-AGENT-015", why, 1, 1)
                .with_hint("act takes what plan(spawn name(args)) returned when its status is proposed, once")
        };
        let field = |key: &str| presented.get(key).cloned().unwrap_or(Value::Null);
        let id = match field("plan") {
            Value::Int(i) if i >= 1 && (i as usize) <= self.plans.len() => i as usize,
            _ => return Err(not_a_plan("act was given a value that is not a plan this run proposed".to_string())),
        };
        let stored = self.plans[id - 1].clone();
        let presented_digest =
            plan_digest(&field("plan"), &field("agent"), &field("mode"), &field("budget"), &field("steps"));
        if presented_digest != stored.digest || field("digest") != Value::Str(stored.digest.clone()) {
            let message = format!("plan {} was changed after agent {:?} proposed it", id, stored.agent);
            self.record_refusal(&stored.agent, "UOL-AGENT-016", &message);
            return Err(Diagnostic::new("UOL-AGENT-016", message, 1, 1)
                .with_hint("act what the agent proposed, or ask it again with plan(spawn ...); a person approves the plan they read"));
        }
        if stored.acted {
            let message = format!("plan {} was already acted, and a plan is acted once", id);
            self.record_refusal(&stored.agent, "UOL-AGENT-015", &message);
            return Err(not_a_plan(message));
        }
        // every step is checked before the first one runs: a plan that would
        // stop halfway for a reason known now does not start
        let total = stored.steps.len();
        let mut actions = Vec::with_capacity(total);
        for (index, step) in stored.steps.iter().enumerate() {
            match self.act_action(step, stored.mode, &stored.agent) {
                Ok(action) => actions.push(action),
                Err((code, why)) => {
                    let message = format!("step {} of {} of plan {} ({}): {}", index + 1, total, id, step.action, why);
                    self.record_refusal(&stored.agent, code, &message);
                    let d = Diagnostic::new(code, message, 1, 1);
                    return Err(if code == "UOL-AGENT-017" {
                        d.with_hint("an agent acts within its mode and never signs: the program signs, outside the agent")
                    } else if code == "UOL-CAP-004" {
                        d.with_hint("a plan does no more than the agent's @capability(...): declare what the step needs, or propose another step")
                    } else {
                        d.with_hint("a step names a function of the program or a builtin that reads, with its arguments")
                    });
                }
            }
        }
        self.plans[id - 1].acted = true;
        let name = stored.agent.clone();
        let mut limit = stored.budget;
        if let Some(budget) = self.agent_steps {
            if self.agent_steps_used >= budget {
                let message = format!(
                    "the run's agent budget is spent ({} of {} steps used), so plan {} of {:?} did not run",
                    self.agent_steps_used, budget, id, name
                );
                self.lifecycle.push(AgentRun {
                    name: name.clone(),
                    phase: "act",
                    action: None,
                    status: "skipped",
                    steps: 0,
                    code: Some("UOL-AGENT-009".to_string()),
                    message: Some(message.clone()),
                    output: Vec::new(),
                    value: String::new(),
                });
                return Ok(Value::Map(vec![
                    ("plan".to_string(), Value::Int(id as i64)),
                    ("agent".to_string(), Value::Str(name)),
                    ("status".to_string(), Value::Str("skipped".to_string())),
                    ("done".to_string(), Value::Int(0)),
                    ("steps".to_string(), Value::Int(0)),
                    ("results".to_string(), Value::List(Vec::new())),
                    ("output".to_string(), Value::Str(String::new())),
                    ("error".to_string(), error_value("UOL-AGENT-009", message)),
                ]));
            }
            limit = limit.min(budget - self.agent_steps_used);
        }
        // the agent's sandbox, as for a spawn, with the agent's mode as the
        // ceiling of every call the steps make
        let saved_scopes = std::mem::replace(&mut self.scopes, vec![HashMap::new()]);
        let saved_types = std::mem::replace(&mut self.types, vec![HashMap::new()]);
        let saved_capture = self.capture.take();
        let saved_budget = self.budget.replace(limit);
        let saved_steps = std::mem::replace(&mut self.steps, 0);
        self.depth += 1;
        let saved_agent = self.agent_name.replace(name.clone());
        let saved_read = std::mem::replace(&mut self.read_mode, stored.mode == crate::sema::Mode::Read);
        let saved_acting = self.acting.replace(stored.mode);
        // the steps run inside the agent's capabilities, as its body did
        let agent_caps = self.agents.get(&name).and_then(|d| d.caps.clone());
        if let Some(caps) = &agent_caps {
            self.cap_frames.push((format!("agent {}", name), caps.clone()));
        }
        let mut results = Vec::new();
        let mut output = Vec::new();
        let mut status = "acted";
        let mut error = Value::Null;
        for (index, (step, action)) in stored.steps.iter().zip(actions).enumerate() {
            let label = format!("{}/{} {}", index + 1, total, step.action);
            let before = self.steps;
            if before + 1 > limit {
                let message = format!(
                    "the plan's budget of {} steps ran out before step {} of {} ({}); {}",
                    limit,
                    index + 1,
                    total,
                    step.action,
                    not_run(index + 1, total)
                );
                self.lifecycle.push(AgentRun {
                    name: name.clone(),
                    phase: "act",
                    action: Some(label),
                    status: "stopped",
                    steps: 0,
                    code: Some("UOL-AGENT-019".to_string()),
                    message: Some(message.clone()),
                    output: Vec::new(),
                    value: String::new(),
                });
                status = "stopped";
                error = error_value("UOL-AGENT-019", message);
                break;
            }
            self.steps += 1;
            self.scopes = vec![HashMap::new()];
            self.types = vec![HashMap::new()];
            self.capture = Some(Vec::new());
            let mut names = Vec::with_capacity(step.args.len());
            for (k, v) in step.args.iter().enumerate() {
                let arg = act_arg(k);
                self.declare(&arg, v.clone());
                names.push(Expr::Var(arg));
            }
            let call = match &action {
                Action::Builtin(b) => Expr::Call(Callee::Builtin(b), names),
                Action::Function(f) => Expr::Call(Callee::Fn(f.clone()), names),
            };
            let outcome = self.eval(&call);
            let captured = self.capture.take().unwrap_or_default();
            let cost = self.steps - before;
            output.extend(captured.iter().cloned());
            match outcome {
                Ok(v) => {
                    self.lifecycle.push(AgentRun {
                        name: name.clone(),
                        phase: "act",
                        action: Some(label),
                        status: "acted",
                        steps: cost,
                        code: None,
                        message: None,
                        output: captured,
                        value: v.display(),
                    });
                    results.push(v);
                }
                Err(d) => {
                    let (code, message) = if d.code == "UOL-AGENT-001" {
                        (
                            "UOL-AGENT-019".to_string(),
                            format!(
                                "the plan's budget of {} steps ran out inside step {} of {} ({}); {}",
                                limit,
                                index + 1,
                                total,
                                step.action,
                                if index + 1 < total {
                                    not_run(index + 2, total)
                                } else {
                                    "it was the last step".to_string()
                                }
                            ),
                        )
                    } else {
                        (d.code.to_string(), self.scrub(&d.message))
                    };
                    self.lifecycle.push(AgentRun {
                        name: name.clone(),
                        phase: "act",
                        action: Some(label),
                        status: "stopped",
                        steps: cost,
                        code: Some(code.clone()),
                        message: Some(message.clone()),
                        output: captured,
                        value: String::new(),
                    });
                    status = "stopped";
                    error = error_value(&code, message);
                    break;
                }
            }
        }
        let used = self.steps;
        self.depth -= 1;
        self.acting = saved_acting;
        if agent_caps.is_some() {
            self.cap_frames.pop();
        }
        self.agent_name = saved_agent;
        self.read_mode = saved_read;
        self.scopes = saved_scopes;
        self.types = saved_types;
        self.capture = saved_capture;
        self.budget = saved_budget;
        self.steps = saved_steps;
        self.agent_steps_used += used;
        // a message a step sent reaches its recipient when the plan ends
        self.deliver();
        Ok(Value::Map(vec![
            ("plan".to_string(), Value::Int(id as i64)),
            ("agent".to_string(), Value::Str(name)),
            ("status".to_string(), Value::Str(status.to_string())),
            ("done".to_string(), Value::Int(results.len() as i64)),
            ("steps".to_string(), Value::Int(used as i64)),
            ("results".to_string(), Value::List(results)),
            ("output".to_string(), Value::Str(output.join("\n"))),
            ("error".to_string(), error),
        ]))
    }
}

/// A message between agents, or between an agent and the program: who sent
/// it, who it is for, and the plain value it carries.
#[derive(Clone, Debug)]
struct Message {
    from: String,
    to: String,
    value: Value,
}

/// What a message costs its sender's budget, on top of the statement that
/// sends it.
const SEND_COST: usize = 1;
/// The most messages waiting for one recipient, delivered or not yet.
const MAILBOX_LIMIT: usize = 16;
/// The most bytes one message's value may take, written as a plan's digest
/// writes it.
const MESSAGE_LIMIT: usize = 4096;

/// One agent of a schedule, between its turns.
struct Slot {
    name: String,
    def: AgentDef,
    args: Vec<Value>,
    status: &'static str,
    turns: usize,
    used: usize,
    value: Value,
    output: Vec<String>,
    error: Value,
}

impl<'a> Interp<'a> {
    /// Run an agent's body once in its sandbox: a fresh scope holding its
    /// parameters, its own output buffer and step budget, its mode, its name
    /// for its memory and its messages, and no way back into the caller's
    /// scopes. What it sent waits in `pending` until the caller delivers it.
    fn turn(
        &mut self,
        name: &str,
        def: &AgentDef,
        bound: Vec<Value>,
        limit: usize,
        proposing: bool,
    ) -> (Result<Flow>, usize, Vec<String>) {
        let saved_scopes = std::mem::replace(&mut self.scopes, vec![HashMap::new()]);
        let saved_types = std::mem::replace(&mut self.types, vec![HashMap::new()]);
        let saved_capture = self.capture.replace(Vec::new());
        let saved_budget = self.budget.replace(limit);
        let saved_steps = std::mem::replace(&mut self.steps, 0);
        self.depth += 1;
        let saved_agent = self.agent_name.replace(name.to_string());
        let saved_read = std::mem::replace(&mut self.read_mode, def.read);
        let saved_proposing = std::mem::replace(&mut self.proposing, proposing);
        for (p, v) in def.params.iter().zip(bound) {
            self.declare(p, v);
        }
        if let Some(caps) = &def.caps {
            self.cap_frames.push((format!("agent {}", name), caps.clone()));
        }
        let flow = self.exec_block(&def.body);
        if def.caps.is_some() {
            self.cap_frames.pop();
        }
        let used = self.steps;
        let captured = self.capture.take().unwrap_or_default();
        self.depth -= 1;
        self.proposing = saved_proposing;
        self.agent_name = saved_agent;
        self.read_mode = saved_read;
        self.scopes = saved_scopes;
        self.types = saved_types;
        self.capture = saved_capture;
        self.budget = saved_budget;
        self.steps = saved_steps;
        (flow, used, captured)
    }

    /// Hand every message sent in the turn that just ended to its recipient's
    /// mailbox, in the order they were sent.
    fn deliver(&mut self) {
        for message in std::mem::take(&mut self.pending) {
            self.mailboxes.entry(message.to.clone()).or_default().push(message);
        }
    }

    /// Whether any text in this value is, or holds, a secret this run bound.
    fn holds_secret(&self, v: &Value) -> bool {
        let text = |s: &str| self.secret_texts.iter().any(|t| s.contains(t.as_str()));
        match v {
            Value::Str(s) => text(s),
            Value::List(items) => items.iter().any(|i| self.holds_secret(i)),
            Value::Map(entries) => entries.iter().any(|(k, v)| text(k) || self.holds_secret(v)),
            _ => false,
        }
    }

    /// Why this message may not be sent, with the code, or `None` when it may.
    fn message_refusal(&self, from: &str, to: &str, value: &Value) -> Option<(&'static str, String)> {
        let program = crate::sema::PROGRAM_MAILBOX;
        if to != program && !self.agents.contains_key(to) {
            return Some((
                "UOL-AGENT-023",
                format!("a message is sent to {:?}, which is neither an agent of this program nor the program", to),
            ));
        }
        for (who, role) in [(from, "sent by"), (to, "sent to")] {
            if self.agents.get(who).map(|d| d.mode == crate::sema::Mode::Sign).unwrap_or(false) {
                return Some((
                    "UOL-AGENT-025",
                    format!("a message is {} agent {:?}, which runs in mode sign, and agents that message read or audit", role, who),
                ));
            }
        }
        if !plain(value) {
            return Some(("UOL-AGENT-022", "a message carries a key handle or a stream, and a message is a plain value".to_string()));
        }
        if self.holds_secret(value) {
            return Some(("UOL-AGENT-022", "a message carries a secret, and a message is a plain value".to_string()));
        }
        let mut text = String::new();
        canonical(value, &mut text);
        if text.len() > MESSAGE_LIMIT {
            return Some((
                "UOL-AGENT-024",
                format!("a message of {} bytes is over the limit of {} bytes a message carries", text.len(), MESSAGE_LIMIT),
            ));
        }
        let waiting = self.mailboxes.get(to).map(|m| m.len()).unwrap_or(0)
            + self.pending.iter().filter(|m| m.to == to).count();
        if waiting >= MAILBOX_LIMIT {
            return Some((
                "UOL-AGENT-024",
                format!("the mailbox of {:?} holds {} messages, and a mailbox holds at most {}", to, waiting, MAILBOX_LIMIT),
            ));
        }
        None
    }

    /// `send(to, value)`: put a plain value in another agent's mailbox, or the
    /// program's. It costs the sender one step, it is written to the run
    /// record, and it is delivered when the sender's turn ends (at once when
    /// the program sends).
    fn send(&mut self, args: &[Expr]) -> Result<Value> {
        let to = match self.eval(&args[0])? {
            Value::Str(s) => s,
            other => {
                return Err(Diagnostic::new(
                    "UOL-AGENT-023",
                    format!("a message is sent to an agent's name, and this is {}", a_type(other.type_name())),
                    1,
                    1,
                ))
            }
        };
        let value = self.eval(&args[1])?;
        let from = self.agent_name.clone().unwrap_or_else(|| crate::sema::PROGRAM_MAILBOX.to_string());
        if let Some((code, why)) = self.message_refusal(&from, &to, &value) {
            let why = self.scrub(&why);
            self.lifecycle.push(AgentRun {
                name: from,
                phase: "message",
                action: Some(format!("to {}", to)),
                status: "refused",
                steps: 0,
                code: Some(code.to_string()),
                message: Some(why.clone()),
                output: Vec::new(),
                value: String::new(),
            });
            return Err(Diagnostic::new(code, why, 1, 1)
                .with_hint("a message is a plain value, to an agent of this program in mode read or audit, or to \"program\""));
        }
        let mut cost = 0;
        if let Some(limit) = self.budget {
            self.steps += SEND_COST;
            cost = SEND_COST;
            if self.steps > limit {
                return Err(Diagnostic::new(
                    "UOL-AGENT-001",
                    format!("an agent used more than its budget of {} steps", limit),
                    1,
                    1,
                )
                .with_hint("raise it with: agent name(...) budget N"));
            }
        }
        self.messages_sent += 1;
        self.lifecycle.push(AgentRun {
            name: from.clone(),
            phase: "message",
            action: Some(format!("to {}", to)),
            status: "sent",
            steps: cost,
            code: None,
            message: None,
            output: Vec::new(),
            value: self.scrub(&value.display()),
        });
        let message = Message { from, to, value };
        if self.depth == 0 {
            self.mailboxes.entry(message.to.clone()).or_default().push(message);
        } else {
            self.pending.push(message);
        }
        Ok(Value::Bool(true))
    }

    /// `receive()`: every message delivered to the agent running, or to the
    /// program, in the order sent, each `{from, value}`; the mailbox is then
    /// empty.
    fn receive(&mut self) -> Result<Value> {
        let me = self.agent_name.clone().unwrap_or_else(|| crate::sema::PROGRAM_MAILBOX.to_string());
        if self.agents.get(&me).map(|d| d.mode == crate::sema::Mode::Sign).unwrap_or(false) && self.depth > 0 {
            return Err(Diagnostic::new(
                "UOL-AGENT-025",
                format!("agent {:?} runs in mode sign, and agents that message read or audit", me),
                1,
                1,
            ));
        }
        let taken = self.mailboxes.remove(&me).unwrap_or_default();
        Ok(Value::List(
            taken
                .into_iter()
                .map(|m| Value::Map(vec![("from".to_string(), Value::Str(m.from)), ("value".to_string(), m.value)]))
                .collect(),
        ))
    }

    /// `schedule([spawn a(...), spawn b(...)], rounds)`: run the agents in the
    /// order written, one turn each per round, for at most `rounds` rounds,
    /// delivering the messages a round sent when it ends. Each agent's budget
    /// covers all its turns; one that runs out or fails gets no more turns,
    /// and the others go on. No clock and no thread: the same program gives
    /// the same schedule.
    fn schedule(&mut self, args: &[Expr]) -> Result<Value> {
        if self.depth > 0 {
            return Err(Diagnostic::new(
                "UOL-AGENT-013",
                "schedule runs inside an agent or an act step, and only the program schedules".to_string(),
                1,
                1,
            ));
        }
        let not_a_schedule = |why: String| {
            Diagnostic::new(
                "UOL-AGENT-026",
                format!("schedule's first argument is not a list of spawns of distinct agents: {}", why),
                1,
                1,
            )
            .with_hint("write schedule([spawn a(...), spawn b(...)], rounds)")
        };
        let items = match &args[0] {
            Expr::List(items) if !items.is_empty() && items.len() <= crate::sema::MAX_SCHEDULED => items.clone(),
            _ => return Err(not_a_schedule(format!("a schedule names 1 to {} agents", crate::sema::MAX_SCHEDULED))),
        };
        let rounds = self.eval(&args[1])?.as_int()?;
        if rounds < 1 || rounds > crate::sema::MAX_ROUNDS as i64 {
            return Err(Diagnostic::new(
                "UOL-AGENT-026",
                format!("a schedule runs 1 to {} rounds, and this one asks for {}", crate::sema::MAX_ROUNDS, rounds),
                1,
                1,
            ));
        }
        let rounds = rounds as usize;
        // every agent is checked before any of them runs
        let mut wanted = Vec::with_capacity(items.len());
        for item in &items {
            let (name, agent_args, line) = match item {
                Expr::Spawn { name, args, line } => (name.clone(), args.clone(), *line),
                _ => return Err(not_a_schedule("an item of its list is not a spawn".to_string())),
            };
            if wanted.iter().any(|(n, _, _): &(String, AgentDef, Vec<Expr>)| *n == name) {
                return Err(not_a_schedule(format!("it names agent {:?} twice, and an agent has one mailbox", name)));
            }
            let def = self.agents.get(&name).cloned().ok_or_else(|| {
                Diagnostic::new("UOL-AGENT-004", format!("spawn of unknown agent {:?}", name), line, 1)
            })?;
            if def.params.len() != agent_args.len() {
                return Err(Diagnostic::new(
                    "UOL-AGENT-005",
                    format!("agent {:?} takes {} argument(s), got {}", name, def.params.len(), agent_args.len()),
                    line,
                    1,
                ));
            }
            if def.mode == crate::sema::Mode::Sign {
                return Err(Diagnostic::new(
                    "UOL-AGENT-025",
                    format!("agent {:?} runs in mode sign, and a schedule runs agents that read or audit", name),
                    line,
                    1,
                )
                .with_hint("declare the agent mode read or mode audit: a signature stays outside agents (specification 1.1, section 9)"));
            }
            wanted.push((name, def, agent_args));
        }
        // the arguments are the program's values, evaluated once, in order,
        // before the first turn
        let mut slots = Vec::with_capacity(wanted.len());
        for (name, def, agent_args) in wanted {
            let mut bound = Vec::with_capacity(agent_args.len());
            for a in &agent_args {
                bound.push(self.eval(a)?);
            }
            slots.push(Slot {
                name,
                def,
                args: bound,
                status: "running",
                turns: 0,
                used: 0,
                value: Value::Null,
                output: Vec::new(),
                error: Value::Null,
            });
        }
        let sent_before = self.messages_sent;
        let mut ran = 0;
        for round in 1..=rounds {
            if slots.iter().all(|s| s.status != "running") {
                break;
            }
            ran = round;
            for slot in slots.iter_mut() {
                if slot.status != "running" {
                    continue;
                }
                let label = format!("round {}/{}", round, rounds);
                if slot.used >= slot.def.budget {
                    // the last turn spent the budget exactly: no statement is left
                    let message = format!(
                        "agent {:?} used its budget of {} steps for the schedule before round {} of {}; it gets no more turns",
                        slot.name, slot.def.budget, round, rounds
                    );
                    self.lifecycle.push(AgentRun {
                        name: slot.name.clone(),
                        phase: "schedule",
                        action: Some(label),
                        status: "stopped",
                        steps: 0,
                        code: Some("UOL-AGENT-001".to_string()),
                        message: Some(message.clone()),
                        output: Vec::new(),
                        value: String::new(),
                    });
                    slot.status = "stopped";
                    slot.error = error_value("UOL-AGENT-001", message);
                    continue;
                }
                let mut limit = slot.def.budget - slot.used;
                let mut run_wide = false;
                if let Some(budget) = self.agent_steps {
                    let left = budget.saturating_sub(self.agent_steps_used);
                    if left == 0 {
                        let message = format!(
                            "the run's agent budget is spent ({} of {} steps used), so {:?} did not run in round {} of {}",
                            self.agent_steps_used, budget, slot.name, round, rounds
                        );
                        self.lifecycle.push(AgentRun {
                            name: slot.name.clone(),
                            phase: "schedule",
                            action: Some(label),
                            status: "skipped",
                            steps: 0,
                            code: Some("UOL-AGENT-009".to_string()),
                            message: Some(message.clone()),
                            output: Vec::new(),
                            value: String::new(),
                        });
                        slot.status = "skipped";
                        slot.error = error_value("UOL-AGENT-009", message);
                        continue;
                    }
                    if left < limit {
                        limit = left;
                        run_wide = true;
                    }
                }
                let def = slot.def.clone();
                let (flow, used, captured) = self.turn(&slot.name, &def, slot.args.clone(), limit, false);
                // a turn that ran out is charged what it had, not the step it
                // was refused
                let used = used.min(limit);
                slot.used += used;
                slot.turns += 1;
                self.agent_steps_used += used;
                slot.output.extend(captured.iter().cloned());
                let (status, code, message, shown) = match flow {
                    Ok(flow) => {
                        slot.value = match flow {
                            Flow::Return(v) => v,
                            _ => Value::Null,
                        };
                        ("ran", None, None, slot.value.display())
                    }
                    Err(d) if d.code == "UOL-AGENT-001" => {
                        let (code, message) = if run_wide {
                            (
                                "UOL-AGENT-009",
                                format!(
                                    "the run's agent budget ran out inside {:?}'s turn in round {} of {}; it gets no more turns",
                                    slot.name, round, rounds
                                ),
                            )
                        } else {
                            (
                                "UOL-AGENT-001",
                                format!(
                                    "agent {:?} used its budget of {} steps for the schedule in round {} of {}; it gets no more turns",
                                    slot.name, slot.def.budget, round, rounds
                                ),
                            )
                        };
                        slot.status = "stopped";
                        slot.error = error_value(code, message.clone());
                        ("stopped", Some(code.to_string()), Some(message), String::new())
                    }
                    Err(d) => {
                        let message = self.scrub(&d.message);
                        slot.status = "failed";
                        slot.error = error_value(d.code, message.clone());
                        ("failed", Some(d.code.to_string()), Some(message), String::new())
                    }
                };
                self.lifecycle.push(AgentRun {
                    name: slot.name.clone(),
                    phase: "schedule",
                    action: Some(label),
                    status,
                    steps: used,
                    code,
                    message,
                    output: captured,
                    value: shown,
                });
            }
            // what a round sent is read in the next one, whatever the order
            // of the agents within the round
            self.deliver();
        }
        let mut agents = Vec::with_capacity(slots.len());
        for slot in slots {
            let status = if slot.status == "running" { "finished" } else { slot.status };
            let unread = self.mailboxes.get(&slot.name).map(|m| m.len()).unwrap_or(0);
            agents.push((
                slot.name,
                Value::Map(vec![
                    ("status".to_string(), Value::Str(status.to_string())),
                    ("turns".to_string(), Value::Int(slot.turns as i64)),
                    ("steps".to_string(), Value::Int(slot.used as i64)),
                    ("value".to_string(), slot.value),
                    ("output".to_string(), Value::Str(slot.output.join("\n"))),
                    ("unread".to_string(), Value::Int(unread as i64)),
                    ("error".to_string(), slot.error),
                ]),
            ));
        }
        Ok(Value::Map(vec![
            ("rounds".to_string(), Value::Int(ran as i64)),
            ("messages".to_string(), Value::Int((self.messages_sent - sent_before) as i64)),
            ("agents".to_string(), Value::Map(agents)),
        ]))
    }
}

fn is_read_builtin(name: &str) -> bool {
    matches!(name, "LEN" | "STR" | "INT" | "TYPE" | "KEYS" | "RANGE" | "LOOKALIKE" | "PATCH")
}

/// The methods `--read-only` permits: one table, per family, as RFC 0001 lists
/// them. Anything not here is refused, including every method that writes.
/// What a signature moves, in the chain's smallest unit: the value it sends to
/// others and the most it can pay in fees. A transaction's own description
/// gives the value ("value"); a PSBT gives its outputs, of which the ones not
/// marked change leave the wallet. The fee is "fee" where the signer states it,
/// gas times the maximum fee per gas on an EVM chain, and Solana's base fee of
/// 5000 lamports per signature where the description gives none.
fn spend_of(chain: &str, signed: &Value) -> Option<u128> {
    fn num(v: &Value) -> Option<u128> {
        match v {
            Value::Int(i) if *i >= 0 => Some(*i as u128),
            Value::Str(s) if !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()) => s.parse().ok(),
            _ => None,
        }
    }
    let value = match signed.get("value") {
        Some(v) => num(v)?,
        None => match signed.get("outputs") {
            Some(Value::List(outs)) => {
                let mut sum: u128 = 0;
                for o in outs {
                    if matches!(o.get("change"), Some(Value::Bool(true))) {
                        continue;
                    }
                    sum = sum.checked_add(num(o.get("value")?)?)?;
                }
                sum
            }
            _ => return None,
        },
    };
    let fee = if let Some(f) = signed.get("fee") {
        num(f)?
    } else if let (Some(g), Some(m)) = (signed.get("gas"), signed.get("max_fee_per_gas")) {
        num(g)?.checked_mul(num(m)?)?
    } else if chain.starts_with("sol") {
        5000
    } else {
        0
    };
    value.checked_add(fee)
}

/// Whether a JSON-RPC method changes state, spends, signs or handles keys on the
/// node: a send, a submission, a signature, a wallet or key operation, or a
/// control of the node or of a development chain. `mode read` refuses these
/// through `raw_rpc`, at check time for a literal method and at run time for
/// one computed by the program. It is a list of what writes, so a method it
/// does not know is let through, as before; section 109 says so.
pub fn is_write_method(method: &str) -> bool {
    let m = method.to_ascii_lowercase();
    const PREFIXES: &[&str] = &[
        // EVM: sending, signing, accounts held by the node, node control, devnets
        "eth_send", "eth_sign", "eth_submit", "personal_", "admin_", "miner_", "debug_set",
        "engine_", "wallet_", "evm_", "anvil_", "hardhat_", "clique_", "txpool_add",
        // the Bitcoin family: sends, submissions, signatures, the wallet, keys,
        // mining and chain control, the network
        "send", "submit", "sign", "dump", "import", "wallet", "createwallet", "loadwallet", "unloadwallet",
        "backupwallet", "encryptwallet", "restorewallet", "sethdseed", "settxfee", "setlabel", "setban",
        "setnetworkactive", "abandontransaction", "bumpfee", "psbtbumpfee", "lockunspent", "keypoolrefill",
        "generate", "invalidateblock", "reconsiderblock", "preciousblock", "pruneblockchain", "prioritisetransaction",
        "savemempool", "addnode", "disconnectnode", "stop", "upgradewallet", "newkeypool", "migratewallet",
        // Solana
        "requestairdrop",
    ];
    PREFIXES.iter().any(|p| m.starts_with(p))
}

fn is_read_method(method: &str) -> bool {
    const READ: &[&str] = &[
        // EVM
        "eth_getBalance",
        "eth_call",
        "eth_blockNumber",
        "eth_getTransactionCount",
        "eth_estimateGas",
        "eth_getBlockByNumber",
        "eth_getTransactionReceipt",
        "eth_chainId",
        // the Bitcoin family
        "getblockchaininfo",
        "getblockcount",
        "getblockhash",
        "getblock",
        "getrawtransaction",
        "scantxoutset",
        "getbalance",
        // Solana
        "getBalance",
        "getGenesisHash",
        "getTransaction",
        "getLatestBlockhash",
        "getSlot",
        "getAccountInfo",
        "getSignatureStatuses",
    ];
    READ.contains(&method)
}

fn expr_source(e: &Expr) -> String {
    match e {
        Expr::Var(n) => n.clone(),
        Expr::Call(Callee::Builtin(b), _) => format!("{}()", b),
        Expr::Binary(op, _, _) => format!("expression ({})", op.name()),
        _ => "expression".to_string(),
    }
}

/// The run-time side of `address::validate`: a computed address gets the same
/// codes a literal gets at check time, before the sidecar is called.
/// The address book check: when a transaction lists the addresses the user
/// knows ("known"), a recipient that is none of them but resembles one is
/// refused, because that is what address poisoning looks like.
fn check_known(tx: &Value) -> Result<()> {
    let to = match tx.get("to") {
        Some(Value::Str(to)) => to.clone(),
        _ => return Ok(()),
    };
    let known: Vec<String> = match tx.get("known") {
        Some(Value::List(items)) => items
            .iter()
            .filter_map(|v| match v {
                Value::Str(s) => Some(s.clone()),
                _ => None,
            })
            .collect(),
        _ => return Ok(()),
    };
    if matches!(tx.get("allow_lookalike"), Some(Value::Bool(true))) {
        return Ok(());
    }
    let (exact, matches) = address::lookalikes(&to, &known);
    if !exact {
        if let Some(m) = matches.first() {
            return Err(Diagnostic::new(
                "UOL-SCAM-001",
                format!(
                    "{} is not in the known addresses, and it resembles {} (same first {} and last {} characters, {} edits apart)",
                    to, m.known, m.prefix, m.suffix, m.distance
                ),
                1,
                1,
            )
            .with_hint("address poisoning copies the ends of an address you use; compare it in full, or say \"allow_lookalike\": true"));
        }
    }
    Ok(())
}

/// Refusal groups `try` never catches: they say the program broke a rule, not
/// that the world said no, and a program that could catch them could carry on
/// as if the rule did not exist.
pub const UNCATCHABLE: &[&str] = &["SEC", "SECRET", "MODE", "KEY", "AIRGAP", "CAP", "ENTROPY", "LOOP", "PROOF", "TRY", "SPEND"];

fn catchable(code: &str) -> bool {
    let group = code.strip_prefix("UOL-").and_then(|r| r.split('-').next()).unwrap_or("");
    !UNCATCHABLE.contains(&group)
}

fn check_address(chain: &str, addr: &str, strict: bool) -> Result<()> {
    address::validate(chain, addr, strict)
        .map(|_| ())
        .map_err(|r| Diagnostic::new(r.code, r.message, 1, 1))
}

/// A UR as the sidecar reads it: one text, or the non-empty list of the parts
/// of an animated QR code. Anything else is None.
fn ur_text(v: &Value) -> Option<serde_json::Value> {
    use serde_json::Value as J;
    match v {
        Value::Str(s) => Some(J::String(s.clone())),
        Value::List(items) if !items.is_empty() => items
            .iter()
            .map(|i| i.as_str().map(|s| J::String(s.to_string())))
            .collect::<Option<Vec<_>>>()
            .map(J::Array),
        _ => None,
    }
}
