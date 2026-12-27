//! The canonical AST: language-independent by construction. Two programs that
//! mean the same thing in different human languages serialize to the same JSON.

use serde_json::{json, Value as J};

#[derive(Clone, Debug, PartialEq)]
pub enum BinOp {
    Add,
    Sub,
    Mul,
    Div,
    Mod,
    Eq,
    Ne,
    Lt,
    Gt,
    Le,
    Ge,
    And,
    Or,
}

impl BinOp {
    pub fn name(&self) -> &'static str {
        match self {
            BinOp::Add => "add",
            BinOp::Sub => "sub",
            BinOp::Mul => "mul",
            BinOp::Div => "div",
            BinOp::Mod => "mod",
            BinOp::Eq => "eq",
            BinOp::Ne => "ne",
            BinOp::Lt => "lt",
            BinOp::Gt => "gt",
            BinOp::Le => "le",
            BinOp::Ge => "ge",
            BinOp::And => "and",
            BinOp::Or => "or",
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub enum UnOp {
    Neg,
    Not,
}

#[derive(Clone, Debug, PartialEq)]
pub enum Callee {
    Builtin(&'static str),
    Fn(String),
}

#[derive(Clone, Debug, PartialEq)]
pub enum Expr {
    Int(i64),
    Float(f64),
    Str(String),
    Bool(bool),
    List(Vec<Expr>),
    Map(Vec<(String, Expr)>),
    Var(String),
    Unary(UnOp, Box<Expr>),
    Binary(BinOp, Box<Expr>, Box<Expr>),
    Call(Callee, Vec<Expr>),
    Index(Box<Expr>, Box<Expr>),
    Field(Box<Expr>, String),
    /// `spawn name(args)`: run a declared agent in its own sandbox and return
    /// its report as a map.
    Spawn { name: String, args: Vec<Expr>, line: usize },
}

impl Expr {
    pub fn to_json(&self) -> J {
        match self {
            Expr::Int(v) => json!({"kind": "int", "value": v}),
            Expr::Float(v) => json!({"kind": "float", "value": v}),
            Expr::Str(v) => json!({"kind": "str", "value": v}),
            Expr::Bool(v) => json!({"kind": "bool", "value": v}),
            Expr::List(items) => json!({"kind": "list", "items": items.iter().map(|e| e.to_json()).collect::<Vec<_>>()}),
            Expr::Map(entries) => json!({
                "kind": "map",
                "entries": entries.iter().map(|(k, v)| json!({"key": k, "value": v.to_json()})).collect::<Vec<_>>()
            }),
            Expr::Var(name) => json!({"kind": "var", "name": name}),
            Expr::Unary(op, inner) => json!({
                "kind": "unary",
                "op": match op { UnOp::Neg => "neg", UnOp::Not => "not" },
                "value": inner.to_json()
            }),
            Expr::Binary(op, l, r) => json!({
                "kind": "binary",
                "op": op.name(),
                "left": l.to_json(),
                "right": r.to_json()
            }),
            Expr::Call(callee, args) => json!({
                "kind": "call",
                "callee": match callee {
                    Callee::Builtin(b) => json!({"builtin": b}),
                    Callee::Fn(f) => json!({"fn": f}),
                },
                "args": args.iter().map(|a| a.to_json()).collect::<Vec<_>>()
            }),
            Expr::Index(base, idx) => json!({"kind": "index", "base": base.to_json(), "index": idx.to_json()}),
            Expr::Field(base, name) => json!({"kind": "field", "base": base.to_json(), "name": name}),
            Expr::Spawn { name, args, .. } => json!({
                "kind": "spawn",
                "agent": name,
                "args": args.iter().map(|a| a.to_json()).collect::<Vec<_>>()
            }),
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct NodeDecl {
    pub name: String,
    pub chain: String,
    pub network: String,
    pub urls: Vec<String>,
    pub fallback: Vec<String>,
    /// The methods this program may send to this node through `raw_rpc`.
    /// `None` means the program did not say, which is what it means today.
    pub allow: Option<Vec<String>>,
    pub line: usize,
}

#[derive(Clone, Debug, PartialEq)]
pub enum Stmt {
    Let { name: String, ty: Option<String>, value: Expr, annotations: Vec<String>, line: usize },
    Assign { name: String, value: Expr, line: usize },
    If { cond: Expr, then_body: Vec<Stmt>, else_body: Vec<Stmt>, line: usize },
    While {
        cond: Expr,
        body: Vec<Stmt>,
        /// The induction hypothesis: what stays true on every iteration.
        invariant: Option<Expr>,
        /// The decreasing measure: what the prover uses for termination, and
        /// what the interpreter checks on every iteration.
        variant: Option<Expr>,
        line: usize,
    },
    For { var: String, iter: Expr, body: Vec<Stmt>, line: usize },
    Fn {
        name: String,
        params: Vec<(String, Option<String>)>,
        ret: Option<String>,
        body: Vec<Stmt>,
        annotations: Vec<String>,
        line: usize,
    },
    Return(Option<Expr>, usize),
    Print(Expr, usize),
    ExprStmt(Expr, usize),
    Node(NodeDecl),
    /// `model name = local("http://127.0.0.1:11434")`: a language model on this
    /// machine, declared like a node; `ask(name, prompt)` asks it.
    Model { name: String, url: String, line: usize },
    Secure(Vec<Stmt>, usize),
    /// `try ... catch err ... end`: a refusal raised in `body` is bound to `var`
    /// as a map (code, message, line) and `handler` runs. Security refusals are
    /// never caught.
    Try { body: Vec<Stmt>, var: String, handler: Vec<Stmt>, line: usize },
    Break(usize),
    Continue(usize),
    Assert(Expr, usize),
    Mode(String, usize),
    Entropy { kind: String, arg: Option<String>, test_only: bool, line: usize },
    /// `budget "eth-devnet" 1000000000000000`: the most this run may sign away
    /// on that chain, in its smallest unit (wei, satoshi, lamport), value and
    /// fee together. A program-level declaration.
    Budget { chain: String, amount: String, line: usize },
    /// A sandboxed agent: a body that runs with its own scope, its own mode
    /// ceiling and a step budget, and cannot reach the caller's secrets.
    Agent {
        name: String,
        params: Vec<(String, Option<String>)>,
        mode: Option<String>,
        budget: Option<usize>,
        body: Vec<Stmt>,
        /// `@capability(...)` written before `agent`: what its body, and the
        /// steps of a plan it proposes, may do (deviations section 134)
        annotations: Vec<String>,
        line: usize,
    },
}

impl Stmt {
    pub fn line(&self) -> usize {
        match self {
            Stmt::Let { line, .. }
            | Stmt::Assign { line, .. }
            | Stmt::If { line, .. }
            | Stmt::While { line, .. }
            | Stmt::For { line, .. }
            | Stmt::Fn { line, .. }
            | Stmt::Secure(_, line)
            | Stmt::Try { line, .. }
            | Stmt::Break(line)
            | Stmt::Continue(line)
            | Stmt::Assert(_, line)
            | Stmt::Agent { line, .. } => *line,
            Stmt::Return(_, line) | Stmt::Print(_, line) | Stmt::ExprStmt(_, line) => *line,
            Stmt::Mode(_, line) | Stmt::Entropy { line, .. } | Stmt::Budget { line, .. } => *line,
            Stmt::Node(n) => n.line,
            Stmt::Model { line, .. } => *line,
        }
    }

    pub fn to_json(&self) -> J {
        match self {
            Stmt::Let { name, ty, value, annotations, .. } => {
                json!({"kind": "let", "name": name, "type": ty, "annotations": annotations, "value": value.to_json()})
            }
            Stmt::Assign { name, value, .. } => json!({"kind": "assign", "name": name, "value": value.to_json()}),
            Stmt::If { cond, then_body, else_body, .. } => json!({
                "kind": "if",
                "cond": cond.to_json(),
                "then": then_body.iter().map(|s| s.to_json()).collect::<Vec<_>>(),
                "else": else_body.iter().map(|s| s.to_json()).collect::<Vec<_>>()
            }),
            Stmt::While { cond, body, invariant, variant, .. } => json!({
                "kind": "while",
                "cond": cond.to_json(),
                "invariant": invariant.as_ref().map(|e| e.to_json()),
                "variant": variant.as_ref().map(|e| e.to_json()),
                "body": body.iter().map(|s| s.to_json()).collect::<Vec<_>>()
            }),
            Stmt::For { var, iter, body, .. } => json!({
                "kind": "for",
                "var": var,
                "iter": iter.to_json(),
                "body": body.iter().map(|s| s.to_json()).collect::<Vec<_>>()
            }),
            Stmt::Fn { name, params, ret, body, annotations, .. } => json!({
                "kind": "fn",
                "name": name,
                "params": params.iter().map(|(n, t)| json!({"name": n, "type": t})).collect::<Vec<_>>(),
                "ret": ret,
                "annotations": annotations,
                "body": body.iter().map(|s| s.to_json()).collect::<Vec<_>>()
            }),
            Stmt::Return(e, _) => json!({"kind": "return", "value": e.as_ref().map(|e| e.to_json())}),
            Stmt::Print(e, _) => json!({"kind": "print", "value": e.to_json()}),
            Stmt::ExprStmt(e, _) => json!({"kind": "expr", "value": e.to_json()}),
            Stmt::Node(n) => json!({
                "kind": "node",
                "name": n.name,
                "chain": n.chain,
                "network": n.network,
                "urls": n.urls,
                "fallback": n.fallback,
                "allow": n.allow
            }),
            Stmt::Model { name, url, .. } => json!({"kind": "model", "name": name, "url": url}),
            Stmt::Secure(body, _) => json!({
                "kind": "secure",
                "body": body.iter().map(|s| s.to_json()).collect::<Vec<_>>()
            }),
            Stmt::Try { body, var, handler, .. } => json!({
                "kind": "try",
                "body": body.iter().map(|s| s.to_json()).collect::<Vec<_>>(),
                "var": var,
                "handler": handler.iter().map(|s| s.to_json()).collect::<Vec<_>>()
            }),
            Stmt::Break(_) => json!({"kind": "break"}),
            Stmt::Continue(_) => json!({"kind": "continue"}),
            Stmt::Assert(e, _) => json!({"kind": "assert", "cond": e.to_json()}),
            Stmt::Mode(m, _) => json!({"kind": "mode", "mode": m}),
            Stmt::Entropy { kind, arg, test_only, .. } => {
                json!({"kind": "entropy", "source": kind, "arg": arg, "test_only": test_only})
            }
            Stmt::Budget { chain, amount, .. } => json!({"kind": "budget", "chain": chain, "amount": amount}),
            Stmt::Agent { name, params, mode, budget, body, annotations, .. } => {
                let mut j = json!({
                    "kind": "agent",
                    "name": name,
                    "params": params.iter().map(|(n, t)| json!({"name": n, "type": t})).collect::<Vec<_>>(),
                    "mode": mode,
                    "budget": budget,
                    "body": body.iter().map(|s| s.to_json()).collect::<Vec<_>>()
                });
                // only when written, so an agent without them keeps the AST it had
                if !annotations.is_empty() {
                    j["annotations"] = json!(annotations);
                }
                j
            }
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct EntropyDecl {
    pub kind: String,
    pub arg: Option<String>,
    pub test_only: bool,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Program {
    pub body: Vec<Stmt>,
    /// read | sign | audit, declared by the program. None means the program did
    /// not declare one, which the semantic pass refuses.
    pub mode: Option<String>,
    /// The declared entropy source. None means the program declares none, which
    /// the semantic pass refuses as soon as it needs key material.
    pub entropy: Option<EntropyDecl>,
}

impl Program {
    pub fn to_json(&self) -> J {
        json!({
            "kind": "program",
            "mode": self.mode,
            "entropy": self.entropy.as_ref().map(|e| json!({
                "source": e.kind, "arg": e.arg, "test_only": e.test_only
            })),
            "body": self.body.iter().map(|s| s.to_json()).collect::<Vec<_>>()
        })
    }

    pub fn to_canonical_string(&self) -> String {
        serde_json::to_string_pretty(&self.to_json()).unwrap_or_default()
    }
}
