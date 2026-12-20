//! JavaScript backend: a program with no chain and no secret, compiled to a
//! module you can run with `node`.
//!
//! What this is not: a way to run a wallet. Everything that touches a key, a
//! node or the sidecar is refused by name (`UOL-CODEGEN-00x`) rather than
//! compiled into something that looks equivalent. A backend that quietly
//! dropped a `balance(...)` call would be worse than no backend.

use std::collections::HashMap;

use crate::ast::*;
use crate::diag::{Diagnostic, Result};
use crate::typing::{self, Ty};

/// Builtins whose behaviour is pure arithmetic or string work, and which the
/// emitted module implements directly.
const PURE: &[&str] = &["LEN", "STR", "INT", "KEYS", "TYPE", "RANGE"];

fn refuse(code: &'static str, message: String, line: usize) -> Diagnostic {
    Diagnostic::new(code, message, line.max(1), 1)
}

/// Compile a whole program. `mode` is the program's declared mode, used only to
/// explain a refusal.
pub fn compile(program: &Program, mode: &str) -> Result<String> {
    let mut emitter = Emitter {
        out: String::new(),
        indent: 0,
        scopes: vec![HashMap::new()],
        next: 0,
        exports: false,
        exported: Vec::new(),
        types: typing::infer_all(program),
    };
    emitter.helpers();
    for stmt in &program.body {
        emitter.stmt(stmt)?;
    }
    if mode == "sign" {
        return Err(refuse(
            "UOL-CODEGEN-005",
            "mode sign programs sign and broadcast, which this backend cannot do; \
             compile a mode read or mode audit program instead"
                .to_string(),
            1,
        ));
    }
    Ok(emitter.out)
}

/// Compile a module for import: its functions are exported, and nothing runs
/// at load.
///
/// This is the JavaScript binding. A host program does
/// `import { add } from "./module.mjs"` and calls a UOL function in process,
/// with the interpreter's own arity code (`UOL-ARITY-001`) when it gets the
/// arguments wrong. A top-level statement with an effect is refused, because a
/// module is imported rather than executed, and that is the same rule the
/// Python bindings apply (`UOL-BIND-003`).
pub fn compile_exports(program: &Program, mode: &str) -> Result<String> {
    if mode == "sign" {
        return Err(refuse(
            "UOL-CODEGEN-005",
            "mode sign programs sign and broadcast, which this backend cannot do; \
             export a mode read or mode audit module instead"
                .to_string(),
            1,
        ));
    }
    let mut emitter = Emitter {
        out: String::new(),
        indent: 0,
        scopes: vec![HashMap::new()],
        next: 0,
        exports: true,
        exported: Vec::new(),
        types: typing::infer_all(program),
    };
    emitter.helpers();
    for stmt in &program.body {
        match stmt {
            Stmt::Mode(..) | Stmt::Let { .. } | Stmt::Fn { .. } => emitter.stmt(stmt)?,
            Stmt::Node(node) => {
                return Err(refuse(
                    "UOL-CODEGEN-001",
                    format!("node {:?} needs a chain: this backend compiles programs with no network", node.name),
                    node.line,
                ))
            }
            Stmt::Secure(_, line) | Stmt::Entropy { line, .. } => {
                return Err(refuse(
                    "UOL-CODEGEN-004",
                    "key material never reaches this backend".to_string(),
                    *line,
                ))
            }
            Stmt::Agent { name, line, .. } => {
                return Err(refuse(
                    "UOL-CODEGEN-003",
                    format!("agent {:?} runs in a sandbox this backend does not emit", name),
                    *line,
                ))
            }
            other => {
                return Err(refuse(
                    "UOL-BIND-003",
                    format!(
                        "a module-level statement runs when the module is imported, and this one has an effect: {}",
                        describe(other)
                    ),
                    other.line(),
                ))
            }
        }
    }
    let names: Vec<String> = emitter
        .exported
        .iter()
        .map(|(js, uol, _)| if js == uol { js.clone() } else { format!("{} as {}", js, uol) })
        .collect();
    if !names.is_empty() {
        emitter.line("");
        emitter.line(&format!("export {{ {} }};", names.join(", ")));
        let fields: Vec<String> = emitter
            .exported
            .iter()
            .map(|(js, uol, _)| format!("{}: {}", uol, js))
            .collect();
        emitter.line(&format!("export default {{ {} }};", fields.join(", ")));
    }
    Ok(emitter.out)
}

fn describe_ty(ty: Ty) -> &'static str {
    match ty {
        Ty::Int => "an int",
        Ty::Float => "a float",
        Ty::Str => "a str",
        Ty::Bool => "a bool",
        Ty::Unknown => "an unknown type",
    }
}

fn describe(stmt: &Stmt) -> &'static str {
    match stmt {
        Stmt::Print(..) => "print",
        Stmt::Assert(..) => "assert",
        Stmt::ExprStmt(..) => "an expression statement",
        Stmt::Assign { .. } => "an assignment",
        Stmt::If { .. } => "an if",
        Stmt::While { .. } => "a while loop",
        Stmt::For { .. } => "a for loop",
        Stmt::Return(..) => "a return",
        Stmt::Break(..) | Stmt::Continue(..) => "a loop jump",
        _ => "a statement",
    }
}

struct Emitter {
    out: String,
    indent: usize,
    /// when true, the module's functions are exported instead of the program
    /// being run: this is the JavaScript binding
    exports: bool,
    /// (JavaScript name, UOL name, parameter count) for the export list
    exported: Vec<(String, String, usize)>,
    /// every expression's inferred type, so a division can be decided from the
    /// source rather than from the value (JavaScript has one number type)
    types: typing::Types,
    /// UOL name -> the JavaScript name it was given. Every binding gets a unique
    /// name, because UOL's `let` shadows the way a block scope does and a bare
    /// `let i = i + 1` is a temporal-dead-zone error in JavaScript.
    scopes: Vec<HashMap<String, String>>,
    next: usize,
}

impl Emitter {
    fn declare(&mut self, name: &str) -> String {
        self.next += 1;
        let js = format!("{}__{}", name, self.next);
        self.scopes.last_mut().expect("a scope").insert(name.to_string(), js.clone());
        js
    }

    fn resolve(&self, name: &str) -> String {
        for scope in self.scopes.iter().rev() {
            if let Some(js) = scope.get(name) {
                return js.clone();
            }
        }
        // an undeclared name is the semantic checker's business, not ours
        name.to_string()
    }

    fn push(&mut self) {
        self.scopes.push(HashMap::new());
    }

    fn pop(&mut self) {
        self.scopes.pop();
    }
}

impl Emitter {
    fn line(&mut self, text: &str) {
        for _ in 0..self.indent {
            self.out.push_str("  ");
        }
        self.out.push_str(text);
        self.out.push('\n');
    }

    fn helpers(&mut self) {
        self.line("// Generated by `uol build --target js`. Do not edit.");
        self.line("const __display = (v) => {");
        self.indent += 1;
        self.line("if (v === null || v === undefined) return \"null\";");
        self.line("if (typeof v === \"number\") return String(v);");
        self.line("if (Array.isArray(v)) return \"[\" + v.map(__display).join(\", \") + \"]\";");
        self.line("if (typeof v === \"object\") {");
        self.indent += 1;
        self.line("const parts = [];");
        self.line("for (const k of Object.keys(v)) { if (k === \"provenance\") continue; parts.push(k + \": \" + __display(v[k])); }");
        self.line("return \"{\" + parts.join(\", \") + \"}\";");
        self.indent -= 1;
        self.line("}");
        self.line("return String(v);");
        self.indent -= 1;
        self.line("};");
        self.line("const __truthy = (v) => Array.isArray(v) ? v.length > 0 : (v && typeof v === \"object\") ? Object.keys(v).length > 0 : Boolean(v);");
        self.line("const __len = (v) => Array.isArray(v) ? v.length : typeof v === \"string\" ? v.length : typeof v === \"object\" && v !== null ? Object.keys(v).length : 0;");
        self.line("const __type = (v) => v === null || v === undefined ? \"Null\" : Array.isArray(v) ? \"List\" : typeof v === \"number\" ? (Number.isInteger(v) ? \"Int\" : \"Float\") : typeof v === \"string\" ? \"Str\" : typeof v === \"boolean\" ? \"Bool\" : \"Map\";");
        self.line("const __div = (a, b) => (Number.isInteger(a) && Number.isInteger(b)) ? Math.trunc(a / b) : a / b;");
        self.line("const __iter = (v) => Array.isArray(v) ? v : (typeof v === \"string\" ? Array.from(v) : Object.keys(v));");
        self.line("const __range = (a, b) => { const out = []; const start = b === undefined ? 0 : a; const end = b === undefined ? a : b; for (let i = start; i < end; i += 1) out.push(i); return out; };");
        self.line("");
    }

    fn stmt(&mut self, stmt: &Stmt) -> Result<()> {
        match stmt {
            Stmt::Mode(_, _) => Ok(()),
            Stmt::Let { name, value, line, .. } => {
                let value = self.expr(value)?;
                let js = self.declare(name);
                self.line(&format!("let {} = {};", js, value));
                let _ = line;
                Ok(())
            }
            Stmt::Assign { name, value, .. } => {
                let value = self.expr(value)?;
                let js = self.resolve(name);
                self.line(&format!("{} = {};", js, value));
                Ok(())
            }
            Stmt::Print(expr, _) => {
                let value = self.expr(expr)?;
                self.line(&format!("console.log(__display({}));", value));
                Ok(())
            }
            Stmt::ExprStmt(expr, _) => {
                let value = self.expr(expr)?;
                self.line(&format!("{};", value));
                Ok(())
            }
            Stmt::Assert(expr, line) => {
                let value = self.expr(expr)?;
                self.line(&format!(
                    "if (!__truthy({})) {{ throw new Error(\"assert failed at line {}\"); }}",
                    value, line
                ));
                Ok(())
            }
            Stmt::If { cond, then_body, else_body, .. } => {
                let cond = self.expr(cond)?;
                self.line(&format!("if (__truthy({})) {{", cond));
                self.block(then_body)?;
                if else_body.is_empty() {
                    self.line("}");
                } else {
                    self.line("} else {");
                    self.block(else_body)?;
                    self.line("}");
                }
                Ok(())
            }
            Stmt::While { cond, body, .. } => {
                let cond = self.expr(cond)?;
                self.line(&format!("while (__truthy({})) {{", cond));
                self.block(body)?;
                self.line("}");
                Ok(())
            }
            Stmt::For { var, iter, body, .. } => {
                let iter = self.expr(iter)?;
                let js = self.declare(var);
                self.line(&format!("for (const {} of __iter({})) {{", js, iter));
                self.block(body)?;
                self.line("}");
                Ok(())
            }
            Stmt::Fn { name, params, body, .. } => {
                self.push();
                let names: Vec<String> = params.iter().map(|(n, _)| self.declare(n)).collect();
                let js = self.resolve(name);
                self.line(&format!("function {}({}) {{", js, names.join(", ")));
                self.indent += 1;
                if self.exports {
                    // the interpreter's own code, so a host caller sees what a
                    // UOL programmer sees
                    self.line(&format!(
                        "if (arguments.length !== {}) {{ const e = new Error(\"{} takes {} argument(s), got \" + arguments.length); e.code = \"UOL-ARITY-001\"; throw e; }}",
                        params.len(),
                        name,
                        params.len()
                    ));
                    self.exported.push((js.clone(), name.clone(), params.len()));
                }
                self.push();
                for stmt in body {
                    self.stmt(stmt)?;
                }
                self.pop();
                self.indent -= 1;
                self.line("}");
                self.pop();
                Ok(())
            }
            Stmt::Return(expr, _) => {
                match expr {
                    Some(expr) => {
                        let value = self.expr(expr)?;
                        self.line(&format!("return {};", value));
                    }
                    None => self.line("return null;"),
                }
                Ok(())
            }
            Stmt::Break(_) => {
                self.line("break;");
                Ok(())
            }
            Stmt::Continue(_) => {
                self.line("continue;");
                Ok(())
            }
            Stmt::Node(node) => Err(refuse(
                "UOL-CODEGEN-001",
                format!(
                    "node {:?} needs a chain: this backend compiles programs with no node and no network",
                    node.name
                ),
                node.line,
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
                format!("this statement has no JavaScript form yet: {:?}", other),
                1,
            )),
        }
    }

    fn block(&mut self, body: &[Stmt]) -> Result<()> {
        self.indent += 1;
        self.push();
        for stmt in body {
            self.stmt(stmt)?;
        }
        self.pop();
        self.indent -= 1;
        Ok(())
    }

    fn expr(&mut self, expr: &Expr) -> Result<String> {
        Ok(match expr {
            Expr::Int(v) => v.to_string(),
            Expr::Float(v) => {
                if v.fract() == 0.0 {
                    format!("{:.1}", v)
                } else {
                    v.to_string()
                }
            }
            Expr::Str(s) => format!("{:?}", s),
            Expr::Bool(b) => b.to_string(),
            Expr::List(items) => {
                let parts: Result<Vec<String>> = items.iter().map(|i| self.expr(i)).collect();
                format!("[{}]", parts?.join(", "))
            }
            Expr::Map(entries) => {
                let mut parts: Vec<String> = Vec::new();
                for (k, v) in entries {
                    let value = self.expr(v)?;
                    parts.push(format!("{:?}: {}", k, value));
                }
                format!("{{{}}}", parts.join(", "))
            }
            Expr::Var(name) => self.resolve(name),
            Expr::Unary(UnOp::Neg, inner) => format!("(-{})", self.expr(inner)?),
            Expr::Unary(UnOp::Not, inner) => format!("(!__truthy({}))", self.expr(inner)?),
            Expr::Binary(op, left, right) => {
                let l = self.expr(left)?;
                let r = self.expr(right)?;
                let js = match op {
                    BinOp::Add => "+",
                    BinOp::Sub => "-",
                    BinOp::Mul => "*",
                    BinOp::Div => "SPECIAL_DIV",
                    BinOp::Mod => "%",
                    BinOp::Eq => "===",
                    BinOp::Ne => "!==",
                    BinOp::Lt => "<",
                    BinOp::Gt => ">",
                    BinOp::Le => "<=",
                    BinOp::Ge => ">=",
                    BinOp::And => "&&",
                    BinOp::Or => "||",
                };
                if js == "SPECIAL_DIV" {
                    // Spec section 5: two ints divide as integers, anything else
                    // numeric widens. JavaScript cannot tell 7.0 from 7 at
                    // runtime, so the decision comes from the inferred types.
                    let lt = self.types.get(&typing::key(left)).copied().unwrap_or(Ty::Unknown);
                    let rt = self.types.get(&typing::key(right)).copied().unwrap_or(Ty::Unknown);
                    if lt == Ty::Int && rt == Ty::Int {
                        return Ok(format!("Math.trunc(({}) / ({}))", l, r));
                    }
                    if lt.is_numeric() && rt.is_numeric() {
                        return Ok(format!("(({}) / ({}))", l, r));
                    }
                    return Err(refuse(
                        "UOL-CODEGEN-027",
                        format!(
                            "this division is between values whose type the source does not settle ({} and {}), \
                             and JavaScript has one number type, so integer and float division cannot be told \
                             apart at run time; annotate the values with `let x: int` or pass literals",
                            describe_ty(lt),
                            describe_ty(rt)
                        ),
                        1,
                    ));
                }
                if matches!(op, BinOp::And | BinOp::Or) {
                    format!("(__truthy({}) {} __truthy({}))", l, js, r)
                } else {
                    format!("({} {} {})", l, js, r)
                }
            }
            Expr::Index(base, index) => format!("({})[({})]", self.expr(base)?, self.expr(index)?),
            Expr::Field(base, name) => format!("({})[{:?}]", self.expr(base)?, name),
            Expr::Call(callee, args) => {
                let mut parts: Vec<String> = Vec::new();
                for arg in args {
                    parts.push(self.expr(arg)?);
                }
                match callee {
                    Callee::Fn(name) => format!("{}({})", name, parts.join(", ")),
                    Callee::Builtin(name) => match *name {
                        "LEN" => format!("__len({})", parts.join(", ")),
                        "STR" => format!("__display({})", parts.join(", ")),
                        "INT" => format!("Math.trunc(Number({}))", parts.join(", ")),
                        "KEYS" => format!("Object.keys({})", parts.join(", ")),
                        "TYPE" => format!("__type({})", parts.join(", ")),
                        "RANGE" => format!("__range({})", parts.join(", ")),
                        other => {
                            return Err(refuse(
                                "UOL-CODEGEN-002",
                                format!(
                                    "{} needs the sidecar, a node or a key, so it has no JavaScript form",
                                    other.to_lowercase()
                                ),
                                1,
                            ))
                        }
                    },
                }
            }
            Expr::Spawn { name, line, .. } => {
                return Err(refuse(
                    "UOL-CODEGEN-003",
                    format!("spawn {:?} runs in a sandbox this backend does not emit", name),
                    *line,
                ))
            }
        })
    }
}
