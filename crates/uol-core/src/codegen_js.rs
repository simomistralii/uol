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

/// Whether a block holds a `try`, at any depth.
fn has_try(body: &[Stmt]) -> bool {
    body.iter().any(|s| match s {
        Stmt::Try { .. } => true,
        Stmt::If { then_body, else_body, .. } => has_try(then_body) || has_try(else_body),
        Stmt::While { body, .. } | Stmt::For { body, .. } | Stmt::Fn { body, .. } => has_try(body),
        _ => false,
    })
}

/// The declared types this target checks when a value is bound, as the
/// interpreter does; the nominal ones (`Address`, ...) are not value types.
fn checked_type(t: &str) -> bool {
    let lower = t.to_lowercase();
    matches!(lower.as_str(), "int" | "float" | "str" | "bool" | "list" | "map")
        || typing::SHAPED_TYPES.contains(&lower.as_str())
}

/// A value checked against its declared type at run time (`UOL-TYPE-003`).
fn conform_call(value: &str, t: &str, what: &str) -> String {
    format!("__conform(({}), {:?}, {:?})", value, t.to_lowercase(), what)
}

/// The largest integer a JavaScript number holds exactly, 2^53 - 1.
const JS_SAFE: u64 = (1 << 53) - 1;

/// Builtins whose behaviour is pure arithmetic or string work, and which the
/// emitted module implements directly.
const PURE: &[&str] = &["LEN", "STR", "INT", "KEYS", "TYPE", "RANGE"];

fn refuse(code: &'static str, message: String, line: usize) -> Diagnostic {
    Diagnostic::new(code, message, line.max(1), 1)
}

/// Compile a whole program. `mode` is the program's declared mode, used only to
/// explain a refusal.
pub fn compile(program: &Program, mode: &str) -> Result<String> {
    typing::refuse_chain_bound_address(program, "JavaScript")?;
    // a secure-zone function's body is a secure zone (deviations section 134)
    if let Some((name, line)) = crate::capability::secure_zone_fn(program) {
        return Err(refuse(
            "UOL-CODEGEN-004",
            format!("a secure zone holds key material, which this backend never sees: fn {:?} is @zone(secure)", name),
            line,
        ));
    }
    let mut emitter = Emitter {
        out: String::new(),
        indent: 0,
        scopes: vec![HashMap::new()],
        next: 0,
        typed: HashMap::new(),
        rets: Vec::new(),
        track_lines: has_try(&program.body),
        exports: false,
        exported: Vec::new(),
        types: typing::infer_all(program),
        loops: Vec::new(),
        next_loop: 0,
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
    typing::refuse_chain_bound_address(program, "JavaScript")?;
    // a secure-zone function's body is a secure zone (deviations section 134)
    if let Some((name, line)) = crate::capability::secure_zone_fn(program) {
        return Err(refuse(
            "UOL-CODEGEN-004",
            format!("a secure zone holds key material, which this backend never sees: fn {:?} is @zone(secure)", name),
            line,
        ));
    }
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
        typed: HashMap::new(),
        rets: Vec::new(),
        track_lines: has_try(&program.body),
        exports: true,
        exported: Vec::new(),
        types: typing::infer_all(program),
        loops: Vec::new(),
        next_loop: 0,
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
    /// one entry per enclosing loop: a loop that carries a check wraps its body in
    /// a labelled block, so `continue` and `break` inside it have to name it
    loops: Vec<LoopCtx>,
    /// UOL name -> the JavaScript name it was given. Every binding gets a unique
    /// name, because UOL's `let` shadows the way a block scope does and a bare
    /// `let i = i + 1` is a temporal-dead-zone error in JavaScript.
    scopes: Vec<HashMap<String, String>>,
    next: usize,
    /// the declared type of each binding that has one, by its JavaScript name
    typed: HashMap<String, String>,
    /// set when the program has a `try`: each statement records its line, so
    /// that a refusal caught there carries the line the interpreter gives it
    track_lines: bool,
    /// the function being emitted and its declared result, innermost last
    rets: Vec<(String, Option<String>)>,
    /// how many loops with checks have been emitted, so their labels are unique
    next_loop: usize,
}

/// How the body of one loop is emitted, so `break` and `continue` land where the
/// interpreter would have put them.
struct LoopCtx {
    /// `continue` becomes `break <label>;` out of the body block
    continue_label: Option<String>,
    /// `break` becomes `break <label>;` out of the loop
    break_label: Option<String>,
}

/// Does this loop body contain a `continue` that belongs to this loop? A jump
/// inside a nested loop belongs to that one, so nested bodies are not searched.
fn has_continue(body: &[Stmt]) -> bool {
    body.iter().any(|stmt| match stmt {
        Stmt::Continue(_) => true,
        Stmt::If { then_body, else_body, .. } => has_continue(then_body) || has_continue(else_body),
        _ => false,
    })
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
    /// A check the interpreter makes and this target has to make too.
    /// The one mismatch this target cannot see at run time: a JavaScript number
    /// does not tell 2.0 from 2, so a Float given to an Int is refused when the
    /// program is built, with the code the interpreter raises when it runs.
    fn static_conform(&mut self, expr: &Expr, t: &str, what: &str, line: usize) -> Result<()> {
        let ty = self.types.get(&typing::key(expr)).copied().unwrap_or(Ty::Unknown);
        if (t.eq_ignore_ascii_case("int") || t.eq_ignore_ascii_case("amount")) && ty == Ty::Float {
            return Err(refuse("UOL-TYPE-003", format!("{} and is given a Float", what), line));
        }
        Ok(())
    }

    fn loop_failure(&mut self, code: &str, message: &str, check: &str, line: usize) {
        self.line(&format!(
            "if (!__truthy({})) {{ __loop_fail(\"{}: {} (line {})\"); }}",
            check, code, message, line
        ));
    }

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
        // the interpreter prints a non-finite float as inf, -inf and NaN, and
        // JavaScript spells the first two Infinity and -Infinity
        self.line("if (typeof v === \"number\") { if (v === Infinity) return \"inf\"; if (v === -Infinity) return \"-inf\"; if (Number.isNaN(v)) return \"NaN\"; if (Object.is(v, -0)) return \"-0\"; return String(v); }");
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
        self.line("const __len = (v) => Array.isArray(v) ? v.length : typeof v === \"string\" ? v.length : (typeof v === \"object\" && v !== null) ? Object.keys(v).length : __loop_fail(\"UOL-RUN-009: len() does not apply to a \" + __type(v));");
        self.line("const __type = (v) => v === null || v === undefined ? \"Null\" : Array.isArray(v) ? \"List\" : typeof v === \"number\" ? (Number.isInteger(v) ? \"Int\" : \"Float\") : typeof v === \"string\" ? \"Str\" : typeof v === \"boolean\" ? \"Bool\" : \"Map\";");
        self.line("const __div = (a, b) => (Number.isInteger(a) && Number.isInteger(b)) ? Math.trunc(a / b) : a / b;");
        // Integer division and modulo by zero, an index outside a list, and a
        // conversion that cannot be made are refusals in the interpreter
        // (UOL-RUN-013/004/010). JavaScript answers Infinity, NaN, undefined and
        // NaN instead, so each one is checked here and the program stops where
        // `uol run` would have stopped it.
        self.line("const __int_div = (a, b) => { if (b === 0) { __loop_fail(\"UOL-RUN-013: division by zero\"); } return __int_zero(Math.trunc(a / b)); };");
        self.line("const __int_mod = (a, b) => { if (b === 0) { __loop_fail(\"UOL-RUN-013: modulo by zero\"); } return __int_zero(a % b); };");
        self.line("const __index = (c, at) => { if (Array.isArray(c) || typeof c === \"string\") { const n = c.length; if (typeof at !== \"number\" || !Number.isInteger(at)) { __loop_fail(\"UOL-RUN-005: cannot index a \" + __type(c) + \" with a \" + __type(at)); } if (at < 0 || at >= n) { __loop_fail(\"UOL-RUN-004: index \" + at + \" out of range for a list of \" + n); } return c[at]; } if (c && typeof c === \"object\") { const v = c[at]; return v === undefined ? null : v; } __loop_fail(\"UOL-RUN-004: index \" + at + \" of a value that cannot be indexed\"); };");
        self.line("const __int_of = (v) => { if (typeof v === \"string\") { const t = v.trim(); if (!/^[+-]?\\d+$/.test(t)) { __loop_fail(\"UOL-RUN-010: \" + JSON.stringify(v) + \" is not an integer\"); } return parseInt(t, 10); } if (typeof v === \"number\") { if (!Number.isFinite(v)) { __loop_fail(\"UOL-RUN-010: a number that is not finite has no integer form\"); } return Math.trunc(v); } __loop_fail(\"UOL-RUN-010: cannot convert \" + __type(v) + \" to Int\"); };");
        self.line("let __line = 0;");
        self.line("const __loop_fail = (message) => { const e = new Error(message); e.code = String(message).split(\":\")[0]; e.uolLine = typeof __line === \"number\" ? __line : 0; throw e; };");
        self.line("const __loop_int = (v, code, line) => { if (typeof v !== \"number\" || !Number.isInteger(v)) { __loop_fail(code + \": a loop variant must be an Int (line \" + line + \")\"); } return v; };");
        self.line("const __iter = (v) => Array.isArray(v) ? v : typeof v === \"string\" ? Array.from(v) : (typeof v === \"object\" && v !== null) ? Object.keys(v) : __loop_fail(\"UOL-RUN-002: cannot loop over a \" + __type(v));");
        self.line("const __keys = (v) => (typeof v === \"object\" && v !== null && !Array.isArray(v)) ? Object.keys(v) : __loop_fail(\"UOL-RUN-011: keys() expects a map, got a \" + __type(v));");
        self.line("const __int_zero = (v) => v === 0 ? 0 : v;  // an Int zero is 0, never -0");
        self.line(&format!("let __calls = 0; const __enter_call = (name) => {{ if (__calls >= {}) {{ __loop_fail(\"UOL-RUN-016: \" + name + \" is called more than {} calls deep\"); }} __calls += 1; }};", crate::interp::MAX_CALL_DEPTH, crate::interp::MAX_CALL_DEPTH));
        self.line(&format!(
            "const __catchable = (e) => {{ const c = e && typeof e.code === \"string\" ? e.code : \"\"; const g = c.startsWith(\"UOL-\") ? c.slice(4).split(\"-\")[0] : \"\"; return g !== \"\" && !{:?}.includes(g); }};",
            crate::interp::UNCATCHABLE
        ));
        self.line("const __caught = (e) => { const text = String(e.message); const at = text.indexOf(e.code + \": \"); return { code: e.code, message: at >= 0 ? text.slice(at + e.code.length + 2) : text, line: typeof e.uolLine === \"number\" ? e.uolLine : __line }; };");
        self.line("const __an = (t) => (/^[AEIOU]/.test(t) ? \"an \" : \"a \") + t;");
        {
            let q = |v: &str| serde_json::to_string(v).expect("a string");
            let list = |v: &[&str]| serde_json::to_string(v).expect("a list");
            // what section 136 adds: a map's own field, read as the interpreter
            // reads it; base64; a signature; a fee rate
            self.line("const __field = (m, k) => Object.prototype.hasOwnProperty.call(m, k) ? m[k] : undefined;");
            self.line("const __b64 = (s) => s.length > 0 && s.length % 4 === 0 && /^[A-Za-z0-9+/]*={0,2}$/.test(s);");
            self.line(&format!(
                "const __sig = (m) => {{ if (__field(m, \"signed_locally\") === true) {{ const raw = __field(m, \"raw_tx\"); if (raw !== undefined) {{ const ok = typeof raw === \"string\" && (__field(m, \"encoding\") === \"base64\" ? __b64(raw) : /^(0x)?([0-9a-fA-F]{{2}})+$/.test(raw)); return ok ? null : {raw}; }} const p = __field(m, \"psbt\"); if (p !== undefined) {{ return typeof p === \"string\" && p.startsWith(\"cHNidP8\") && __b64(p) ? null : {psbt}; }} }} const scheme = __field(m, \"scheme\"); if (typeof scheme === \"string\" && {schemes}.includes(scheme)) {{ const sig = __field(m, \"signature\"); const ok = typeof sig === \"string\" && (scheme === \"eip191-personal-sign\" || scheme === \"eip712\" ? /^0x[0-9a-fA-F]{{130}}$/.test(sig) : scheme === \"solana-offchain-v0\" ? /^[0-9a-fA-F]{{128}}$/.test(sig) : scheme === \"bip137\" ? /^[A-Za-z0-9+/]{{87}}=$/.test(sig) : /^smpAU[A-Za-z0-9+/]{{86}}$/.test(sig)); return ok ? null : \"Map whose signature is not in the form of scheme \" + scheme; }} return {not}; }};",
                raw = q(typing::SIG_BAD_RAW_TX),
                psbt = q(typing::SIG_BAD_PSBT),
                schemes = list(typing::SIGNATURE_SCHEMES),
                not = q(typing::SIG_NOT_A_SIGNATURE),
            ));
            self.line(&format!(
                "const __fee = (m) => {{ const u = __field(m, \"unit\"); if (typeof u !== \"string\" || !{units}.includes(u)) {{ return {unit}; }} const whole = {whole}.includes(u); const v = __field(m, \"value\"); let fraction; if (typeof v === \"number\") {{ if (!Number.isFinite(v) || v < 0) {{ return {value}; }} fraction = !Number.isInteger(v); }} else if (typeof v === \"string\") {{ if (!/^[0-9]+(\\.[0-9]+)?$/.test(v)) {{ return {value}; }} fraction = v.includes(\".\"); }} else {{ return {value}; }} return whole && fraction ? \"Map whose value is not a whole number of \" + u : null; }};",
                units = list(typing::FEE_UNITS),
                unit = q(typing::FEE_BAD_UNIT),
                whole = list(typing::WHOLE_FEE_UNITS),
                value = q(typing::FEE_BAD_VALUE),
            ));
            // the shaped types (deviations sections 132 and 136), by the rules
            // of typing::shape_of_text: null when the value fits, else what it is
            self.line(&format!(
                "const __shaped = (v, t, ty) => {{ if (t === \"feerate\") {{ return ty === \"Int\" || ty === \"Float\" ? {no_unit} : ty === \"Map\" ? __fee(v) : ty; }} if (t === \"signature\") {{ return ty === \"Map\" ? __sig(v) : ty; }} if (t === \"amount\" && ty === \"Int\") {{ return v < 0 ? \"negative Int\" : null; }} if (ty !== \"Str\") {{ return ty; }} if ((t === \"hash\" || t === \"genesishash\") && !/^(0x)?[0-9a-fA-F]{{64}}$/.test(v)) {{ return \"Str that is not 32 bytes of hex\"; }} if (t === \"finality\" && !([\"pending\", \"safe\", \"finalized\", \"unfinalized\", \"rooted\"].includes(v) || /^confirmed\\([1-9][0-9]{{0,17}}\\)$/.test(v))) {{ return \"Str that is not a finality (pending, confirmed(n), safe, finalized, unfinalized, rooted)\"; }} if (t === \"network\" && !{networks}.includes(v)) {{ return \"Str that is not a network this build knows\"; }} if (t === \"amount\" && !/^[0-9]+(\\.[0-9]+)?$/.test(v)) {{ return \"Str that is not an amount (digits, at most one point)\"; }} if (t === \"chainid\" && !{chains}.includes(v)) {{ return \"Str that is not a chain this build knows\"; }} return null; }};",
                no_unit = q(typing::FEE_NO_UNIT),
                networks = list(typing::NETWORKS),
                chains = list(crate::interp::CHAINS),
            ));
            self.line(&format!(
                "const __conform = (v, t, what) => {{ const ty = __type(v); if ({shaped}.includes(t)) {{ const wrong = __shaped(v, t, ty); if (wrong !== null) {{ __loop_fail(\"UOL-TYPE-003: \" + what + \" \" + __an(wrong)); }} return v; }} const ok = t === \"int\" ? ty === \"Int\" : t === \"float\" ? (ty === \"Int\" || ty === \"Float\") : t === \"str\" ? ty === \"Str\" : t === \"bool\" ? ty === \"Bool\" : t === \"list\" ? ty === \"List\" : t === \"map\" ? ty === \"Map\" : true; if (!ok) {{ __loop_fail(\"UOL-TYPE-003: \" + what + \" \" + __an(ty)); }} return v; }};",
                shaped = list(typing::SHAPED_TYPES),
            ));
        }
        self.line("const __int_exact = (v) => { if (!Number.isSafeInteger(v)) { __loop_fail(\"UOL-RUN-015: integer overflow: this target holds an Int exactly only up to 2^53 - 1\"); } return v; };");
        self.line("const __neg = (v) => typeof v === \"number\" ? -v : __loop_fail(\"UOL-RUN-003: cannot negate a \" + __type(v));");
        self.line("const __concat = (a, b) => typeof a === \"string\" ? a + (typeof b === \"string\" ? b : __display(b)) : __display(a) + (typeof b === \"string\" ? b : __display(b));");
        self.line("const __bool_guard = (a, b, op) => { if (typeof a === \"boolean\" || typeof b === \"boolean\") { __loop_fail(\"UOL-RUN-014: operator \" + op + \" does not apply to \" + __type(a) + \" and \" + __type(b)); } };");
        self.line("const __add = (a, b) => { __bool_guard(a, b, \"Add\"); return a + b; };");
        self.line("const __sub = (a, b) => { __bool_guard(a, b, \"Sub\"); return a - b; };");
        self.line("const __mul = (a, b) => { __bool_guard(a, b, \"Mul\"); return a * b; };");
        self.line("const __assert = (cond, line) => { if (!__truthy(cond)) { __loop_fail(\"UOL-RUN-001: assertion failed at line \" + line); } return 0; };");
        self.line(&format!("const __range = (a, b) => {{ const out = []; const start = b === undefined ? 0 : a; const end = b === undefined ? a : b; if (end - start > {}) {{ __loop_fail(\"UOL-RUN-017: range(\" + start + \", \" + end + \") has more items than the {} a range may hold\"); }} for (let i = start; i < end; i += 1) out.push(i); return out; }};", crate::interp::MAX_RANGE, crate::interp::MAX_RANGE));
        self.line("");
    }

    /// `__line = N, ` before an expression that the interpreter evaluates at
    /// that statement's line, when lines are tracked; nothing otherwise.
    fn at_line(&self, line: usize) -> String {
        if self.track_lines {
            format!("__line = {}, ", line)
        } else {
            String::new()
        }
    }

    fn stmt(&mut self, stmt: &Stmt) -> Result<()> {
        if self.track_lines && !matches!(stmt, Stmt::Fn { .. } | Stmt::Mode(..)) {
            self.line(&format!("__line = {};", stmt.line()));
        }
        match stmt {
            Stmt::Mode(_, _) => Ok(()),
            Stmt::Let { name, value: source, line, ty, .. } => {
                let mut value = self.expr(source)?;
                if let Some(t) = ty.as_deref().filter(|t| checked_type(t)) {
                    self.static_conform(source, t, &format!("{} is declared {}", name, t), *line)?;
                    value = conform_call(&value, t, &format!("{} is declared {} and is given", name, t));
                }
                let js = self.declare(name);
                self.line(&format!("let {} = {};", js, value));
                match ty.as_deref().filter(|t| checked_type(t)) {
                    Some(t) => {
                        self.typed.insert(js, t.to_string());
                    }
                    None => {
                        self.typed.remove(&js);
                    }
                }
                Ok(())
            }
            Stmt::Assign { name, value: source, line } => {
                let mut value = self.expr(source)?;
                let js = self.resolve(name);
                if let Some(t) = self.typed.get(&js).cloned() {
                    self.static_conform(source, &t, &format!("{} is declared {}", name, t), *line)?;
                    value = conform_call(&value, &t, &format!("{} is declared {} and is given", name, t));
                }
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
                    "__assert(({}), {});",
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
            Stmt::While { cond, body, invariant, variant, line } => {
                // The interpreter checks an invariant on entry and after every
                // iteration and checks that a variant strictly decreases; a
                // target that skipped those checks would run a program the
                // interpreter refuses.
                let cond = self.expr(cond)?;
                self.next_loop += 1;
                let id = self.next_loop;
                if let Some(inv) = invariant {
                    let check = self.expr(inv)?;
                    self.loop_failure("UOL-LOOP-001", "the loop invariant does not hold on entry",
                                      &check, *line);
                }
                let variant_var = match variant {
                    Some(v) => {
                        let value = self.expr(v)?;
                        let name = format!("__variant{}", id);
                        self.line(&format!("let {} = __loop_int({}, \"UOL-LOOP-002\", {});", name, value, line));
                        Some(name)
                    }
                    None => None,
                };
                let wrapped = invariant.is_some() || variant.is_some();
                let label = format!("__loop{}", id);
                let body_label = format!("__body{}", id);
                let needs_body_label = wrapped && has_continue(body);
                if wrapped {
                    self.line(&format!("{}: while (__truthy({}({}))) {{", label, self.at_line(*line), cond));
                } else {
                    self.line(&format!("while (__truthy({}({}))) {{", self.at_line(*line), cond));
                }
                self.loops.push(LoopCtx {
                    continue_label: if needs_body_label { Some(body_label.clone()) } else { None },
                    break_label: if wrapped { Some(label.clone()) } else { None },
                });
                if needs_body_label {
                    self.line(&format!("{}: {{", body_label));
                    self.indent += 1;
                }
                self.block(body)?;
                if needs_body_label {
                    self.indent -= 1;
                    self.line("}");
                }
                if let Some(inv) = invariant {
                    let check = self.expr(inv)?;
                    self.loop_failure("UOL-LOOP-001", "the loop invariant does not hold after an iteration",
                                      &check, *line);
                }
                if let Some(name) = &variant_var {
                    let now = format!("{}_now", name);
                    let value = self.expr(variant.as_ref().expect("variant"))?;
                    self.line(&format!("const {} = __loop_int({}, \"UOL-LOOP-002\", {});", now, value, line));
                    self.line(&format!(
                        "if (!({} < {} && {} >= 0)) {{ __loop_fail(\"UOL-LOOP-003: the loop variant did not decrease (\" + {} + \" then \" + {} + \") (line {})\"); }}",
                        now, name, now, name, now, line
                    ));
                    self.line(&format!("{} = {};", name, now));
                }
                self.loops.pop();
                self.line("}");
                Ok(())
            }
            Stmt::For { var, iter, body, .. } => {
                let iter = self.expr(iter)?;
                let js = self.declare(var);
                self.line(&format!("for (const {} of __iter({})) {{", js, iter));
                self.loops.push(LoopCtx { continue_label: None, break_label: None });
                self.block(body)?;
                self.loops.pop();
                self.line("}");
                Ok(())
            }
            Stmt::Fn { name, params, body, ret, .. } => {
                self.push();
                let names: Vec<String> = params.iter().map(|(n, _)| self.declare(n)).collect();
                let ret = ret.clone().filter(|t| checked_type(t));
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
                // the interpreter refuses a chain of more than MAX_CALL_DEPTH
                // calls (UOL-RUN-016); so does this target, and the count is
                // given back however the call ends
                self.line(&format!("__enter_call({:?});", name));
                self.line("const __caller_line = __line;");
                self.line("try {");
                self.indent += 1;
                // each argument is checked against its declared type, as the
                // interpreter checks it (UOL-TYPE-003)
                for (index, ((param, ty), js)) in params.iter().zip(names.iter()).enumerate() {
                    if let Some(t) = ty.as_deref().filter(|t| checked_type(t)) {
                        let what = format!("argument {} of {} ({}) is declared {} and is given", index + 1, name, param, t);
                        self.line(&format!("{} = {};", js, conform_call(js, t, &what)));
                        self.typed.insert(js.clone(), t.to_string());
                    }
                }
                self.rets.push((name.clone(), ret.clone()));
                self.push();
                for stmt in body {
                    self.stmt(stmt)?;
                }
                self.pop();
                self.rets.pop();
                if let Some(t) = &ret {
                    // a function that falls off its end gives null in the interpreter
                    self.line(&format!(
                        "__loop_fail(\"UOL-TYPE-003: {} is declared to return {} and ends without a return\");",
                        name.replace(['"', '\\'], ""),
                        t
                    ));
                }
                self.indent -= 1;
                // a refusal after the call returns is the caller's line again
                self.line("} finally { __calls -= 1; __line = __caller_line; }");
                self.indent -= 1;
                self.line("}");
                self.pop();
                Ok(())
            }
            Stmt::Return(expr, line) => {
                let declared = self.rets.last().and_then(|(f, t)| t.clone().map(|t| (f.clone(), t)));
                match expr {
                    Some(expr) => {
                        let mut value = self.expr(expr)?;
                        if let Some((f, t)) = &declared {
                            self.static_conform(expr, t, &format!("{} is declared to return {}", f, t), *line)?;
                            value = conform_call(&value, t, &format!("{} is declared to return {} and returns", f, t));
                        }
                        self.line(&format!("return {};", value));
                    }
                    None => match &declared {
                        Some((f, t)) => self.line(&format!(
                            "return {};",
                            conform_call("null", t, &format!("{} is declared to return {} and returns", f, t))
                        )),
                        None => self.line("return null;"),
                    },
                }
                Ok(())
            }
            Stmt::Break(_) => {
                match self.loops.last().and_then(|ctx| ctx.break_label.clone()) {
                    Some(label) => self.line(&format!("break {};", label)),
                    None => self.line("break;"),
                }
                Ok(())
            }
            Stmt::Continue(_) => {
                match self.loops.last().and_then(|ctx| ctx.continue_label.clone()) {
                    Some(label) => self.line(&format!("break {};", label)),
                    None => self.line("continue;"),
                }
                Ok(())
            }
            Stmt::Model { name, line, .. } => Err(refuse(
                "UOL-CODEGEN-001",
                format!("model {:?} is asked over the network: this backend compiles programs with no network", name),
                *line,
            )),
            Stmt::Node(node) => Err(refuse(
                "UOL-CODEGEN-001",
                format!(
                    "node {:?} needs a chain: this backend compiles programs with no node and no network",
                    node.name
                ),
                node.line,
            )),
            Stmt::Try { body, var, handler, .. } => {
                // The interpreter catches a refusal as a map of its code, its
                // message and its line, and lets the uncatchable groups through
                // (a secret, a mode, a loop check): so does this, with the same
                // list. An error that is not a refusal (no code) is a bug in the
                // emitted program and goes through too.
                self.line("try {");
                self.block(body)?;
                self.push();
                let e = self.declare(var);
                self.line(&format!(
                    "}} catch (__err) {{ if (!__catchable(__err)) {{ throw __err; }} const {} = __caught(__err);",
                    e
                ));
                self.block(handler)?;
                self.pop();
                self.line("}");
                Ok(())
            }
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
            Expr::Int(v) => {
                // a JavaScript number holds an integer exactly only up to 2^53 - 1;
                // past it the literal would silently become another number
                if v.unsigned_abs() > JS_SAFE {
                    return Err(refuse(
                        "UOL-CODEGEN-034",
                        format!("{} is beyond 2^53 - 1, past which a JavaScript number cannot hold every Int exactly", v),
                        1,
                    ));
                }
                v.to_string()
            }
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
            Expr::Unary(UnOp::Neg, inner) => {
                let inner_text = self.expr(inner)?;
                let inner_ty = self.types.get(&typing::key(inner)).copied().unwrap_or(Ty::Unknown);
                if inner_ty == Ty::Int {
                    format!("__int_zero(-({}))", inner_text)
                } else {
                    format!("__neg({})", inner_text)
                }
            }
            Expr::Unary(UnOp::Not, inner) => format!("(!__truthy({}))", self.expr(inner)?),
            Expr::Binary(op, left, right) => {
                let l = self.expr(left)?;
                let r = self.expr(right)?;
                let js = match op {
                    BinOp::Add => "ADD",
                    BinOp::Sub => "SUB",
                    BinOp::Mul => "MUL",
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
                if matches!(js, "ADD" | "SUB" | "MUL") {
                    let (name, op) = match js {
                        "ADD" => ("Add", "+"),
                        "SUB" => ("Sub", "-"),
                        _ => ("Mul", "*"),
                    };
                    let lt = self.types.get(&typing::key(left)).copied().unwrap_or(Ty::Unknown);
                    let rt = self.types.get(&typing::key(right)).copied().unwrap_or(Ty::Unknown);
                    // A string on either side concatenates with the other value's
                    // display form, which is what the interpreter does: `"names: " +
                    // names` prints the list as a list, not as JavaScript's
                    // comma-joined array.
                    if lt == Ty::Str || rt == Ty::Str {
                        return Ok(format!("__concat(({}), ({}))", l, r));
                    }
                    // A boolean operand is a refusal (UOL-RUN-014), but the check
                    // costs a call per arithmetic operation and the benchmarks
                    // noticed: only the operations whose types leave room for a
                    // boolean get one, and the helper computes the result, so no
                    // operand is ever evaluated twice.
                    if lt == Ty::Bool || rt == Ty::Bool || lt == Ty::Unknown || rt == Ty::Unknown {
                        let helper = match js {
                            "ADD" => "__add",
                            "SUB" => "__sub",
                            _ => "__mul",
                        };
                        return Ok(format!("{}(({}), ({}))", helper, l, r));
                    }
                    if js == "MUL" && lt == Ty::Int && rt == Ty::Int {
                        // -1 * 0 is 0 in the interpreter's integers and -0 in
                        // JavaScript's doubles; the display would then differ.
                        return Ok(format!("__int_exact(__int_zero(({}) * ({})))", l, r));
                    }
                    if lt == Ty::Int && rt == Ty::Int {
                        // an Int result past 2^53 - 1 would be rounded: refused
                        // instead (UOL-RUN-015), as the interpreter refuses one past 2^63 - 1
                        return Ok(format!("__int_exact(({}) {} ({}))", l, op, r));
                    }
                    return Ok(format!("(({}) {} ({}))", l, op, r));
                }
                if js == "SPECIAL_DIV" {
                    // Spec section 5: two ints divide as integers, anything else
                    // numeric widens. JavaScript cannot tell 7.0 from 7 at
                    // runtime, so the decision comes from the inferred types.
                    let lt = self.types.get(&typing::key(left)).copied().unwrap_or(Ty::Unknown);
                    let rt = self.types.get(&typing::key(right)).copied().unwrap_or(Ty::Unknown);
                    if lt == Ty::Int && rt == Ty::Int {
                        return Ok(format!("__int_div(({}), ({}))", l, r));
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
                if matches!(op, BinOp::Mod) {
                    let lt = self.types.get(&typing::key(left)).copied().unwrap_or(Ty::Unknown);
                    let rt = self.types.get(&typing::key(right)).copied().unwrap_or(Ty::Unknown);
                    if lt == Ty::Int && rt == Ty::Int {
                        return Ok(format!("__int_mod(({}), ({}))", l, r));
                    }
                }
                if matches!(op, BinOp::And | BinOp::Or) {
                    format!("(__truthy({}) {} __truthy({}))", l, js, r)
                } else {
                    format!("({} {} {})", l, js, r)
                }
            }
            Expr::Index(base, index) => format!("__index(({}), ({}))", self.expr(base)?, self.expr(index)?),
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
                        "INT" => format!("__int_of({})", parts.join(", ")),
                        "KEYS" => format!("__keys({})", parts.join(", ")),
                        "TYPE" => format!("__type({})", parts.join(", ")),
                        "RANGE" => format!("__range({})", parts.join(", ")),
                        "PLAN" | "ACT" | "SEND" | "RECEIVE" | "SCHEDULE" => {
                            return Err(refuse(
                                "UOL-CODEGEN-003",
                                format!(
                                    "{} belongs to the agent sandbox (plans, messages, schedules), which this backend does not emit",
                                    name.to_lowercase()
                                ),
                                1,
                            ))
                        }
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
