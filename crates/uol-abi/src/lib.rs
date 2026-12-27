//! A C ABI over a UOL module, so another language can call it in-process.
//!
//! The bindings do not reimplement UOL. They hand a source string to this
//! library, get back a module, and call its functions through the same
//! interpreter `uol run` uses. Every value crosses as JSON, every error crosses
//! as a code and a message, and the codes are the ones the compiler and the
//! interpreter already use (`UOL-ARITY-001`, `UOL-NAME-004`, ...), so a caller
//! in another language sees what a UOL programmer sees.
//!
//! What it will not do is start the sidecar. A bindings module is a set of
//! functions with no chain, no key and no network; anything that needs one is
//! refused when the module is loaded (`UOL-BIND-004`) or when the function runs
//! (`UOL-BIND-005`), rather than failing halfway through a call.
//!
//! Ownership: every pointer this library returns is owned by the caller and
//! must be freed with [`uol_string_free`] (strings) or [`uol_module_free`]
//! (modules). A null pointer is never a valid module.

use std::ffi::{c_char, CStr, CString};

use serde_json::{json, Value as J};
use uol_core::ast::{Program, Stmt};
use uol_core::diag::{Diagnostic, Result};
use uol_core::interp::Interp;
use uol_core::sidecar::Backend;
use uol_core::value::Value;

/// A loaded module: the checked program, its mode, and the functions it exports.
pub struct Module {
    program: Program,
    mode: String,
    signatures: Vec<(String, Vec<(String, Option<String>)>, Option<String>)>,
}

/// The backend a bindings call gets: it answers nothing.
///
/// A module that reaches for the sidecar is told so at the call, with a code,
/// instead of the bindings quietly spawning a Python process behind the host's
/// back.
struct NoBackend;

impl Backend for NoBackend {
    fn call(&mut self, method: &str, _params: J) -> Result<J> {
        Err(Diagnostic::new(
            "UOL-BIND-005",
            format!(
                "this module calls {:?}, which needs the sidecar; the bindings do not start one",
                method
            ),
            1,
            1,
        ))
    }
}

fn c_string(text: String) -> *mut c_char {
    match CString::new(text) {
        Ok(c) => c.into_raw(),
        // a message with an interior NUL is a bug, not a value: hand back
        // something a caller can still print
        Err(_) => CString::new("{\"ok\":false,\"error\":{\"code\":\"UOL-BIND-000\",\"message\":\"interior NUL in a result\"}}")
            .expect("static")
            .into_raw(),
    }
}

fn error_json(d: &Diagnostic) -> J {
    json!({"ok": false, "error": {"code": d.code, "message": d.message, "line": d.line}})
}

unsafe fn as_str<'a>(ptr: *const c_char) -> Option<&'a str> {
    if ptr.is_null() {
        return None;
    }
    CStr::from_ptr(ptr).to_str().ok()
}

fn refuse(code: &'static str, message: &str) -> Diagnostic {
    Diagnostic::new(code, message.to_string(), 1, 1)
}

/// Refuse a module the bindings cannot run: one that has effects at load time,
/// or one that would need a chain, a key or a sandbox.
fn check_loadable(program: &Program) -> Result<()> {
    // a secure-zone function holds key material, as a secure block does
    if let Some((name, _)) = uol_core::capability::secure_zone_fn(program) {
        return Err(refuse(
            "UOL-BIND-004",
            &format!("fn {:?} is @zone(secure), and its key material is never held by the bindings", name),
        ));
    }
    for stmt in &program.body {
        match stmt {
            Stmt::Mode(..) | Stmt::Fn { .. } => {}
            Stmt::Let { .. } => {}
            Stmt::Node(node) => {
                return Err(refuse(
                    "UOL-BIND-004",
                    &format!("node {:?} needs a chain, and a bindings module has none", node.name),
                ))
            }
            Stmt::Secure(..) | Stmt::Entropy { .. } => {
                return Err(refuse(
                    "UOL-BIND-004",
                    "a secure zone or entropy produces key material, which the bindings never hold",
                ))
            }
            Stmt::Agent { name, .. } => {
                return Err(refuse(
                    "UOL-BIND-004",
                    &format!("agent {:?} runs in a sandbox the bindings do not start", name),
                ))
            }
            other => {
                return Err(refuse(
                    "UOL-BIND-003",
                    &format!(
                        "a module-level statement runs when the module is imported, and this one has an effect: {}",
                        describe(other)
                    ),
                ))
            }
        }
    }
    if program.mode.as_deref() == Some("sign") {
        return Err(refuse(
            "UOL-BIND-004",
            "mode sign programs sign and broadcast; a bindings module is mode read or mode audit",
        ));
    }
    Ok(())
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

/// Load a module from source. Returns null on failure; the reason is available
/// from [`uol_last_error`].
///
/// # Safety
/// `source` must point at `len` readable bytes.
#[no_mangle]
pub unsafe extern "C" fn uol_module_new(source: *const c_char, len: usize) -> *mut Module {
    LAST.with(|slot| slot.borrow_mut().take());
    if source.is_null() {
        set_last_error(&refuse("UOL-BIND-002", "uol_module_new got a null source"));
        return std::ptr::null_mut();
    }
    let bytes = std::slice::from_raw_parts(source as *const u8, len);
    let text = match std::str::from_utf8(bytes) {
        Ok(t) => t,
        Err(e) => {
            set_last_error(&refuse("UOL-BIND-002", &format!("the source is not UTF-8: {}", e)));
            return std::ptr::null_mut();
        }
    };
    // parse, then apply the bindings' own rules, then the language's checks: a
    // module with a chain is refused as a bindings module (UOL-BIND-004) rather
    // than as a program missing a nodes file, because that is the real reason
    let loaded = on_big_stack(|| -> uol_core::diag::Result<Module> {
        let program = uol_core::parser::parse(text)?;
        check_loadable(&program)?;
        let report = uol_core::sema::check(&program)?;
        let signatures = Interp::signatures(&program);
        let mode = program.mode.clone().unwrap_or_else(|| report.mode.clone());
        Ok(Module { program, mode, signatures })
    });
    match loaded {
        Ok(module) => Box::into_raw(Box::new(module)),
        Err(d) => {
            set_last_error(&d);
            std::ptr::null_mut()
        }
    }
}

/// Run `work` on a thread with the stack the interpreter is sized for
/// (`uol_core::interp::STACK_BYTES`), and wait for it. The caller's thread may
/// have a small stack (a Go or Python thread), and a deep program must be
/// refused with `UOL-PARSE-013` or `UOL-RUN-016` rather than overflow it. If no
/// thread can be started, the work runs on the caller's thread.
fn on_big_stack<T: Send>(work: impl FnOnce() -> T + Send) -> T {
    // the job waits in a slot both threads can reach, so that a thread that
    // cannot be started leaves it here to be run on this one
    let slot = std::sync::Mutex::new(Some(work));
    let ran = std::thread::scope(|scope| {
        let started = std::thread::Builder::new()
            .name("uol-call".to_string())
            .stack_size(uol_core::interp::STACK_BYTES)
            .spawn_scoped(scope, || {
                let job = slot.lock().unwrap_or_else(|e| e.into_inner()).take();
                job.map(|job| job())
            });
        match started {
            Ok(handle) => Some(handle.join()),
            Err(_) => None,
        }
    });
    match ran {
        Some(Ok(Some(value))) => value,
        // a panic inside the interpreter is a bug; carry it to the caller as
        // the same thread would have
        Some(Err(panic)) => std::panic::resume_unwind(panic),
        _ => {
            let job = slot.into_inner().unwrap_or_else(|e| e.into_inner()).take();
            (job.expect("the job did not run on the other thread"))()
        }
    }
}

/// Free a module returned by [`uol_module_new`].
///
/// # Safety
/// `module` must be a pointer this library returned, freed once.
#[no_mangle]
pub unsafe extern "C" fn uol_module_free(module: *mut Module) {
    if !module.is_null() {
        drop(Box::from_raw(module));
    }
}

/// The functions a module exports, as JSON:
/// `[{"name": "add", "params": [{"name": "a", "type": "int"}], "returns": "int"}]`.
///
/// # Safety
/// `module` must be a live pointer from [`uol_module_new`].
#[no_mangle]
pub unsafe extern "C" fn uol_module_functions(module: *mut Module) -> *mut c_char {
    let Some(m) = module.as_ref() else {
        return c_string(error_json(&refuse("UOL-BIND-002", "uol_module_functions got a null module")).to_string());
    };
    let list: Vec<J> = m
        .signatures
        .iter()
        .map(|(name, params, ret)| {
            json!({
                "name": name,
                "params": params
                    .iter()
                    .map(|(p, t)| json!({"name": p, "type": t}))
                    .collect::<Vec<J>>(),
                "returns": ret,
            })
        })
        .collect();
    c_string(json!({"ok": true, "functions": list}).to_string())
}

/// The module's mode (`read`, `sign` or `audit`).
///
/// # Safety
/// `module` must be a live pointer from [`uol_module_new`].
#[no_mangle]
pub unsafe extern "C" fn uol_module_mode(module: *mut Module) -> *mut c_char {
    match module.as_ref() {
        Some(m) => c_string(json!({"ok": true, "mode": m.mode}).to_string()),
        None => c_string(error_json(&refuse("UOL-BIND-002", "uol_module_mode got a null module")).to_string()),
    }
}

/// Call a function by name with a JSON array of arguments.
///
/// Returns JSON: `{"ok": true, "value": ...}` or `{"ok": false, "error": {...}}`.
/// The value is rendered the way UOL renders it (an integral float prints
/// without a fractional part), so a caller that compares output sees what
/// `uol run` would print.
///
/// # Safety
/// `module` must be live; `name` and `args_json` must be NUL-terminated strings.
#[no_mangle]
pub unsafe extern "C" fn uol_module_call(
    module: *mut Module,
    name: *const c_char,
    args_json: *const c_char,
) -> *mut c_char {
    let Some(m) = module.as_ref() else {
        return c_string(error_json(&refuse("UOL-BIND-002", "uol_module_call got a null module")).to_string());
    };
    let Some(fn_name) = as_str(name) else {
        return c_string(error_json(&refuse("UOL-BIND-002", "uol_module_call got a null name")).to_string());
    };
    let Some(args_text) = as_str(args_json) else {
        return c_string(
            error_json(&refuse("UOL-BIND-002", "uol_module_call got null arguments")).to_string(),
        );
    };
    let parsed: J = match serde_json::from_str(args_text) {
        Ok(v) => v,
        Err(e) => {
            return c_string(
                error_json(&refuse("UOL-BIND-001", &format!("the arguments are not JSON: {}", e)))
                    .to_string(),
            )
        }
    };
    let items = match parsed {
        J::Array(items) => items,
        _ => {
            return c_string(
                error_json(&refuse("UOL-BIND-001", "the arguments must be a JSON array")).to_string(),
            )
        }
    };
    let mut values = Vec::with_capacity(items.len());
    for item in &items {
        match value_from_json(item) {
            Ok(v) => values.push(v),
            Err(d) => return c_string(error_json(&d).to_string()),
        }
    }

    let program = &m.program;
    let answer = on_big_stack(move || {
        let mut backend = NoBackend;
        let mut interp = Interp::new(&mut backend, &[]);
        // top-level `let`s establish the module's constants; the load check
        // already refused anything with an effect, so this cannot print or read
        // a chain
        if let Err(d) = interp.run(program) {
            return error_json(&d).to_string();
        }
        match interp.call_values(fn_name, values) {
            Ok(v) => match value_to_json(&v) {
                Ok(j) => json!({"ok": true, "value": j}).to_string(),
                Err(d) => error_json(&d).to_string(),
            },
            Err(d) => error_json(&d).to_string(),
        }
    });
    c_string(answer)
}

/// The last load error, as JSON, or null if the last load succeeded. Consumes
/// the stored error: a second call returns null.
#[no_mangle]
pub extern "C" fn uol_last_error() -> *mut c_char {
    LAST.with(|slot| match slot.borrow_mut().take() {
        Some(d) => c_string(error_json(&d).to_string()),
        None => std::ptr::null_mut(),
    })
}

/// Free a string this library returned.
///
/// # Safety
/// `text` must be a pointer this library returned, freed once.
#[no_mangle]
pub unsafe extern "C" fn uol_string_free(text: *mut c_char) {
    if !text.is_null() {
        drop(CString::from_raw(text));
    }
}

thread_local! {
    static LAST: std::cell::RefCell<Option<Diagnostic>> = const { std::cell::RefCell::new(None) };
}

fn set_last_error(d: &Diagnostic) {
    LAST.with(|slot| *slot.borrow_mut() = Some(d.clone()));
}

/// A JSON value as a UOL value. A JSON number is an Int when it is integral and
/// fits, a Float otherwise; everything else maps one to one.
fn value_from_json(j: &J) -> Result<Value> {
    Ok(match j {
        J::Null => Value::Null,
        J::Bool(b) => Value::Bool(*b),
        J::String(s) => Value::Str(s.clone()),
        J::Number(n) => match n.as_i64() {
            Some(i) => Value::Int(i),
            None => match n.as_f64() {
                Some(f) if f.is_finite() => Value::Float(f),
                _ => {
                    return Err(refuse(
                        "UOL-BIND-001",
                        "a number that is not finite has no UOL value",
                    ))
                }
            },
        },
        J::Array(items) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                out.push(value_from_json(item)?);
            }
            Value::List(out)
        }
        J::Object(map) => {
            let mut out = Vec::with_capacity(map.len());
            for (k, v) in map {
                out.push((k.clone(), value_from_json(v)?));
            }
            Value::Map(out)
        }
    })
}

/// A UOL value as JSON, refusing what has no JSON form.
fn value_to_json(v: &Value) -> Result<J> {
    Ok(match v {
        Value::KeyHandle { .. } => {
            return Err(refuse(
                "UOL-KEY-002",
                "a KeyHandle is opaque and cannot cross the bindings boundary",
            ))
        }
        Value::NodeRef { .. } => {
            return Err(refuse(
                "UOL-BIND-004",
                "a node reference cannot leave a module that has no chain",
            ))
        }
        Value::Float(f) if !f.is_finite() => {
            return Err(refuse(
                "UOL-BIND-001",
                "a float that is not finite has no JSON value",
            ))
        }
        other => other.to_json(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Load a module, or return the refusal code it came back with.
    fn load(source: &str) -> std::result::Result<*mut Module, String> {
        let ptr = unsafe { uol_module_new(source.as_ptr() as *const c_char, source.len()) };
        if !ptr.is_null() {
            return Ok(ptr);
        }
        let text = unsafe {
            let p = uol_last_error();
            assert!(!p.is_null(), "a failed load must leave an error");
            let text = CStr::from_ptr(p).to_str().unwrap().to_string();
            uol_string_free(p);
            text
        };
        let parsed: J = serde_json::from_str(&text).unwrap();
        Err(parsed["error"]["code"].as_str().unwrap_or("UOL-BIND-000").to_string())
    }

    fn call(module: *mut Module, name: &str, args: &str) -> J {
        let c_name = CString::new(name).unwrap();
        let c_args = CString::new(args).unwrap();
        unsafe {
            let p = uol_module_call(module, c_name.as_ptr(), c_args.as_ptr());
            let text = CStr::from_ptr(p).to_str().unwrap().to_string();
            uol_string_free(p);
            serde_json::from_str(&text).unwrap()
        }
    }

    #[test]
    fn a_function_called_through_the_abi_returns_its_value() {
        let module = load("mode audit\nfn add(a: int, b: int) -> int\n  return a + b\nend\n").unwrap();
        let out = call(module, "add", "[2, 3]");
        assert_eq!(out["ok"], json!(true));
        assert_eq!(out["value"], json!(5));
        unsafe { uol_module_free(module) };
    }

    #[test]
    fn a_wrong_arity_keeps_the_interpreters_code() {
        let module = load("mode audit\nfn add(a: int, b: int) -> int\n  return a + b\nend\n").unwrap();
        let out = call(module, "add", "[2]");
        assert_eq!(out["ok"], json!(false));
        assert_eq!(out["error"]["code"], json!("UOL-ARITY-001"));
        unsafe { uol_module_free(module) };
    }

    #[test]
    fn an_unknown_function_keeps_the_interpreters_code() {
        let module = load("mode audit\nfn add(a: int, b: int) -> int\n  return a + b\nend\n").unwrap();
        let out = call(module, "nope", "[]");
        assert_eq!(out["error"]["code"], json!("UOL-NAME-004"));
        unsafe { uol_module_free(module) };
    }

    #[test]
    fn a_module_that_prints_at_the_top_level_is_refused_at_load() {
        let err = load("mode audit\nprint(1)\nfn f() -> int\n  return 1\nend\n").unwrap_err();
        assert_eq!(err, "UOL-BIND-003");
    }

    #[test]
    fn a_module_with_a_node_is_refused_at_load() {
        let err = load(
            "mode audit\nnode eth = rpc(\"http://127.0.0.1:8545\") chain \"eth\"\nfn f() -> int\n  return 1\nend\n",
        )
        .unwrap_err();
        assert_eq!(err, "UOL-BIND-004");
    }

    #[test]
    fn top_level_lets_are_visible_inside_a_call() {
        let module = load("mode audit\nlet base = 40\nfn answer() -> int\n  return base + 2\nend\n").unwrap();
        assert_eq!(call(module, "answer", "[]")["value"], json!(42));
        unsafe { uol_module_free(module) };
    }

    #[test]
    fn a_call_that_needs_the_sidecar_says_so() {
        // `audit(curve)` is a pure-looking builtin that goes to the sidecar, so it
        // is the honest way to prove the bindings have no backend to give it
        let module = load("mode audit\nfn f() -> str\n  return str(audit(\"secp256k1\"))\nend\n").unwrap();
        let out = call(module, "f", "[]");
        assert_eq!(out["error"]["code"], json!("UOL-BIND-005"), "{}", out);
        unsafe { uol_module_free(module) };
    }

    #[test]
    fn strings_and_lists_cross_the_boundary() {
        let module = load(
            "mode audit\nfn shout(s: str) -> str\n  return s\nend\nfn size(xs: list) -> int\n  return len(xs)\nend\n",
        )
        .unwrap();
        assert_eq!(call(module, "shout", "[\"hi\"]")["value"], json!("hi"));
        // len is a pure builtin, so it answers here without the sidecar
        assert_eq!(call(module, "size", "[[1, 2, 3]]")["value"], json!(3));
        unsafe { uol_module_free(module) };
    }
}
