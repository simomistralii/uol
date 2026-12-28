//! `uol dap`: a Debug Adapter Protocol server over stdio, so an editor can
//! drive the debugger of `uol dbg --break` (deviations sections 122 and 137).
//!
//! It is the same engine: the interpreter asks a `DebugHook` before each
//! statement, and every value the hook sees went through the interpreter's
//! secret scrubbing, so a phrase or a key bound with `@secret` shows as
//! `[secret]` in variables, in evaluate, in the program's output and in a
//! refusal, as it does in `uol dbg`. There is no second interpreter path.
//!
//! Messages are framed as the language server's are (`Content-Length`), and
//! read by the same reader (`lsp::read_frame`, hardened in section 131).
//!
//! What it does, stated plainly: one program, one thread; line breakpoints
//! (a line with no statement is answered unverified); continue, next, step in,
//! step out, pause (taken before the next statement); the stack of user
//! functions with the line each was called from; two scopes, the names of the
//! innermost frame and the program's top level; values as one line of text,
//! not expandable; evaluate reads a name in sight and nothing else, so no
//! builtin can run from the editor. A refusal is a stop with reason
//! `exception`, then the end of the run. The program's output reaches the
//! editor at each stop and at the end, not line by line as it prints.

use std::cell::RefCell;
use std::collections::{BTreeSet, HashSet};
use std::io::{Read, Write};
use std::rc::Rc;
use std::sync::mpsc;

use serde_json::{json, Value};

use uol_core::ast::{Program, Stmt};
use uol_core::interp::{DebugAction, DebugHook, DebugView, Interp};
use uol_core::nodes::NodeConfig;
use uol_core::sidecar::Backend;

use crate::lsp;

/// One thing read from the client.
pub(crate) enum Incoming {
    Message(Value),
    /// a frame whose body is not JSON: skipped, with a note to the client
    NotJson,
    /// the end of the input, or framing that cannot be read past
    End,
}

/// Where the client's messages come from.
pub(crate) trait Inbox {
    /// the next message, waiting for it
    fn next(&mut self) -> Incoming;
    /// a message that has already arrived, if any; never waits
    fn poll(&mut self) -> Option<Incoming>;
}

fn read_one(input: &mut impl Read) -> Incoming {
    match lsp::read_frame(input) {
        None => Incoming::End,
        Some(body) => match serde_json::from_slice::<Value>(&body) {
            Ok(v) => Incoming::Message(v),
            Err(_) => Incoming::NotJson,
        },
    }
}

/// Messages read on demand from a stream: nothing is read while the program
/// runs, so `pause` is read only at the next stop. The fuzzer and the unit
/// tests use this, because it is deterministic; the `uol` binary does not.
#[allow(dead_code)]
pub(crate) struct Inline<R: Read> {
    pub input: R,
}

impl<R: Read> Inbox for Inline<R> {
    fn next(&mut self) -> Incoming {
        read_one(&mut self.input)
    }
    fn poll(&mut self) -> Option<Incoming> {
        None
    }
}

/// Messages read by a thread of their own, so that a request sent while the
/// program runs (`pause`, `terminate`, `setBreakpoints`) is seen before the
/// next statement. This is what `uol dap` uses on stdin.
pub(crate) struct Threaded {
    rx: mpsc::Receiver<Incoming>,
}

impl Threaded {
    pub(crate) fn spawn<R: Read + Send + 'static>(mut input: R) -> Self {
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || loop {
            let m = read_one(&mut input);
            let end = matches!(m, Incoming::End);
            if tx.send(m).is_err() || end {
                break;
            }
        });
        Threaded { rx }
    }
}

impl Inbox for Threaded {
    fn next(&mut self) -> Incoming {
        self.rx.recv().unwrap_or(Incoming::End)
    }
    fn poll(&mut self) -> Option<Incoming> {
        match self.rx.try_recv() {
            Ok(m) => Some(m),
            Err(mpsc::TryRecvError::Empty) => None,
            Err(mpsc::TryRecvError::Disconnected) => Some(Incoming::End),
        }
    }
}

/// What a launch reads: the program's text, the backend it runs against and
/// its nodes. `uol dap` reads the file named by `program` and starts the
/// sidecar only if the program calls it; the fuzzer gives a fixed program.
pub(crate) struct Loaded {
    pub source: String,
    pub backend: Box<dyn Backend>,
    pub nodes: Vec<NodeConfig>,
}

pub(crate) trait Launcher {
    /// `program` is the launch request's path; `args` the whole of its arguments
    fn load(&mut self, program: &str, args: &Value) -> Result<Loaded, String>;
}

#[derive(Clone, Copy, PartialEq, Debug)]
enum Mode {
    /// stop only at breakpoints
    Run,
    /// stop at the very next statement
    Step,
    /// stop at the next statement at this call depth or an outer one
    Next(usize),
    /// stop at the next statement in an outer call than this depth
    Out(usize),
}

#[derive(Clone, Copy, PartialEq, Debug)]
enum Phase {
    /// no program yet
    Idle,
    /// a program is loaded and checked; it runs at `configurationDone`
    Launched,
    Running,
    Stopped,
    /// the run ended with a refusal, shown as a stop with reason `exception`
    Refused,
    Ended,
}

/// What a request asks of the run.
enum Resume {
    Stay,
    Go(Mode),
    Quit,
    Start,
}

/// The program where it stopped, as the engine showed it.
struct Stop {
    line: usize,
    frames: Vec<String>,
    /// the line running at each depth: below the top, the line of the call
    calls: Vec<usize>,
    names: Vec<(String, String)>,
    outer: usize,
    agent: Option<String>,
}

const THREAD: i64 = 1;

/// The variables reference of each scope. Values are one line of text, so no
/// variable has children and every other reference is 0.
const LOCALS: i64 = 1;
const OUTER: i64 = 2;

struct Session {
    out: Box<dyn Write>,
    inbox: Box<dyn Inbox>,
    launcher: Box<dyn Launcher>,
    seq: i64,
    initialized: bool,
    /// the editor's language (`locale` of `initialize`), and the language a
    /// refusal is explained in: the document's, as the language server does
    client: &'static str,
    lang: &'static str,
    phase: Phase,
    path: String,
    name: String,
    canonical: Option<std::path::PathBuf>,
    /// the lines a breakpoint can hold: those with a statement
    lines: BTreeSet<usize>,
    /// the agents the program declares; any other is a standard agent, whose
    /// lines are those of its own source in the standard library
    agents: HashSet<String>,
    program: Option<Program>,
    loaded: Option<(Box<dyn Backend>, Vec<NodeConfig>)>,
    no_debug: bool,
    breaks: BTreeSet<usize>,
    next_id: i64,
    mode: Mode,
    /// the line of the last stop: a breakpoint does not fire twice in a row on
    /// the same line, as in `uol dbg`
    last: Option<usize>,
    entry: bool,
    pause: bool,
    quit: bool,
    why: &'static str,
    calls: Vec<usize>,
    stop: Option<Stop>,
    refusal: Option<(usize, String)>,
    /// a disconnect, answered once the run has ended
    disconnect: Option<Value>,
    done: bool,
}

impl Session {
    fn send(&mut self, mut v: Value) {
        self.seq += 1;
        v["seq"] = json!(self.seq);
        if lsp::write_message(&mut self.out, &v).is_err() {
            // the client is gone: nothing will read what the program does
            self.quit = true;
            self.done = true;
        }
    }

    fn event(&mut self, event: &str, body: Value) {
        self.send(json!({"type": "event", "event": event, "body": body}));
    }

    fn reply(&mut self, req: &Value, body: Value) {
        self.send(json!({
            "type": "response",
            "request_seq": req.get("seq").cloned().unwrap_or(json!(0)),
            "success": true,
            "command": req.get("command").cloned().unwrap_or(json!("")),
            "body": body
        }));
    }

    fn refuse(&mut self, req: &Value, message: &str) {
        self.send(json!({
            "type": "response",
            "request_seq": req.get("seq").cloned().unwrap_or(json!(0)),
            "success": false,
            "command": req.get("command").cloned().unwrap_or(json!("")),
            "message": message,
            "body": {"error": {"id": 1, "format": message, "showUser": false}}
        }));
    }

    fn output(&mut self, category: &str, lines: Vec<String>) {
        for line in lines {
            self.event("output", json!({"category": category, "output": format!("{}\n", line)}));
        }
    }

    /// A refusal as the run reports it, with what its code means in the
    /// document's language under it when that is French or Arabic.
    fn refusal_text(&self, d: &uol_core::diag::Diagnostic) -> String {
        let text = d.to_string();
        match uol_core::locale::explain(&d.code, self.lang) {
            Some(meaning) => format!("{}\n{}", text, meaning),
            None => text,
        }
    }

    /// Take whatever the client sent while the program runs.
    fn drain(&mut self) {
        while !self.done {
            let Some(m) = self.inbox.poll() else { break };
            match self.take(m) {
                Resume::Quit => self.quit = true,
                Resume::Stay | Resume::Go(_) | Resume::Start => {}
            }
        }
    }

    fn take(&mut self, m: Incoming) -> Resume {
        match m {
            Incoming::Message(v) => self.handle(&v),
            Incoming::NotJson => {
                self.event("output", json!({"category": "stderr",
                    "output": "uol dap: a message whose body is not JSON was skipped\n"}));
                Resume::Stay
            }
            Incoming::End => {
                // the client is gone: end the run and the session
                self.done = true;
                Resume::Quit
            }
        }
    }

    fn handle(&mut self, req: &Value) -> Resume {
        if req.get("type").and_then(|t| t.as_str()) != Some("request") {
            // an event or a response from the client: this adapter sends it
            // no request, so there is nothing to match it with
            return Resume::Stay;
        }
        let command = req.get("command").and_then(|c| c.as_str()).unwrap_or("").to_string();
        let args = req.get("arguments").cloned().unwrap_or(json!({}));
        let stopped = self.phase == Phase::Stopped;
        let refused = self.phase == Phase::Refused;
        match command.as_str() {
            "initialize" => {
                if self.initialized {
                    self.refuse(req, "initialize was already received");
                    return Resume::Stay;
                }
                self.initialized = true;
                self.client = lsp::client_language(args.get("locale").and_then(|l| l.as_str()));
                // only what is implemented is advertised
                self.reply(req, json!({
                    "supportsConfigurationDoneRequest": true,
                    "supportsEvaluateForHovers": true,
                    "supportsTerminateRequest": true,
                    "supportsConditionalBreakpoints": false,
                    "supportsHitConditionalBreakpoints": false,
                    "supportsFunctionBreakpoints": false,
                    "supportsSetVariable": false,
                    "supportsStepBack": false,
                    "supportsRestartRequest": false,
                    "supportsExceptionInfoRequest": false,
                    "supportsSteppingGranularity": false,
                    "supportsLogPoints": false,
                    "exceptionBreakpointFilters": []
                }));
            }
            "launch" => return self.launch(req, &args),
            "attach" => self.refuse(req, "uol dap launches a program; it does not attach to one"),
            "setBreakpoints" => self.set_breakpoints(req, &args),
            "setExceptionBreakpoints" => {
                // a refusal always stops the run; there is nothing to choose
                if self.phase == Phase::Idle {
                    self.refuse(req, "no program is launched yet");
                } else {
                    self.reply(req, json!({"breakpoints": []}));
                }
            }
            "configurationDone" => {
                if self.phase != Phase::Launched {
                    self.refuse(req, "configurationDone comes once, after launch");
                    return Resume::Stay;
                }
                self.reply(req, json!({}));
                return Resume::Start;
            }
            "threads" => {
                let threads = match self.phase {
                    Phase::Idle | Phase::Ended => json!([]),
                    _ => json!([{"id": THREAD, "name": "main"}]),
                };
                self.reply(req, json!({"threads": threads}));
            }
            "stackTrace" => {
                if stopped {
                    let frames = self.frames();
                    let total = frames.len();
                    let start = args.get("startFrame").and_then(|v| v.as_u64()).unwrap_or(0) as usize;
                    let levels = args.get("levels").and_then(|v| v.as_u64()).unwrap_or(0) as usize;
                    let end = if levels == 0 { total } else { start.saturating_add(levels).min(total) };
                    let shown: Vec<Value> = frames.into_iter().skip(start).take(end.saturating_sub(start)).collect();
                    self.reply(req, json!({"stackFrames": shown, "totalFrames": total}));
                } else if refused {
                    let line = self.refusal.as_ref().map(|r| r.0).unwrap_or(0);
                    let frame = json!({"id": 0, "name": "refused", "line": line, "column": 1,
                                       "source": self.source()});
                    self.reply(req, json!({"stackFrames": [frame], "totalFrames": 1}));
                } else {
                    self.refuse(req, "the program is not stopped");
                }
            }
            "scopes" => {
                if stopped {
                    let scopes = self.scopes(args.get("frameId").and_then(|v| v.as_i64()).unwrap_or(-1));
                    self.reply(req, json!({"scopes": scopes}));
                } else if refused {
                    // the run has unwound: no names are in sight any more
                    self.reply(req, json!({"scopes": []}));
                } else {
                    self.refuse(req, "the program is not stopped");
                }
            }
            "variables" => {
                if stopped {
                    let r = args.get("variablesReference").and_then(|v| v.as_i64()).unwrap_or(0);
                    let vars = self.variables(r);
                    self.reply(req, json!({"variables": vars}));
                } else if refused {
                    self.reply(req, json!({"variables": []}));
                } else {
                    self.refuse(req, "the program is not stopped");
                }
            }
            "evaluate" => self.evaluate(req, &args),
            "continue" | "next" | "stepIn" | "stepOut" => {
                if stopped {
                    let depth = self.stop.as_ref().map(|s| s.frames.len()).unwrap_or(0);
                    let mode = match command.as_str() {
                        "continue" => Mode::Run,
                        "next" => Mode::Next(depth),
                        "stepIn" => Mode::Step,
                        _ => Mode::Out(depth),
                    };
                    let body = if command == "continue" { json!({"allThreadsContinued": true}) } else { json!({}) };
                    self.reply(req, body);
                    return Resume::Go(mode);
                } else if refused {
                    // past a refusal there is only the end of the run
                    self.reply(req, json!({}));
                    return Resume::Quit;
                } else {
                    self.refuse(req, "the program is not stopped");
                }
            }
            "pause" => match self.phase {
                Phase::Running => {
                    self.pause = true;
                    self.reply(req, json!({}));
                }
                Phase::Stopped | Phase::Refused => self.reply(req, json!({})),
                _ => self.refuse(req, "the program is not running"),
            },
            "terminate" => match self.phase {
                Phase::Running | Phase::Stopped | Phase::Refused => {
                    self.reply(req, json!({}));
                    return Resume::Quit;
                }
                Phase::Launched => {
                    self.reply(req, json!({}));
                    self.program = None;
                    self.loaded = None;
                    self.phase = Phase::Ended;
                    self.event("terminated", json!({}));
                }
                Phase::Idle | Phase::Ended => self.reply(req, json!({})),
            },
            "disconnect" => match self.phase {
                Phase::Running | Phase::Stopped | Phase::Refused => {
                    self.disconnect = Some(req.clone());
                    return Resume::Quit;
                }
                _ => {
                    self.reply(req, json!({}));
                    self.done = true;
                    return Resume::Quit;
                }
            },
            "" => self.refuse(req, "a request needs a command"),
            other => {
                let message = format!("uol dap does not implement the request {:?}", other);
                self.refuse(req, &message);
            }
        }
        Resume::Stay
    }

    fn launch(&mut self, req: &Value, args: &Value) -> Resume {
        if self.phase != Phase::Idle {
            self.refuse(req, "a program is already launched; uol dap debugs one program per session");
            return Resume::Stay;
        }
        let Some(path) = args.get("program").and_then(|p| p.as_str()).map(|p| p.to_string()) else {
            self.refuse(req, "launch needs program: the path of a .uol file");
            return Resume::Stay;
        };
        let loaded = match self.launcher.load(&path, args) {
            Ok(l) => l,
            Err(e) => {
                self.refuse(req, &e);
                return Resume::Stay;
            }
        };
        self.lang = lsp::language_for(&loaded.source, self.client);
        let program = match uol_core::analyze(&loaded.source) {
            Ok((p, _)) => p,
            Err(d) => {
                let text = self.refusal_text(&d);
                self.refuse(req, &text);
                return Resume::Stay;
            }
        };
        // the program as written, without the standard agents `analyze` adds:
        // its lines are the ones a breakpoint can name
        if let Ok(own) = uol_core::parser::parse(&loaded.source) {
            statement_lines(&own.body, &mut self.lines);
            for s in &own.body {
                if let Stmt::Agent { name, .. } = s {
                    self.agents.insert(name.clone());
                }
            }
        }
        self.canonical = std::fs::canonicalize(&path).ok();
        self.name = std::path::Path::new(&path)
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_else(|| path.clone());
        self.path = self.canonical.as_ref().map(|c| c.to_string_lossy().to_string()).unwrap_or(path);
        self.no_debug = args.get("noDebug").and_then(|v| v.as_bool()).unwrap_or(false);
        self.entry = args.get("stopOnEntry").and_then(|v| v.as_bool()).unwrap_or(false) && !self.no_debug;
        self.program = Some(program);
        self.loaded = Some((loaded.backend, loaded.nodes));
        self.phase = Phase::Launched;
        self.reply(req, json!({}));
        // ready for setBreakpoints and configurationDone
        self.event("initialized", json!({}));
        Resume::Stay
    }

    fn source(&self) -> Value {
        json!({"name": self.name, "path": self.path})
    }

    /// Whether a breakpoint request names the launched program.
    fn is_program(&self, source: &Value) -> bool {
        let Some(path) = source.get("path").and_then(|p| p.as_str()) else {
            // a source with no path can only mean the one program there is
            return true;
        };
        if path == self.path {
            return true;
        }
        match (&self.canonical, std::fs::canonicalize(path)) {
            (Some(a), Ok(b)) => *a == b,
            _ => false,
        }
    }

    fn set_breakpoints(&mut self, req: &Value, args: &Value) {
        if self.phase == Phase::Idle {
            self.refuse(req, "no program is launched yet: breakpoints are set after launch, when the adapter sends initialized");
            return;
        }
        let mut wanted: Vec<usize> = Vec::new();
        if let Some(bps) = args.get("breakpoints").and_then(|b| b.as_array()) {
            for b in bps {
                wanted.push(b.get("line").and_then(|l| l.as_u64()).unwrap_or(0) as usize);
            }
        } else if let Some(lines) = args.get("lines").and_then(|b| b.as_array()) {
            for l in lines {
                wanted.push(l.as_u64().unwrap_or(0) as usize);
            }
        }
        let ours = self.is_program(args.get("source").unwrap_or(&Value::Null));
        let mut answer = Vec::new();
        let mut breaks = BTreeSet::new();
        for line in wanted {
            self.next_id += 1;
            let id = self.next_id;
            if !ours {
                answer.push(json!({"id": id, "verified": false, "line": line,
                    "message": format!("uol dap debugs one file, the launched program {}", self.name)}));
            } else if self.lines.contains(&line) {
                breaks.insert(line);
                answer.push(json!({"id": id, "verified": true, "line": line, "source": self.source()}));
            } else {
                answer.push(json!({"id": id, "verified": false, "line": line,
                    "message": format!("line {} holds no statement; a breakpoint stops before a statement", line)}));
            }
        }
        // setBreakpoints replaces every breakpoint of its source
        if ours {
            self.breaks = breaks;
        }
        self.reply(req, json!({"breakpoints": answer}));
    }

    fn frames(&self) -> Vec<Value> {
        let Some(stop) = &self.stop else { return Vec::new() };
        let depth = stop.frames.len();
        let mut out = Vec::new();
        for k in (0..=depth).rev() {
            let base = if k == 0 { "program".to_string() } else { stop.frames[k - 1].clone() };
            let line = if k == depth { stop.line } else { stop.calls.get(k).copied().unwrap_or(0) };
            let mut frame = json!({"id": k as i64, "name": base, "line": line, "column": 1, "source": self.source()});
            if k == depth {
                if let Some(agent) = &stop.agent {
                    if self.agents.contains(agent) {
                        frame["name"] = json!(format!("{} (agent {})", frame["name"].as_str().unwrap_or(""), agent));
                    } else {
                        // a standard agent's lines are those of its own source
                        frame["name"] = json!(format!("standard agent {}", agent));
                        frame["presentationHint"] = json!("subtle");
                        if let Some(o) = frame.as_object_mut() {
                            o.remove("source");
                        }
                    }
                }
            }
            out.push(frame);
        }
        out
    }

    fn scopes(&self, frame: i64) -> Vec<Value> {
        let Some(stop) = &self.stop else { return Vec::new() };
        let top = stop.frames.len() as i64;
        let outer = match &stop.agent {
            Some(a) => format!("Agent {}", a),
            None => "Globals".to_string(),
        };
        let inner = stop.names.len() - stop.outer.min(stop.names.len());
        let mut out = Vec::new();
        // the engine shows the names in sight where the program stopped: the
        // innermost frame's, and the outermost scope; a caller's own names are
        // set aside during a call (section 119), so an outer frame shows only
        // the outermost scope
        if frame == top || frame < 0 {
            out.push(json!({"name": "Locals", "presentationHint": "locals", "variablesReference": LOCALS,
                            "namedVariables": inner, "expensive": false}));
        }
        out.push(json!({"name": outer, "variablesReference": OUTER, "namedVariables": stop.outer, "expensive": false}));
        out
    }

    fn variables(&self, reference: i64) -> Vec<Value> {
        let Some(stop) = &self.stop else { return Vec::new() };
        let split = stop.names.len() - stop.outer.min(stop.names.len());
        let names: &[(String, String)] = match reference {
            LOCALS => &stop.names[..split],
            OUTER => &stop.names[split..],
            _ => &[],
        };
        names
            .iter()
            .map(|(n, v)| json!({"name": n, "value": v, "variablesReference": 0}))
            .collect()
    }

    fn evaluate(&mut self, req: &Value, args: &Value) {
        let expr = args.get("expression").and_then(|e| e.as_str()).unwrap_or("").trim().to_string();
        match self.phase {
            Phase::Stopped => {}
            Phase::Refused => {
                self.refuse(req, "the run ended with a refusal; no names are in sight");
                return;
            }
            _ => {
                self.refuse(req, "the program is not stopped");
                return;
            }
        }
        // a name, and only a name: evaluating an expression could call a
        // builtin (a node, the signer) from the editor
        let is_name = !expr.is_empty()
            && expr.chars().all(|c| c.is_alphanumeric() || c == '_')
            && !expr.chars().next().map(|c| c.is_ascii_digit()).unwrap_or(true);
        if !is_name {
            self.refuse(req, "evaluate reads one name in sight; it does not run expressions");
            return;
        }
        let found = self
            .stop
            .as_ref()
            .and_then(|s| s.names.iter().find(|(n, _)| *n == expr).map(|(_, v)| v.clone()));
        match found {
            Some(value) => self.reply(req, json!({"result": value, "variablesReference": 0})),
            None => {
                let message = format!("{} is not a name in sight here", expr);
                self.refuse(req, &message);
            }
        }
    }

    /// The end of the run: what is left of the output, the exit code, and the
    /// answer to a disconnect that waited for it.
    fn finish(&mut self, code: i32) {
        self.phase = Phase::Ended;
        self.stop = None;
        self.refusal = None;
        self.event("exited", json!({"exitCode": code}));
        self.event("terminated", json!({}));
        if let Some(req) = self.disconnect.take() {
            self.reply(&req, json!({}));
            self.done = true;
        }
    }
}

/// Every line that holds a statement the debugger is asked about: all but a
/// function's own declaration line, in every block.
fn statement_lines(stmts: &[Stmt], out: &mut BTreeSet<usize>) {
    for s in stmts {
        if !matches!(s, Stmt::Fn { .. }) {
            out.insert(s.line());
        }
        match s {
            Stmt::If { then_body, else_body, .. } => {
                statement_lines(then_body, out);
                statement_lines(else_body, out);
            }
            Stmt::While { body, .. } | Stmt::For { body, .. } | Stmt::Fn { body, .. } | Stmt::Agent { body, .. } => {
                statement_lines(body, out)
            }
            Stmt::Secure(body, _) => statement_lines(body, out),
            Stmt::Try { body, handler, .. } => {
                statement_lines(body, out);
                statement_lines(handler, out);
            }
            _ => {}
        }
    }
}

/// The engine's hook: the session, shared with the loop that started the run.
struct Hook(Rc<RefCell<Session>>);

impl DebugHook for Hook {
    fn wants(&mut self, line: usize, depth: usize) -> bool {
        let mut s = self.0.borrow_mut();
        s.calls.truncate(depth + 1);
        while s.calls.len() <= depth {
            s.calls.push(0);
        }
        s.calls[depth] = line;
        s.drain();
        if s.quit {
            return true;
        }
        if s.entry {
            s.why = "entry";
            return true;
        }
        if s.pause {
            s.why = "pause";
            return true;
        }
        let stepped = match s.mode {
            Mode::Run => false,
            Mode::Step => true,
            Mode::Next(at) => depth <= at,
            Mode::Out(at) => depth < at,
        };
        let hit = s.breaks.contains(&line) && s.last != Some(line);
        if !stepped && !hit && s.last != Some(line) {
            s.last = None;
        }
        s.why = if stepped { "step" } else { "breakpoint" };
        stepped || hit
    }

    fn stop(&mut self, view: &DebugView) -> DebugAction {
        let mut s = self.0.borrow_mut();
        if s.quit {
            return DebugAction::Quit;
        }
        s.entry = false;
        s.pause = false;
        s.last = Some(view.line);
        s.output("stdout", view.output.clone());
        let mut calls = s.calls.clone();
        calls.truncate(view.frames.len() + 1);
        s.stop = Some(Stop {
            line: view.line,
            frames: view.frames.clone(),
            calls,
            names: view.names.clone(),
            outer: view.outer,
            agent: view.agent.clone(),
        });
        s.phase = Phase::Stopped;
        let reason = s.why;
        let mut body = json!({"reason": reason, "threadId": THREAD, "allThreadsStopped": true});
        if reason == "breakpoint" {
            body["description"] = json!(format!("breakpoint at line {}", view.line));
        }
        s.event("stopped", body);
        loop {
            if s.done || s.quit {
                s.stop = None;
                return DebugAction::Quit;
            }
            let m = s.inbox.next();
            match s.take(m) {
                Resume::Stay | Resume::Start => {}
                Resume::Go(mode) => {
                    s.mode = mode;
                    s.stop = None;
                    s.phase = Phase::Running;
                    return DebugAction::Continue;
                }
                Resume::Quit => {
                    s.quit = true;
                    s.stop = None;
                    return DebugAction::Quit;
                }
            }
        }
    }
}

/// Run the launched program to its end, with the hook unless `noDebug`.
fn run(session: &Rc<RefCell<Session>>) {
    let (program, loaded, no_debug) = {
        let mut s = session.borrow_mut();
        let (Some(program), Some(loaded)) = (s.program.take(), s.loaded.take()) else { return };
        s.phase = Phase::Running;
        s.mode = Mode::Run;
        (program, loaded, s.no_debug)
    };
    let (mut backend, nodes) = loaded;
    let (result, output) = {
        let mut interp = Interp::new(&mut *backend, &nodes);
        if !no_debug {
            interp.debugger = Some(Box::new(Hook(session.clone())));
        }
        let result = interp.run(&program);
        // the program's output that no stop has shown, scrubbed as at a stop
        let output = interp.unshown_output();
        interp.debugger = None;
        (result, output)
    };
    drop(backend);
    let mut s = session.borrow_mut();
    s.stop = None;
    s.output("stdout", output);
    match result {
        Ok(()) => s.finish(0),
        // ended from the editor, as `quit` ends `uol dbg`
        Err(d) if d.code == "UOL-DBG-001" => s.finish(0),
        Err(d) => {
            let text = s.refusal_text(&d);
            s.output("stderr", vec![text.clone()]);
            if no_debug || s.quit || s.done {
                s.finish(1);
                return;
            }
            s.refusal = Some((d.line, text.clone()));
            s.phase = Phase::Refused;
            s.event("stopped", json!({
                "reason": "exception",
                "description": format!("{}: {}", d.code, d.message),
                "text": text,
                "threadId": THREAD,
                "allThreadsStopped": true
            }));
            // the editor shows where; any resume, or the end of the session,
            // ends the run
            loop {
                if s.done {
                    break;
                }
                let m = s.inbox.next();
                match s.take(m) {
                    Resume::Go(_) | Resume::Quit => break,
                    Resume::Stay | Resume::Start => {}
                }
            }
            s.finish(1);
        }
    }
}

/// The adapter over any inbox and writer: `uol dap` gives it stdin on a thread
/// of its own and stdout, the fuzzer (crates/uol-covfuzz) a byte string.
pub(crate) fn serve(inbox: Box<dyn Inbox>, out: Box<dyn Write>, launcher: Box<dyn Launcher>) -> Result<(), String> {
    let session = Rc::new(RefCell::new(Session {
        out,
        inbox,
        launcher,
        seq: 0,
        initialized: false,
        client: "en",
        lang: "en",
        phase: Phase::Idle,
        path: String::new(),
        name: String::new(),
        canonical: None,
        lines: BTreeSet::new(),
        agents: HashSet::new(),
        program: None,
        loaded: None,
        no_debug: false,
        breaks: BTreeSet::new(),
        next_id: 0,
        mode: Mode::Run,
        last: None,
        entry: false,
        pause: false,
        quit: false,
        why: "step",
        calls: Vec::new(),
        stop: None,
        refusal: None,
        disconnect: None,
        done: false,
    }));
    loop {
        let start = {
            let mut s = session.borrow_mut();
            if s.done {
                break;
            }
            let m = s.inbox.next();
            matches!(s.take(m), Resume::Start)
        };
        if start {
            run(&session);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use uol_core::diag::Diagnostic;

    struct Fake;
    impl Backend for Fake {
        fn call(&mut self, method: &str, _params: Value) -> uol_core::diag::Result<Value> {
            match method {
                "crypto.mnemonic" => Ok(json!({"mnemonic": PHRASE})),
                other => Err(Diagnostic::new("UOL-BIND-005", format!("no backend for {}", other), 1, 1)),
            }
        }
    }

    const PHRASE: &str = "abandon ability able about above absent absorb abstract absurd abuse access accident";

    struct Fixed(&'static str);
    impl Launcher for Fixed {
        fn load(&mut self, _program: &str, _args: &Value) -> Result<Loaded, String> {
            Ok(Loaded { source: self.0.to_string(), backend: Box::new(Fake), nodes: Vec::new() })
        }
    }

    #[derive(Clone)]
    struct Shared(Rc<RefCell<Vec<u8>>>);
    impl Write for Shared {
        fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
            self.0.borrow_mut().extend_from_slice(b);
            Ok(b.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    fn frame(v: Value) -> Vec<u8> {
        let b = v.to_string();
        let mut out = format!("Content-Length: {}\r\n\r\n", b.len()).into_bytes();
        out.extend_from_slice(b.as_bytes());
        out
    }

    fn req(seq: i64, command: &str, args: Value) -> Vec<u8> {
        frame(json!({"seq": seq, "type": "request", "command": command, "arguments": args}))
    }

    /// Run a whole session given as bytes and read back every message sent.
    fn session(source: &'static str, input: Vec<u8>) -> Vec<Value> {
        let buf = Shared(Rc::new(RefCell::new(Vec::new())));
        serve(Box::new(Inline { input: std::io::Cursor::new(input) }), Box::new(buf.clone()), Box::new(Fixed(source)))
            .unwrap();
        let bytes = buf.0.borrow().clone();
        let mut cursor = &bytes[..];
        let mut out = Vec::new();
        while let Some(body) = lsp::read_frame(&mut cursor) {
            out.push(serde_json::from_slice(&body).unwrap());
        }
        out
    }

    fn response<'a>(msgs: &'a [Value], seq: i64) -> &'a Value {
        msgs.iter()
            .find(|m| m["type"] == "response" && m["request_seq"] == seq)
            .unwrap_or_else(|| panic!("no response to {}: {:#?}", seq, msgs))
    }

    fn events<'a>(msgs: &'a [Value], name: &str) -> Vec<&'a Value> {
        msgs.iter().filter(|m| m["type"] == "event" && m["event"] == name).collect()
    }

    const LOOP: &str = "mode audit\nfn square(n: int) -> int\n  let r = n * n\n  return r\nend\nlet total = 0\nlet i = 1\nwhile i < 4 do\n  total = total + square(i)\n  i = i + 1\nend\nprint(total)\n";

    #[test]
    fn a_session_stops_steps_and_ends() {
        let mut input = Vec::new();
        input.extend(req(1, "initialize", json!({"adapterID": "uol", "locale": "en-US"})));
        input.extend(req(2, "launch", json!({"program": "p.uol", "stopOnEntry": true})));
        input.extend(req(3, "setBreakpoints", json!({"source": {}, "breakpoints": [{"line": 9}, {"line": 5}]})));
        input.extend(req(4, "configurationDone", json!({})));
        input.extend(req(5, "continue", json!({"threadId": 1})));
        input.extend(req(6, "stackTrace", json!({"threadId": 1})));
        input.extend(req(7, "scopes", json!({"frameId": 0})));
        input.extend(req(8, "variables", json!({"variablesReference": 2})));
        input.extend(req(9, "stepIn", json!({"threadId": 1})));
        input.extend(req(10, "stackTrace", json!({"threadId": 1})));
        input.extend(req(11, "evaluate", json!({"expression": "n"})));
        input.extend(req(12, "stepOut", json!({"threadId": 1})));
        input.extend(req(13, "setBreakpoints", json!({"source": {}, "breakpoints": []})));
        input.extend(req(14, "continue", json!({"threadId": 1})));
        input.extend(req(15, "disconnect", json!({})));
        let msgs = session(LOOP, input);
        let caps = &response(&msgs, 1)["body"];
        assert_eq!(caps["supportsConfigurationDoneRequest"], true);
        assert_eq!(caps["supportsStepBack"], false);
        assert_eq!(events(&msgs, "initialized").len(), 1);
        let bps = &response(&msgs, 3)["body"]["breakpoints"];
        assert_eq!(bps[0]["verified"], true);
        assert_eq!(bps[1]["verified"], false);
        let stops = events(&msgs, "stopped");
        assert_eq!(stops[0]["body"]["reason"], "entry");
        assert_eq!(stops[1]["body"]["reason"], "breakpoint");
        let frames = &response(&msgs, 6)["body"]["stackFrames"];
        assert_eq!(frames[0]["line"], 9);
        let vars = &response(&msgs, 8)["body"]["variables"];
        assert!(vars.as_array().unwrap().iter().any(|v| v["name"] == "total" && v["value"] == "0"));
        let frames = &response(&msgs, 10)["body"]["stackFrames"];
        assert_eq!(frames[0]["name"], "square");
        assert_eq!(frames[0]["line"], 3);
        assert_eq!(frames[1]["name"], "program");
        assert_eq!(frames[1]["line"], 9);
        assert_eq!(response(&msgs, 11)["body"]["result"], "1");
        assert_eq!(stops[3]["body"]["reason"], "step");
        let out: Vec<_> = events(&msgs, "output").iter().map(|e| e["body"]["output"].clone()).collect();
        assert!(out.contains(&json!("14\n")), "{:?}", out);
        assert_eq!(events(&msgs, "exited")[0]["body"]["exitCode"], 0);
        assert_eq!(events(&msgs, "terminated").len(), 1);
        assert_eq!(response(&msgs, 15)["success"], true);
    }

    #[test]
    fn no_secret_leaves_through_the_adapter() {
        let src = "mode sign\n@test-only entropy deterministic(\"dap\")\nsecure {\n  @secret let s = mnemonic()\n  let y = s + \"!\"\n  print(y)\n  let z = int(s)\n}\n";
        let mut input = Vec::new();
        input.extend(req(1, "initialize", json!({})));
        input.extend(req(2, "launch", json!({"program": "p.uol"})));
        input.extend(req(3, "setBreakpoints", json!({"source": {}, "breakpoints": [{"line": 7}]})));
        input.extend(req(4, "configurationDone", json!({})));
        input.extend(req(5, "scopes", json!({"frameId": 0})));
        input.extend(req(6, "variables", json!({"variablesReference": 1})));
        input.extend(req(7, "variables", json!({"variablesReference": 2})));
        input.extend(req(8, "evaluate", json!({"expression": "s"})));
        input.extend(req(9, "evaluate", json!({"expression": "y", "context": "hover"})));
        input.extend(req(10, "continue", json!({"threadId": 1})));
        input.extend(req(11, "stackTrace", json!({"threadId": 1})));
        input.extend(req(12, "continue", json!({"threadId": 1})));
        input.extend(req(13, "disconnect", json!({})));
        let msgs = session(src, input);
        assert_eq!(response(&msgs, 8)["body"]["result"], "[secret]");
        assert_eq!(response(&msgs, 9)["body"]["result"], "[secret]!");
        let stops = events(&msgs, "stopped");
        assert_eq!(stops.last().unwrap()["body"]["reason"], "exception");
        assert!(stops.last().unwrap()["body"]["description"].as_str().unwrap().starts_with("UOL-RUN-010"));
        let all = serde_json::to_string(&msgs).unwrap();
        assert!(all.contains("[secret]!"));
        assert!(!all.contains(PHRASE));
        assert!(!all.contains("abandon ability"));
        assert_eq!(events(&msgs, "exited")[0]["body"]["exitCode"], 1);
    }

    #[test]
    fn malformed_and_early_requests_never_crash() {
        let mut input = Vec::new();
        input.extend(req(1, "stackTrace", json!({})));
        input.extend(req(2, "continue", json!({})));
        input.extend(req(3, "setBreakpoints", json!({"breakpoints": [{"line": 1}]})));
        input.extend(req(4, "frobnicate", json!({})));
        input.extend(frame(json!({"seq": 5, "type": "request"})));
        input.extend(b"Content-Length: 5\r\n\r\nnope!".to_vec());
        input.extend(frame(json!([1, 2, 3])));
        input.extend(req(6, "launch", json!({})));
        input.extend(req(7, "evaluate", json!({"expression": "x"})));
        input.extend(b"Content-Length: 99999999999999\r\n\r\n".to_vec());
        let msgs = session(LOOP, input);
        for seq in [1, 2, 3, 4, 5, 6, 7] {
            assert_eq!(response(&msgs, seq)["success"], false, "{}", seq);
        }
        assert!(response(&msgs, 4)["message"].as_str().unwrap().contains("frobnicate"));
        assert_eq!(events(&msgs, "output").len(), 1);
    }

    #[test]
    fn a_refused_launch_names_its_code() {
        let mut input = Vec::new();
        input.extend(req(1, "initialize", json!({"locale": "fr-FR"})));
        input.extend(req(2, "launch", json!({"program": "p.uol"})));
        let msgs = session("let x = \n", input);
        let r = response(&msgs, 2);
        assert_eq!(r["success"], false);
        assert!(r["message"].as_str().unwrap().contains("UOL-"));
        assert!(events(&msgs, "initialized").is_empty());
    }

    #[test]
    fn evaluate_reads_a_name_and_runs_nothing() {
        let mut input = Vec::new();
        input.extend(req(1, "initialize", json!({})));
        input.extend(req(2, "launch", json!({"program": "p.uol", "stopOnEntry": true})));
        input.extend(req(3, "configurationDone", json!({})));
        input.extend(req(4, "evaluate", json!({"expression": "mnemonic()"})));
        input.extend(req(5, "evaluate", json!({"expression": "total"})));
        input.extend(req(6, "pause", json!({})));
        input.extend(req(7, "next", json!({"threadId": 1})));
        input.extend(req(8, "terminate", json!({})));
        input.extend(req(9, "disconnect", json!({})));
        let msgs = session(LOOP, input);
        assert_eq!(response(&msgs, 4)["success"], false);
        assert_eq!(response(&msgs, 5)["success"], false);
        assert_eq!(response(&msgs, 6)["success"], true);
        assert_eq!(events(&msgs, "stopped").len(), 2);
        assert_eq!(events(&msgs, "exited")[0]["body"]["exitCode"], 0);
        assert!(!events(&msgs, "output").iter().any(|e| e["body"]["output"] == "14\n"));
        assert_eq!(response(&msgs, 9)["success"], true);
    }
}
