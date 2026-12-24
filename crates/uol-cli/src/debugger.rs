//! `uol dbg --break N`: a debugger driven from standard input.
//!
//! The program stops before each line given with `--break`, and before the
//! next statement after `step` or `next`. At a stop it reads one command per
//! line until one of them resumes the program. Every value it shows went
//! through the interpreter's secret scrubbing, so a phrase or a key bound with
//! `@secret` prints as `[secret]` here as it does in a trace.
//!
//! Commands:
//!   continue, c         run to the next breakpoint
//!   step, s             stop before the next statement, inside a call too
//!   next, n             stop before the next statement in this function or an outer one
//!   print NAME, p NAME  the value of a name in sight
//!   locals, l           every name in sight, innermost first
//!   where, w            the line and the functions running
//!   break N, b N        add a breakpoint before line N
//!   delete N, d N       remove it
//!   quit, q             stop the run here
//!   help, h             this list
//!
//! At the end of standard input the program runs to its end, so a script of
//! commands piped in never leaves the debugger waiting.

use std::collections::BTreeSet;
use std::io::{BufRead, Write};

use uol_core::interp::{DebugAction, DebugHook, DebugView};

enum Mode {
    /// stop only at breakpoints
    Run,
    /// stop at the very next statement
    Step,
    /// stop at the next statement at this call depth or an outer one
    Next(usize),
}

pub struct Console {
    breaks: BTreeSet<usize>,
    mode: Mode,
    /// the line of the last stop: a breakpoint does not fire twice in a row
    /// on the same line, as it would when `next` lands back on it
    last: Option<usize>,
    input: Box<dyn BufRead>,
    ended: bool,
}

const HELP: &str = "commands: continue (c), step (s), next (n), print NAME (p), locals (l), where (w), break N (b), delete N (d), quit (q)";

impl Console {
    pub fn new(breaks: Vec<usize>) -> Self {
        Console {
            breaks: breaks.into_iter().collect(),
            mode: Mode::Run,
            last: None,
            input: Box::new(std::io::BufReader::new(std::io::stdin())),
            ended: false,
        }
    }

    fn read(&mut self) -> Option<String> {
        if self.ended {
            return None;
        }
        print!("(uol dbg) ");
        let _ = std::io::stdout().flush();
        let mut line = String::new();
        match self.input.read_line(&mut line) {
            Ok(0) | Err(_) => {
                self.ended = true;
                println!();
                None
            }
            Ok(_) => {
                let line = line.trim().to_string();
                println!("{}", line);
                Some(line)
            }
        }
    }
}

impl DebugHook for Console {
    fn wants(&mut self, line: usize, depth: usize) -> bool {
        let stop = match self.mode {
            Mode::Step => true,
            Mode::Next(at) => depth <= at,
            Mode::Run => self.breaks.contains(&line) && self.last != Some(line),
        };
        if !stop && self.last != Some(line) {
            self.last = None;
        }
        stop
    }

    fn stop(&mut self, view: &DebugView) -> DebugAction {
        self.last = Some(view.line);
        for line in &view.output {
            println!("out: {}", line);
        }
        let reason = if self.breaks.contains(&view.line) && matches!(self.mode, Mode::Run) {
            "breakpoint"
        } else {
            "step"
        };
        println!("stopped at line {} ({}){}", view.line, reason, frames(view));
        loop {
            let Some(command) = self.read() else {
                // the input ended: let the program finish
                self.mode = Mode::Run;
                self.breaks.clear();
                return DebugAction::Continue;
            };
            let mut words = command.split_whitespace();
            let verb = words.next().unwrap_or("");
            let arg = words.next();
            match verb {
                "" => {}
                "c" | "continue" => {
                    self.mode = Mode::Run;
                    return DebugAction::Continue;
                }
                "s" | "step" => {
                    self.mode = Mode::Step;
                    return DebugAction::Continue;
                }
                "n" | "next" => {
                    self.mode = Mode::Next(view.frames.len());
                    return DebugAction::Continue;
                }
                "q" | "quit" => return DebugAction::Quit,
                "p" | "print" => match arg {
                    Some(name) => match view.names.iter().find(|(n, _)| n == name) {
                        Some((_, value)) => println!("{} = {}", name, value),
                        None => println!("{} is not a name in sight here", name),
                    },
                    None => println!("print takes a name: p total"),
                },
                "l" | "locals" => {
                    if view.names.is_empty() {
                        println!("no names in sight yet");
                    }
                    for (name, value) in &view.names {
                        println!("{} = {}", name, value);
                    }
                }
                "w" | "where" => println!("line {}{}", view.line, frames(view)),
                "b" | "break" => match arg.and_then(|a| a.parse::<usize>().ok()) {
                    Some(n) => {
                        self.breaks.insert(n);
                        println!("breakpoint at line {}", n);
                    }
                    None => println!("break takes a line number: b 12"),
                },
                "d" | "delete" => match arg.and_then(|a| a.parse::<usize>().ok()) {
                    Some(n) => {
                        if self.breaks.remove(&n) {
                            println!("no breakpoint at line {} any more", n);
                        } else {
                            println!("there was no breakpoint at line {}", n);
                        }
                    }
                    None => println!("delete takes a line number: d 12"),
                },
                "h" | "help" => println!("{}", HELP),
                other => println!("unknown command {:?}; {}", other, HELP),
            }
        }
    }
}

fn frames(view: &DebugView) -> String {
    if view.frames.is_empty() {
        String::new()
    } else {
        format!(", in {}", view.frames.join(" > "))
    }
}
