//! `uol-signer`: one JSON request per line on stdin, one JSON answer per line
//! on stdout. The sidecar starts it once and keeps it for its whole run. It
//! opens no file and no socket; it only computes.

use std::io::{BufRead, Write};

// every freed block is wiped: no copy of a request's seed or phrase stays
// readable in the heap after it is dropped
#[global_allocator]
static ALLOC: uol_signer::memory::ZeroOnFree = uol_signer::memory::ZeroOnFree::system();

fn main() {
    uol_signer::memory::harden();
    let stdin = std::io::stdin();
    let stdout = std::io::stdout();
    let mut out = stdout.lock();
    for line in stdin.lock().lines() {
        let line = match line {
            Ok(l) => zeroize::Zeroizing::new(l),
            Err(_) => break,
        };
        if line.trim().is_empty() {
            continue;
        }
        let answer = match serde_json::from_str::<serde_json::Value>(&line) {
            Ok(req) => uol_signer::handle(&req),
            Err(_) => serde_json::json!({ "error": "a request is one JSON object per line" }),
        };
        if writeln!(out, "{}", answer).and_then(|_| out.flush()).is_err() {
            break;
        }
    }
}
