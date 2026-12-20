//! The JSON-RPC boundary to the Python sidecar. The core never holds a private
//! key: it asks for a derivation, an address or a signature and gets the answer.

use std::io::{BufRead, BufReader, Write};
use std::path::Path;
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};

use serde_json::{json, Value as J};

use crate::diag::{Diagnostic, Result};

pub trait Backend {
    fn call(&mut self, method: &str, params: J) -> Result<J>;
}

pub struct Sidecar {
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
    next_id: u64,
    script: String,
}

impl Sidecar {
    pub fn spawn(script: &Path) -> Result<Self> {
        let mut cmd = Command::new("python3");
        cmd.arg(script);
        // Every derivation and signature goes to uol-signer (k256 and
        // ed25519-dalek). It is built next to this binary; tell the sidecar
        // where, unless the caller already did.
        if std::env::var_os("UOL_SIGNER").is_none() {
            if let Some(dir) = std::env::current_exe().ok().and_then(|p| p.parent().map(|d| d.to_path_buf())) {
                let signer = dir.join(if cfg!(windows) { "uol-signer.exe" } else { "uol-signer" });
                if signer.is_file() {
                    cmd.env("UOL_SIGNER", signer);
                }
            }
        }
        let mut child = cmd
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .map_err(|e| {
                Diagnostic::new(
                    "UOL-RPC-001",
                    format!("could not start the sidecar ({}): {}", script.display(), e),
                    0,
                    0,
                )
                .with_hint("pass --sidecar /path/to/sidecar/uol_sidecar.py or set UOL_SIDECAR")
            })?;
        let stdin = child.stdin.take().expect("piped stdin");
        let stdout = BufReader::new(child.stdout.take().expect("piped stdout"));
        let mut sc = Sidecar { child, stdin, stdout, next_id: 1, script: script.display().to_string() };
        // handshake: fail early and loudly if the sidecar is broken
        sc.call("health", json!({}))?;
        Ok(sc)
    }

    pub fn script(&self) -> &str {
        &self.script
    }
}

impl Backend for Sidecar {
    fn call(&mut self, method: &str, params: J) -> Result<J> {
        let id = self.next_id;
        self.next_id += 1;
        let request = json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params});
        let line = serde_json::to_string(&request).map_err(|e| {
            Diagnostic::new("UOL-RPC-002", format!("could not encode request: {}", e), 0, 0)
        })?;
        writeln!(self.stdin, "{}", line)
            .and_then(|_| self.stdin.flush())
            .map_err(|e| Diagnostic::new("UOL-RPC-003", format!("sidecar is not accepting input: {}", e), 0, 0))?;
        let mut response = String::new();
        let read = self
            .stdout
            .read_line(&mut response)
            .map_err(|e| Diagnostic::new("UOL-RPC-004", format!("sidecar read failed: {}", e), 0, 0))?;
        if read == 0 {
            return Err(Diagnostic::new(
                "UOL-RPC-005",
                "the sidecar exited without answering".to_string(),
                0,
                0,
            ));
        }
        let parsed: J = serde_json::from_str(&response).map_err(|e| {
            Diagnostic::new("UOL-RPC-006", format!("sidecar sent a non-JSON line: {}", e), 0, 0)
        })?;
        if let Some(err) = parsed.get("error") {
            let msg = err.get("message").and_then(|m| m.as_str()).unwrap_or("unknown sidecar error");
            return Err(Diagnostic::new(
                "UOL-RPC-007",
                format!("{} refused: {}", method, msg),
                0,
                0,
            ));
        }
        Ok(parsed.get("result").cloned().unwrap_or(J::Null))
    }
}

impl Drop for Sidecar {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}
