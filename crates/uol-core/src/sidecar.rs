//! The JSON-RPC boundary to the Python sidecar. The core never holds a private
//! key: it asks for a derivation, an address or a signature and gets the answer.
//!
//! The signer (`uol-signer`) runs in this process. A BIP-39 phrase the program
//! holds is turned into a seed here and kept here: the sidecar receives a
//! handle that names the seed (`{"seed": "s…"}`), never the phrase, and asks
//! this process for each operation on it, on the same pipe, before it answers.
//! New phrases are made here too. `UOL_SIGNER=python` keeps the old path, where
//! the sidecar's Python reference sees the phrase, for the tests that compare.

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
    /// phrases stay in this process: the sidecar gets seed handles
    sealed: bool,
    /// one open seed per phrase, so a loop that signs does not open a seed each time
    seeds: Vec<(zeroize::Zeroizing<String>, String)>,
}

impl Sidecar {
    pub fn spawn(script: &Path) -> Result<Self> {
        let mut cmd = Command::new("python3");
        cmd.arg(script);
        // Every derivation and signature goes to uol-signer (k256 and
        // ed25519-dalek). It is built next to this binary; tell the sidecar
        // where, unless the caller already did.
        // The signer is this process: the sidecar sends each signer request
        // back on the pipe (UOL_SIGNER=uol). UOL_SIGNER=python keeps the
        // reference path, which sees the phrase.
        let sealed = std::env::var("UOL_SIGNER").map(|v| v != "python").unwrap_or(true);
        if sealed {
            cmd.env("UOL_SIGNER", "uol");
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
        let mut sc = Sidecar {
            child,
            stdin,
            stdout,
            next_id: 1,
            script: script.display().to_string(),
            sealed,
            seeds: Vec::new(),
        };
        // handshake: fail early and loudly if the sidecar is broken
        sc.call("health", json!({}))?;
        Ok(sc)
    }

    pub fn script(&self) -> &str {
        &self.script
    }

    /// The handle of the seed of a phrase, opened in this process once.
    fn seal(&mut self, method: &str, phrase: &str) -> Result<J> {
        if !uol_signer::bip39::valid(phrase) {
            return Err(Diagnostic::new(
                "UOL-RPC-007",
                format!("{} refused: ValueError: invalid BIP-39 mnemonic (checksum or wordlist failure)", method),
                0,
                0,
            ));
        }
        let key = zeroize::Zeroizing::new(phrase.to_string());
        if let Some((_, h)) = self.seeds.iter().find(|(p, _)| *p == key) {
            return Ok(json!({ "seed": h }));
        }
        let seed = uol_signer::bip39_seed(phrase, "");
        let handle = uol_signer::open_seed(seed).map_err(|e| match e.strip_prefix("UOL-KEY-017: ") {
            // UOL_REQUIRE_MLOCK=1 and the seed would sit in memory that is not locked
            Some(why) => Diagnostic::new("UOL-KEY-017", format!("the signer holds no seed: {}", why), 0, 0)
                .with_hint("raise the locked-memory limit (ulimit -l, or LimitMEMLOCK= in a systemd unit), or run without --require-locked-memory"),
            None => Diagnostic::new("UOL-KEY-012", format!("uol-signer refused: {}", e), 0, 0),
        })?;
        self.seeds.push((key, handle.clone()));
        Ok(json!({ "seed": handle }))
    }

    /// Every phrase in a request, replaced by the handle of its seed.
    fn seal_params(&mut self, method: &str, params: &mut J) -> Result<()> {
        let names: &[&str] = if method == "wallet.rotate" { &["mnemonic", "old", "new"] } else { &["mnemonic"] };
        for name in names {
            let sealed = match params.get(*name) {
                Some(J::String(p)) => {
                    let p = zeroize::Zeroizing::new(p.clone());
                    self.seal(method, &p)?
                }
                Some(J::Array(items)) => {
                    let mut out = Vec::new();
                    for item in items.clone() {
                        match item {
                            J::String(p) => {
                                let p = zeroize::Zeroizing::new(p);
                                out.push(self.seal(method, &p)?)
                            }
                            other => out.push(other),
                        }
                    }
                    J::Array(out)
                }
                _ => continue,
            };
            params[*name] = sealed;
        }
        Ok(())
    }

    /// A new phrase, made here from the declared source; the sidecar only logs it happened.
    fn generate(&mut self, params: &J) -> Result<J> {
        let answer = uol_signer::handle(&json!({"op": "generate", "words": params["words"], "source": params["source"]}));
        if let Some(e) = answer.get("error").and_then(|e| e.as_str()) {
            return Err(Diagnostic::new("UOL-RPC-007", format!("crypto.mnemonic refused: EntropyRefused: {}", e), 0, 0));
        }
        let phrase = answer["mnemonic"].as_str().unwrap_or("").to_string();
        let words = phrase.split_whitespace().count();
        self.exchange("crypto.generated", json!({"words": words, "source": params["source"]}))?;
        Ok(json!({"mnemonic": phrase, "words": words, "language": "english"}))
    }

    fn exchange(&mut self, method: &str, params: J) -> Result<J> {
        let id = self.next_id;
        self.next_id += 1;
        let request = json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params});
        let line = serde_json::to_string(&request).map_err(|e| {
            Diagnostic::new("UOL-RPC-002", format!("could not encode request: {}", e), 0, 0)
        })?;
        writeln!(self.stdin, "{}", line)
            .and_then(|_| self.stdin.flush())
            .map_err(|e| Diagnostic::new("UOL-RPC-003", format!("sidecar is not accepting input: {}", e), 0, 0))?;
        let parsed: J = loop {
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
            let line: J = serde_json::from_str(&response).map_err(|e| {
                Diagnostic::new("UOL-RPC-006", format!("sidecar sent a non-JSON line: {}", e), 0, 0)
            })?;
            match line.get("signer") {
                // the sidecar asks the signer, which is this process, and waits
                Some(req) if self.sealed => {
                    let answer = uol_signer::handle(req);
                    writeln!(self.stdin, "{}", answer).and_then(|_| self.stdin.flush()).map_err(|e| {
                        Diagnostic::new("UOL-RPC-003", format!("sidecar is not accepting input: {}", e), 0, 0)
                    })?;
                }
                _ => break line,
            }
        };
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

impl Backend for Sidecar {
    fn call(&mut self, method: &str, mut params: J) -> Result<J> {
        if method.starts_with("pqbox.") {
            // post-quantum boxes are made and opened here, by the signer: the
            // vault's phrase and the text never reach the sidecar
            return pqbox(method, &params);
        }
        if self.sealed {
            if method == "crypto.mnemonic" {
                return self.generate(&params);
            }
            if method.starts_with("shamir.") {
                return backup(method, &params);
            }
            self.seal_params(method, &mut params)?;
        }
        self.exchange(method, params)
    }
}

impl Drop for Sidecar {
    fn drop(&mut self) {
        for (_, handle) in std::mem::take(&mut self.seeds) {
            let _ = uol_signer::close_seed(&handle);
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn pqbox(method: &str, params: &J) -> Result<J> {
    let s = |k: &str| zeroize::Zeroizing::new(params.get(k).and_then(|p| p.as_str()).unwrap_or("").to_string());
    let (phrase, passphrase) = (s("phrase"), s("passphrase"));
    let out = match method {
        "pqbox.key" => uol_signer::pqbox::key(&phrase, &passphrase),
        "pqbox.seal" => uol_signer::pqbox::seal(&s("public"), &s("text")),
        "pqbox.open" => uol_signer::pqbox::open(&phrase, &passphrase, &s("box")),
        other => Err(format!("unknown method {:?}", other)),
    };
    out.map_err(|e| Diagnostic::new("UOL-RPC-007", format!("{} refused: ValueError: {}", method, e), 0, 0))
}

/// Shamir backups are made and read here, by the signer, so that neither the
/// phrase nor the shares reach the sidecar.
fn backup(method: &str, params: &J) -> Result<J> {
    let passphrase = params.get("passphrase").and_then(|p| p.as_str()).unwrap_or("");
    let phrase = zeroize::Zeroizing::new(params.get("phrase").and_then(|p| p.as_str()).unwrap_or("").to_string());
    let out = match method {
        "shamir.split" => uol_signer::backup::split(
            &phrase,
            params.get("threshold").and_then(|v| v.as_i64()).unwrap_or(0),
            params.get("count").and_then(|v| v.as_i64()).unwrap_or(0),
            passphrase,
        ),
        "shamir.guardians" => uol_signer::backup::guardians(&phrase, &params["plan"], passphrase),
        "shamir.combine" => uol_signer::backup::combine(&params["shares"], passphrase),
        other => Err(format!("unknown method {:?}", other)),
    };
    out.map_err(|e| Diagnostic::new("UOL-RPC-007", format!("{} refused: ValueError: {}", method, e), 0, 0))
}
