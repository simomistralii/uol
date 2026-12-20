//! Minimal reader for the `nodes.toml` shape UOL documents:
//!
//! ```toml
//! [node.eth]
//! chain = "eth"
//! network = "devnet"
//! urls = ["http://127.0.0.1:8545"]
//! fallback = ["http://127.0.0.1:8546"]
//! ```

use std::collections::HashMap;

use crate::diag::{Diagnostic, Result};

#[derive(Clone, Debug, PartialEq)]
pub struct NodeConfig {
    pub name: String,
    pub chain: String,
    pub network: String,
    pub urls: Vec<String>,
    pub fallback: Vec<String>,
}

pub fn parse(src: &str) -> Result<Vec<NodeConfig>> {
    let mut out: HashMap<String, NodeConfig> = HashMap::new();
    let mut current: Option<String> = None;
    for (idx, raw) in src.lines().enumerate() {
        let line = raw.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            let inner = &line[1..line.len() - 1];
            let name = inner.strip_prefix("node.").ok_or_else(|| {
                Diagnostic::new(
                    "UOL-CFG-001",
                    format!("unsupported table {:?}; only [node.<name>] is understood", inner),
                    idx + 1,
                    1,
                )
            })?;
            out.insert(
                name.to_string(),
                NodeConfig {
                    name: name.to_string(),
                    chain: String::new(),
                    network: String::new(),
                    urls: Vec::new(),
                    fallback: Vec::new(),
                },
            );
            current = Some(name.to_string());
            continue;
        }
        let (key, value) = line.split_once('=').ok_or_else(|| {
            Diagnostic::new("UOL-CFG-002", format!("expected key = value, got {:?}", line), idx + 1, 1)
        })?;
        let name = current.clone().ok_or_else(|| {
            Diagnostic::new("UOL-CFG-003", "key outside a [node.<name>] table", idx + 1, 1)
        })?;
        let entry = out.get_mut(&name).expect("table created above");
        let key = key.trim();
        let value = value.trim();
        match key {
            "chain" => entry.chain = unquote(value),
            "network" => entry.network = unquote(value),
            "urls" => entry.urls = string_array(value, idx + 1)?,
            "fallback" => entry.fallback = string_array(value, idx + 1)?,
            other => {
                return Err(Diagnostic::new(
                    "UOL-CFG-004",
                    format!("unknown key {:?} in [node.{}]", other, name),
                    idx + 1,
                    1,
                ))
            }
        }
    }
    let mut nodes: Vec<NodeConfig> = out.into_values().collect();
    nodes.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(nodes)
}

fn unquote(v: &str) -> String {
    v.trim().trim_matches('"').trim_matches('\'').to_string()
}

fn string_array(v: &str, line: usize) -> Result<Vec<String>> {
    let v = v.trim();
    if !v.starts_with('[') || !v.ends_with(']') {
        return Err(Diagnostic::new("UOL-CFG-005", format!("expected an array, got {:?}", v), line, 1));
    }
    let inner = &v[1..v.len() - 1];
    Ok(inner
        .split(',')
        .map(|s| unquote(s.trim()))
        .filter(|s| !s.is_empty())
        .collect())
}
