//! `uol explorer`: an explorerlab configuration written from a program's nodes.
//!
//! The nodes a program declares are the nodes it trusts. explorerlab is a block
//! explorer that reads only from nodes its configuration names and holds no key,
//! so the explorer for a program is explorerlab pointed at exactly those nodes.
//! This writes that configuration; it never adds a node, a key or a credential.
//! Credentials stay in explorerlab's own environment (its cookie file or
//! `<CHAIN>_RPC_AUTH`), as they stay in `UOL_RPC_AUTH` for `uol run`.

use serde_json::{json, Map, Value};

use crate::ast::{NodeDecl, Program, Stmt};
use crate::diag::{Diagnostic, Result};

/// UOL's family names and explorerlab's network names, in explorerlab's order.
pub const NETWORKS: &[(&str, &str)] = &[
    ("btc", "bitcoin"),
    ("ltc", "litecoin"),
    ("doge", "dogecoin"),
    ("eth", "ethereum"),
    ("bnb", "bnb"),
    ("polygon", "polygon"),
    ("arbitrum", "arbitrum"),
    ("optimism", "optimism"),
    ("base", "base"),
    ("avalanche", "avalanche"),
    ("sol", "solana"),
];

fn nodes(program: &Program) -> Vec<&NodeDecl> {
    program
        .body
        .iter()
        .filter_map(|s| match s {
            Stmt::Node(n) => Some(n),
            _ => None,
        })
        .collect()
}

/// The explorerlab configuration for `program`. `source` and `sha256` name the
/// program the configuration came from, so the explorer can say so.
pub fn config(program: &Program, source: &str, sha256: &str) -> Result<Value> {
    let declared = nodes(program);
    if declared.is_empty() {
        return Err(Diagnostic::new(
            "UOL-EXPL-001",
            "this program declares no node, so there is nothing for an explorer to read".to_string(),
            1,
            1,
        )
        .with_hint("declare the nodes the explorer should read: node btc = rpc(\"http://127.0.0.1:8332\") chain \"btc-regtest\" network \"regtest\""));
    }
    let mut chains = Map::new();
    let mut seen: Vec<(&str, &NodeDecl)> = Vec::new();
    for node in &declared {
        let family = node.chain.split('-').next().unwrap_or("");
        let network = match NETWORKS.iter().find(|(f, _)| *f == family) {
            Some((_, n)) => *n,
            None => {
                return Err(Diagnostic::new(
                    "UOL-EXPL-002",
                    format!("node {} is on {:?}, a chain explorerlab does not read", node.name, node.chain),
                    node.line.max(1),
                    1,
                ))
            }
        };
        if let Some((_, first)) = seen.iter().find(|(n, _)| *n == network) {
            return Err(Diagnostic::new(
                "UOL-EXPL-003",
                format!(
                    "nodes {} (line {}) and {} are both {}; explorerlab shows one node set per network",
                    first.name, first.line, node.name, network
                ),
                node.line.max(1),
                1,
            )
            .with_hint("give the second node's URLs as the first one's fallback, or write one explorer per program"));
        }
        seen.push((network, node));
        let endpoints: Vec<&String> = node.urls.iter().chain(node.fallback.iter()).collect();
        chains.insert(
            network.to_string(),
            json!({"endpoints": endpoints, "uol_node": node.name, "uol_chain": node.chain}),
        );
    }
    let order: Vec<&str> = NETWORKS.iter().map(|(_, n)| *n).filter(|n| chains.contains_key(*n)).collect();
    Ok(json!({
        "generated_by": {"tool": "uol explorer", "program": source, "sha256": sha256},
        "networks": order,
        "chains": Value::Object(chains),
    }))
}
