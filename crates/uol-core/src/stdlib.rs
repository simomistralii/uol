//! Agents that ship with UOL, written in UOL.
//!
//! The specification's crypto agents are ordinary agents: they are parsed and
//! checked by the same passes as a program's own, run in the same sandbox with
//! the same budget and mode ceiling, and are added to a program only when it
//! spawns one by name without declaring an agent of that name itself. So a
//! program that spawns one carries its body in its AST, and a `--json` dump or
//! `uol check` shows exactly what runs.

use crate::ast::{Program, Stmt};
use crate::diag::Result;

/// (canonical name, French, Arabic, source)
const AGENTS: &[(&str, &str, &str, &str)] = &[
    ("reorg_guardian", "gardien_reorg", "حارس_إعادة_التنظيم", include_str!("stdlib/reorg_guardian.uol")),
    ("scam_detector", "détecteur_arnaque", "كاشف_الاحتيال", include_str!("stdlib/scam_detector.uol")),
    ("pqc_migrator", "migrateur_pqc", "مهاجر_ما_بعد_الكم", include_str!("stdlib/pqc_migrator.uol")),
    ("audit_curve", "auditer_courbe", "دقق_المنحنى", include_str!("stdlib/audit_curve.uol")),
    ("detect_attack", "détecter_attaque", "اكشف_الهجوم", include_str!("stdlib/detect_attack.uol")),
    ("propose_patch", "proposer_correctif", "اقترح_رقعة", include_str!("stdlib/propose_patch.uol")),
    // `watch` is also a builtin: its three spellings are one keyword, which the
    // parser reads as this agent's name after `agent` and `spawn`
    ("watch", "surveiller", "راقب", include_str!("stdlib/watch.uol")),
];

/// The canonical name of a shipped agent, from any of its names; any other
/// name is returned as it is.
pub fn canonical_agent(name: &str) -> String {
    for (en, fr, ar, _) in AGENTS {
        if name == *en || name == *fr || name == *ar {
            return en.to_string();
        }
    }
    name.to_string()
}

/// The names of the shipped agents.
pub fn agent_names() -> Vec<&'static str> {
    AGENTS.iter().map(|a| a.0).collect()
}

/// The source of a shipped agent.
pub fn agent_source(name: &str) -> Option<&'static str> {
    AGENTS.iter().find(|a| a.0 == name).map(|a| a.3)
}

/// Add the shipped agents a program spawns and does not declare.
pub fn add_agents(program: &mut Program) -> Result<()> {
    let declared: Vec<String> = program
        .body
        .iter()
        .filter_map(|s| match s {
            Stmt::Agent { name, .. } => Some(name.clone()),
            _ => None,
        })
        .collect();
    let mut spawned = Vec::new();
    spawns(&program.to_json(), &mut spawned);
    for name in spawned {
        if declared.contains(&name) {
            continue;
        }
        if let Some(src) = agent_source(&name) {
            let lib = crate::parser::parse(src)?;
            for s in lib.body {
                if matches!(&s, Stmt::Agent { name: n, .. } if *n == name) {
                    program.body.insert(0, s);
                }
            }
        }
    }
    Ok(())
}

/// Every agent name a spawn names, once, in the order they appear.
fn spawns(j: &serde_json::Value, out: &mut Vec<String>) {
    match j {
        serde_json::Value::Object(m) => {
            if m.get("kind").and_then(|k| k.as_str()) == Some("spawn") {
                if let Some(name) = m.get("agent").and_then(|a| a.as_str()) {
                    if !out.iter().any(|n| n == name) {
                        out.push(name.to_string());
                    }
                }
            }
            m.values().for_each(|v| spawns(v, out));
        }
        serde_json::Value::Array(items) => items.iter().for_each(|v| spawns(v, out)),
        _ => {}
    }
}
