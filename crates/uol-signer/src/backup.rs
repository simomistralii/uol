//! Shamir backups of a BIP-39 phrase (SLIP-39), made and read in the signer,
//! so that neither the phrase nor its shares cross into the Python sidecar.
//! The rules and the messages are those the sidecar applied before.

use serde_json::{json, Value as J};
use zeroize::Zeroizing;

use crate::{bip39, handle};

const MAX_NAME: usize = 32;

fn err(code: &str, msg: impl Into<String>) -> String {
    format!("{}: {}", code, msg.into())
}

fn random(n: usize) -> Result<Zeroizing<Vec<u8>>, String> {
    let mut out = Zeroizing::new(vec![0u8; n]);
    getrandom::getrandom(&mut out[..]).map_err(|e| format!("the operating system gave no randomness: {}", e))?;
    Ok(out)
}

fn entropy_hex(phrase: &str) -> Result<Zeroizing<String>, String> {
    if !phrase.is_ascii() {
        return Err(err("UOL-SHARE-001", "the phrase to split is not a valid BIP-39 phrase (word, count or checksum)"));
    }
    let e = bip39::entropy(phrase)
        .ok_or_else(|| err("UOL-SHARE-001", "the phrase to split is not a valid BIP-39 phrase (word, count or checksum)"))?;
    Ok(Zeroizing::new(crate::hex(&e)))
}

fn signer(req: J, code: &str) -> Result<J, String> {
    let out = handle(&req);
    match out.get("error").and_then(|e| e.as_str()) {
        Some(e) => Err(err(code, format!("uol-signer refused: {}", e))),
        None => Ok(out),
    }
}

fn int(v: Option<&J>) -> Option<i64> {
    match v {
        Some(J::Number(n)) => n.as_i64(),
        _ => None,
    }
}

/// Any `threshold` of `count` shares give the phrase back.
pub fn split(phrase: &str, threshold: i64, count: i64, passphrase: &str) -> Result<J, String> {
    if !(1 <= threshold && threshold <= count && count <= 16) {
        return Err(err("UOL-SHARE-002", format!("a threshold of 1 to {} and a count of up to 16 shares", count)));
    }
    if threshold == 1 && count > 1 {
        return Err(err(
            "UOL-SHARE-002",
            "a threshold of 1 with several shares would make each share the whole secret; keep the phrase itself, or ask for at least 2",
        ));
    }
    let secret = entropy_hex(phrase)?;
    let pool = random(4096)?;
    let out = signer(
        json!({"op": "slip39_split", "secret": &*secret, "random": crate::hex(&pool), "passphrase": passphrase,
               "group_threshold": 1, "groups": [[threshold, count]], "iteration_exponent": 1, "extendable": true}),
        "UOL-SHARE-002",
    )?;
    let shares = out["groups"][0].clone();
    // every share set is read back before it is handed out
    let first: Vec<J> = shares.as_array().map(|a| a[..threshold as usize].to_vec()).unwrap_or_default();
    let back = combine(&J::Array(first), passphrase)?;
    if back["phrase"].as_str() != Some(phrase.split_whitespace().collect::<Vec<_>>().join(" ").as_str()) {
        return Err(err("UOL-SHARE-002", "the shares just made do not give the phrase back"));
    }
    Ok(json!({"shares": shares, "threshold": threshold, "count": count, "scheme": "slip-0039"}))
}

/// Social recovery: `threshold` members of each of any `need` groups give the phrase back.
pub fn guardians(phrase: &str, plan: &J, passphrase: &str) -> Result<J, String> {
    let groups = plan.get("groups").and_then(|g| g.as_array()).ok_or_else(|| {
        err("UOL-SHARE-004", "a guardian plan is {\"need\": k, \"groups\": [{\"name\", \"threshold\", \"count\"}, ...]}")
    })?;
    if !(1..=16).contains(&groups.len()) {
        return Err(err("UOL-SHARE-004", "a plan has 1 to 16 groups"));
    }
    let need = int(plan.get("need")).filter(|n| (1..=groups.len() as i64).contains(n)).ok_or_else(|| {
        err("UOL-SHARE-004", format!("\"need\" is how many groups recover the phrase: 1 to {}", groups.len()))
    })?;
    let mut names: Vec<String> = Vec::new();
    let mut shape: Vec<(i64, i64)> = Vec::new();
    for g in groups {
        if !g.is_object() {
            return Err(err("UOL-SHARE-004", "each group is {\"name\", \"threshold\", \"count\"}"));
        }
        let name = match g.get("name").and_then(|n| n.as_str()) {
            Some(n) if (1..=MAX_NAME).contains(&n.chars().count()) && !names.iter().any(|x| x == n) => n.to_string(),
            _ => return Err(err("UOL-SHARE-004", format!("each group has its own name, 1 to {} characters", MAX_NAME))),
        };
        let (t, n) = match (int(g.get("threshold")), int(g.get("count"))) {
            (Some(t), Some(n)) if 1 <= t && t <= n && n <= 16 => (t, n),
            _ => {
                return Err(err(
                    "UOL-SHARE-004",
                    format!("group {:?}: a threshold of 1 to its count, and at most 16 members", name),
                ))
            }
        };
        if t == 1 && n > 1 {
            return Err(err(
                "UOL-SHARE-004",
                format!(
                    "group {:?}: a threshold of 1 with several members would give each member the whole group; give it one member, or a threshold of 2 or more",
                    name
                ),
            ));
        }
        names.push(name);
        shape.push((t, n));
    }
    let secret = entropy_hex(phrase)?;
    let pool = random(16384)?;
    let groups_json: Vec<J> = shape.iter().map(|(t, n)| json!([t, n])).collect();
    let out = signer(
        json!({"op": "slip39_split", "secret": &*secret, "random": crate::hex(&pool), "passphrase": passphrase,
               "group_threshold": need, "groups": groups_json, "iteration_exponent": 1, "extendable": true}),
        "UOL-SHARE-004",
    )?;
    let made = out["groups"].as_array().cloned().unwrap_or_default();
    // the smallest recovery is read back before anything is handed out
    let mut order: Vec<usize> = (0..shape.len()).collect();
    order.sort_by_key(|&i| shape[i].0);
    let mut pick = Vec::new();
    for &i in order.iter().take(need as usize) {
        if let Some(list) = made.get(i).and_then(|g| g.as_array()) {
            pick.extend(list.iter().take(shape[i].0 as usize).cloned());
        }
    }
    let back = combine(&J::Array(pick), passphrase)?;
    if back["phrase"].as_str() != Some(phrase.split_whitespace().collect::<Vec<_>>().join(" ").as_str()) {
        return Err(err("UOL-SHARE-004", "the shares just made do not give the phrase back"));
    }
    let groups_out: Vec<J> = (0..shape.len())
        .map(|i| json!({"name": names[i], "threshold": shape[i].0, "count": shape[i].1, "shares": made[i]}))
        .collect();
    Ok(json!({"need": need, "scheme": "slip-0039", "groups": groups_out}))
}

/// The phrase that enough shares give back.
pub fn combine(shares: &J, passphrase: &str) -> Result<J, String> {
    let list = shares
        .as_array()
        .filter(|a| a.iter().all(|s| s.is_string()))
        .ok_or_else(|| err("UOL-SHARE-002", "shares are a list of SLIP-39 mnemonics"))?;
    let out = signer(json!({"op": "slip39_combine", "mnemonics": list, "passphrase": passphrase}), "UOL-SHARE-002")?;
    let secret = crate::unhex(out["secret"].as_str().unwrap_or(""))?;
    let phrase = bip39::phrase_of(&secret).map_err(|_| {
        err(
            "UOL-SHARE-002",
            format!("these shares hold a {}-byte secret, which is not a BIP-39 phrase's entropy", secret.len()),
        )
    })?;
    let words = phrase.split_whitespace().count();
    Ok(json!({"phrase": &*phrase, "words": words}))
}
