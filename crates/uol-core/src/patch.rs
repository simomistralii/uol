//! Mechanical repairs a program can be offered, never applied for it.
//!
//! `patch(source)` checks a program the way `uol check` does and, for the few
//! refusals that have one repair that keeps the program's meaning, writes that
//! repair and checks again. Everything else is left for the person, with the
//! refusal that stopped it:
//!
//! - no `mode` (`UOL-MODE-001`): `mode read` is added, the mode with the least
//!   power; a program that needs more is refused by the next check and says so;
//! - an EVM address with no checksum (`UOL-ADDR-003`): the literal is replaced
//!   by the same address with its EIP-55 checksum, which the refusal names;
//! - credentials inside an endpoint (`UOL-SEC-001`): they are removed from the
//!   URL, and the change says where they belong (UOL_RPC_AUTH), without
//!   repeating them.
//!
//! A failed checksum (`UOL-ADDR-004`) is never repaired: one wrong character is
//! what a typo or a poisoned address looks like, and only the person can say
//! which address they meant.

use serde_json::{json, Value};

const MAX_ROUNDS: usize = 8;

/// The first string the message quotes, as Rust's debug format writes it.
fn first_quoted(message: &str) -> Option<String> {
    let start = message.find('"')? + 1;
    let rest = &message[start..];
    let end = rest.find('"')?;
    Some(rest[..end].to_string())
}

fn strip_userinfo(url: &str) -> Option<String> {
    let (scheme, rest) = url.split_once("://")?;
    let (authority, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, ""),
    };
    let at = authority.rfind('@')?;
    Some(format!("{}://{}{}", scheme, &authority[at + 1..], path))
}

/// Replace a string literal everywhere it is written as one.
fn replace_literal(src: &str, from: &str, to: &str) -> Option<String> {
    let quoted = format!("\"{}\"", from);
    if !src.contains(&quoted) {
        return None;
    }
    Some(src.replace(&quoted, &format!("\"{}\"", to)))
}

pub fn propose(source: &str) -> Value {
    let mut src = source.to_string();
    let mut changes: Vec<String> = Vec::new();
    let mut first: Option<Value> = None;
    for _ in 0..MAX_ROUNDS {
        let d = match crate::analyze(&src) {
            Ok(_) => {
                return json!({"ok": true, "changed": !changes.is_empty(), "source": src,
                              "changes": changes, "found": first, "remaining": null});
            }
            Err(d) => d,
        };
        let refusal = json!({"code": d.code, "message": d.message, "line": d.line, "hint": d.hint});
        if first.is_none() {
            first = Some(refusal.clone());
        }
        let fixed = match d.code {
            "UOL-MODE-001" => {
                changes.push("added `mode read`, the mode with the least power; a program that signs needs `mode sign`, which is yours to choose".to_string());
                Some(format!("mode read\n{}", src))
            }
            "UOL-ADDR-003" => match (first_quoted(&d.message), d.message.rsplit("write ").next()) {
                (Some(bare), Some(good)) if good.starts_with("0x") && good.len() == 42 => {
                    replace_literal(&src, &bare, good.trim()).map(|s| {
                        changes.push(format!("wrote {} with its EIP-55 checksum: {}", bare, good.trim()));
                        s
                    })
                }
                _ => None,
            },
            "UOL-SEC-001" => match first_quoted(&d.message) {
                Some(url) => strip_userinfo(&url).and_then(|clean| {
                    replace_literal(&src, &url, &clean).map(|s| {
                        changes.push(format!(
                            "removed the credentials from the endpoint {}; give them to UOL through UOL_RPC_AUTH instead",
                            clean
                        ));
                        s
                    })
                }),
                None => None,
            },
            _ => None,
        };
        match fixed {
            Some(next) if next != src => src = next,
            _ => {
                return json!({"ok": false, "changed": !changes.is_empty(), "source": src,
                              "changes": changes, "found": first, "remaining": refusal});
            }
        }
    }
    json!({"ok": false, "changed": !changes.is_empty(), "source": src, "changes": changes, "found": first,
           "remaining": {"code": null, "message": "more refusals than one round of repairs covers"}})
}
