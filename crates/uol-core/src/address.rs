//! Address validation, statically, for addresses written as literals.
//!
//! The same rules as `sidecar/uol_address.py`, which is the runtime authority
//! for every address, literal or computed. This module lets the compiler refuse
//! a malformed or wrong-network address before a program runs at all:
//!
//! * Bitcoin family (btc, ltc, doge): Bech32 for witness version 0, Bech32m for
//!   version 1 (BIP-173, BIP-350), with the human-readable part of the chain's
//!   network; Base58Check with that network's version bytes.
//! * EVM family: `0x` and 40 hex digits; a mixed-case address must match its
//!   EIP-55 checksum, and a destination of a signature must carry one.
//! * Solana: Base58 that decodes to exactly 32 bytes.

use sha2::{Digest, Sha256};

/// What a valid address is.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Checked {
    pub family: &'static str,
    pub network: Option<&'static str>,
    pub kind: &'static str,
}

/// A refusal: the code and the message, without a position (the caller has it).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Refused {
    pub code: &'static str,
    pub message: String,
}

fn refuse(code: &'static str, message: String) -> Refused {
    Refused { code, message }
}

const CHARSET: &str = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";
const B58: &str = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
const BECH32: u32 = 1;
const BECH32M: u32 = 0x2bc8_30a3;
const EVM: &[&str] = &["eth", "bnb", "polygon", "arbitrum", "optimism", "base", "avalanche"];

/// (network, bech32 hrp, p2pkh versions, p2sh versions)
type Params = (&'static str, Option<&'static str>, &'static [u8], &'static [u8]);

fn bitcoin_params(family: &str) -> Option<&'static [Params]> {
    const BTC: &[Params] = &[
        ("mainnet", Some("bc"), &[0x00], &[0x05]),
        ("testnet", Some("tb"), &[0x6f], &[0xc4]),
        ("regtest", Some("bcrt"), &[0x6f], &[0xc4]),
    ];
    const LTC: &[Params] = &[
        ("mainnet", Some("ltc"), &[0x30], &[0x32, 0x05]),
        ("testnet", Some("tltc"), &[0x6f], &[0x3a, 0xc4]),
        ("regtest", Some("rltc"), &[0x6f], &[0x3a, 0xc4]),
    ];
    const DOGE: &[Params] = &[
        ("mainnet", None, &[0x1e], &[0x16]),
        ("testnet", None, &[0x71], &[0xc4]),
        ("regtest", None, &[0x6f], &[0xc4]),
    ];
    match family {
        "btc" => Some(BTC),
        "ltc" => Some(LTC),
        "doge" => Some(DOGE),
        _ => None,
    }
}

/// `btc-regtest` -> ("btc", Some("regtest")); a bare family has no network.
pub fn split_chain(chain: &str) -> (String, Option<String>) {
    let c = chain.trim().to_lowercase();
    match c.split_once('-') {
        Some((f, n)) if !n.is_empty() => (f.to_string(), Some(n.to_string())),
        Some((f, _)) => (f.to_string(), None),
        None => (c, None),
    }
}

// ---------------------------------------------------------------- bech32

fn polymod(values: &[u8]) -> u32 {
    const GEN: [u32; 5] = [0x3b6a_57b2, 0x2650_8e6d, 0x1ea1_19fa, 0x3d42_33dd, 0x2a14_62b3];
    let mut chk: u32 = 1;
    for v in values {
        let top = chk >> 25;
        chk = ((chk & 0x1ff_ffff) << 5) ^ u32::from(*v);
        for (i, g) in GEN.iter().enumerate() {
            if (top >> i) & 1 == 1 {
                chk ^= g;
            }
        }
    }
    chk
}

/// (hrp, data without checksum, checksum constant) for a well-formed string.
pub fn bech32_decode(text: &str) -> Option<(String, Vec<u8>, u32)> {
    if text.chars().any(|c| (c as u32) < 33 || (c as u32) > 126) {
        return None;
    }
    if text.to_lowercase() != text && text.to_uppercase() != text {
        return None;
    }
    let low = text.to_lowercase();
    let pos = low.rfind('1')?;
    if pos < 1 || pos + 7 > low.len() || low.len() > 90 {
        return None;
    }
    let hrp = &low[..pos];
    let mut data = Vec::new();
    for c in low[pos + 1..].chars() {
        data.push(CHARSET.find(c)? as u8);
    }
    let mut values: Vec<u8> = hrp.bytes().map(|b| b >> 5).collect();
    values.push(0);
    values.extend(hrp.bytes().map(|b| b & 31));
    values.extend(&data);
    let constant = polymod(&values);
    if constant != BECH32 && constant != BECH32M {
        return None;
    }
    data.truncate(data.len() - 6);
    Some((hrp.to_string(), data, constant))
}

fn convert_5_to_8(data: &[u8]) -> Option<Vec<u8>> {
    let (mut acc, mut bits) = (0u32, 0u32);
    let mut out = Vec::new();
    for v in data {
        acc = (acc << 5) | u32::from(*v);
        bits += 5;
        while bits >= 8 {
            bits -= 8;
            out.push(((acc >> bits) & 0xff) as u8);
        }
        acc &= (1 << bits) - 1;
    }
    if bits >= 5 || (acc << (8 - bits)) & 0xff != 0 {
        return None;
    }
    Some(out)
}

fn segwit(hrp_expected: &str, text: &str) -> Result<(u8, usize), Refused> {
    let (hrp, data, constant) = bech32_decode(text).ok_or_else(|| {
        refuse("UOL-ADDR-001", format!("{:?} is not a valid Bech32 or Bech32m string (bad checksum, case or character)", text))
    })?;
    if hrp != hrp_expected {
        return Err(refuse("UOL-ADDR-002", format!("{:?} is an address for the {:?} network prefix, not {:?}", text, hrp, hrp_expected)));
    }
    let Some((&version, rest)) = data.split_first() else {
        return Err(refuse("UOL-ADDR-001", format!("{:?} carries no witness program", text)));
    };
    let program = convert_5_to_8(rest)
        .filter(|p| (2..=40).contains(&p.len()) && version <= 16)
        .ok_or_else(|| refuse("UOL-ADDR-001", format!("{:?} does not decode to a witness program", text)))?;
    if version == 0 && constant != BECH32 {
        return Err(refuse("UOL-ADDR-001", format!("{:?} is witness version 0 and must use Bech32, not Bech32m", text)));
    }
    if version != 0 && constant != BECH32M {
        return Err(refuse("UOL-ADDR-001", format!("{:?} is witness version {} and must use Bech32m (BIP-350)", text, version)));
    }
    if version == 0 && program.len() != 20 && program.len() != 32 {
        return Err(refuse("UOL-ADDR-001", format!("{:?}: a version 0 program is 20 or 32 bytes, got {}", text, program.len())));
    }
    if version == 1 && program.len() != 32 {
        return Err(refuse("UOL-ADDR-005", format!("{:?}: a version 1 program other than 32 bytes is not Taproot", text)));
    }
    if version > 1 {
        return Err(refuse(
            "UOL-ADDR-005",
            format!("{:?} is witness version {}: a valid encoding, but nothing spends it today, so UOL will not pay it", text, version),
        ));
    }
    Ok((version, program.len()))
}

// ---------------------------------------------------------------- base58

pub fn b58decode(text: &str) -> Option<Vec<u8>> {
    if text.is_empty() {
        return None;
    }
    let mut out: Vec<u8> = Vec::new(); // little-endian base-256
    for c in text.chars() {
        let mut carry = B58.find(c)? as u32;
        for byte in out.iter_mut() {
            carry += u32::from(*byte) * 58;
            *byte = (carry & 0xff) as u8;
            carry >>= 8;
        }
        while carry > 0 {
            out.push((carry & 0xff) as u8);
            carry >>= 8;
        }
    }
    let zeros = text.chars().take_while(|c| *c == '1').count();
    out.extend(std::iter::repeat(0).take(zeros));
    out.reverse();
    Some(out)
}

fn b58check(text: &str) -> Result<Vec<u8>, Refused> {
    let raw = b58decode(text)
        .ok_or_else(|| refuse("UOL-ADDR-001", format!("{:?} contains a character outside the Base58 alphabet", text)))?;
    if raw.len() < 5 {
        return Err(refuse("UOL-ADDR-001", format!("{:?} fails its Base58Check checksum", text)));
    }
    let (payload, check) = raw.split_at(raw.len() - 4);
    let digest = Sha256::digest(Sha256::digest(payload));
    if &digest[..4] != check {
        return Err(refuse("UOL-ADDR-001", format!("{:?} fails its Base58Check checksum", text)));
    }
    Ok(payload.to_vec())
}

// ---------------------------------------------------------------- keccak

fn keccak_f(a: &mut [u64; 25]) {
    const RC: [u64; 24] = [
        0x0000000000000001, 0x0000000000008082, 0x800000000000808a, 0x8000000080008000,
        0x000000000000808b, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
        0x000000000000008a, 0x0000000000000088, 0x0000000080008009, 0x000000008000000a,
        0x000000008000808b, 0x800000000000008b, 0x8000000000008089, 0x8000000000008003,
        0x8000000000008002, 0x8000000000000080, 0x000000000000800a, 0x800000008000000a,
        0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
    ];
    const ROT: [u32; 25] = [0, 1, 62, 28, 27, 36, 44, 6, 55, 20, 3, 10, 43, 25, 39, 41, 45, 15, 21, 8, 18, 2, 61, 56, 14];
    for rc in RC {
        let mut c = [0u64; 5];
        for x in 0..5 {
            c[x] = a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20];
        }
        for x in 0..5 {
            let d = c[(x + 4) % 5] ^ c[(x + 1) % 5].rotate_left(1);
            for y in 0..5 {
                a[x + 5 * y] ^= d;
            }
        }
        let mut b = [0u64; 25];
        for x in 0..5 {
            for y in 0..5 {
                b[y + 5 * ((2 * x + 3 * y) % 5)] = a[x + 5 * y].rotate_left(ROT[x + 5 * y]);
            }
        }
        for x in 0..5 {
            for y in 0..5 {
                a[x + 5 * y] = b[x + 5 * y] ^ (!b[(x + 1) % 5 + 5 * y] & b[(x + 2) % 5 + 5 * y]);
            }
        }
        a[0] ^= rc;
    }
}

/// Keccak-256 as Ethereum uses it (original padding, not SHA3-256).
pub fn keccak256(data: &[u8]) -> [u8; 32] {
    const RATE: usize = 136;
    let mut msg = data.to_vec();
    msg.push(0x01);
    while msg.len() % RATE != 0 {
        msg.push(0);
    }
    let last = msg.len() - 1;
    msg[last] |= 0x80;
    let mut state = [0u64; 25];
    for block in msg.chunks(RATE) {
        for (i, lane) in block.chunks(8).enumerate() {
            state[i] ^= u64::from_le_bytes(lane.try_into().expect("8-byte lane"));
        }
        keccak_f(&mut state);
    }
    let mut out = [0u8; 32];
    for i in 0..4 {
        out[8 * i..8 * i + 8].copy_from_slice(&state[i].to_le_bytes());
    }
    out
}

/// The EIP-55 form of 40 hex digits, with its `0x`.
pub fn eip55(body: &str) -> String {
    let low = body.to_lowercase();
    let digest = keccak256(low.as_bytes());
    let mut out = String::from("0x");
    for (i, c) in low.chars().enumerate() {
        let nibble = (digest[i / 2] >> (if i % 2 == 0 { 4 } else { 0 })) & 0x0f;
        if c.is_ascii_alphabetic() && nibble >= 8 {
            out.push(c.to_ascii_uppercase());
        } else {
            out.push(c);
        }
    }
    out
}

// ---------------------------------------------------------------- families

fn bitcoin(family: &str, network: Option<&str>, text: &str) -> Result<Checked, Refused> {
    let params = bitcoin_params(family).expect("caller checked the family");
    let fam: &'static str = match family {
        "btc" => "btc",
        "ltc" => "ltc",
        _ => "doge",
    };
    if let Some(n) = network {
        if !params.iter().any(|p| p.0 == n) {
            return Err(refuse("UOL-ADDR-002", format!("{} has no network {:?}", family, n)));
        }
    }
    let wanted = |n: &str| network.map_or(true, |w| w == n);
    let low = text.to_lowercase();
    // the network the address itself claims, by its prefix
    let claimed = params
        .iter()
        .filter(|p| p.1.map_or(false, |hrp| low.starts_with(&format!("{}1", hrp))))
        .max_by_key(|p| p.1.map_or(0, |h| h.len()));
    if let Some(p) = claimed {
        if !wanted(p.0) {
            return Err(refuse(
                "UOL-ADDR-002",
                format!("{:?} is a {}-{} address, used on {}-{}", text, family, p.0, family, network.unwrap_or("")),
            ));
        }
        let (version, len) = segwit(p.1.expect("claimed by its prefix"), text)?;
        let kind = match (version, len) {
            (0, 20) => "p2wpkh",
            (0, _) => "p2wsh",
            _ => "p2tr",
        };
        return Ok(Checked { family: fam, network: Some(p.0), kind });
    }
    if let Some((hrp, _, _)) = bech32_decode(text) {
        return Err(refuse("UOL-ADDR-002", format!("{:?} uses the prefix {:?}, which is not a {} network", text, hrp, family)));
    }
    let payload = b58check(text)?;
    if payload.len() != 21 {
        return Err(refuse(
            "UOL-ADDR-001",
            format!("{:?} decodes to {} bytes; an address is a version byte and 20 bytes", text, payload.len()),
        ));
    }
    let version = payload[0];
    for p in params.iter().filter(|p| wanted(p.0)) {
        if p.2.contains(&version) {
            return Ok(Checked { family: fam, network: Some(p.0), kind: "p2pkh" });
        }
        if p.3.contains(&version) {
            return Ok(Checked { family: fam, network: Some(p.0), kind: "p2sh" });
        }
    }
    if let Some(p) = params.iter().find(|p| p.2.contains(&version) || p.3.contains(&version)) {
        return Err(refuse(
            "UOL-ADDR-002",
            format!("{:?} is a {}-{} address, used on {}-{}", text, family, p.0, family, network.unwrap_or("")),
        ));
    }
    Err(refuse("UOL-ADDR-001", format!("{:?} has version byte 0x{:02x}, which no {} network uses", text, version, family)))
}

fn evm(text: &str, strict: bool) -> Result<Checked, Refused> {
    let body = match text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")) {
        Some(b) if b.len() == 40 => b,
        _ => return Err(refuse("UOL-ADDR-001", format!("{:?} is not 0x followed by 40 hex digits", text))),
    };
    if !body.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(refuse("UOL-ADDR-001", format!("{:?} contains a character that is not hex", text)));
    }
    let checksummed = eip55(body);
    // An address whose EIP-55 form has no letter to raise (all digits, or every
    // letter's hash nibble below 8) is its own checksum: one case is all it has.
    if checksummed[2..] == *body {
        return Ok(Checked { family: "evm", network: None, kind: "account" });
    }
    if body == body.to_lowercase() || body == body.to_uppercase() {
        if strict {
            return Err(refuse(
                "UOL-ADDR-003",
                format!("{:?} carries no EIP-55 checksum, and a destination must; write {}", text, checksummed),
            ));
        }
        return Ok(Checked { family: "evm", network: None, kind: "account" });
    }
    if format!("0x{}", body) != checksummed {
        return Err(refuse("UOL-ADDR-004", format!("{:?} fails its EIP-55 checksum (one character is wrong somewhere)", text)));
    }
    Ok(Checked { family: "evm", network: None, kind: "account" })
}

fn solana(text: &str) -> Result<Checked, Refused> {
    let raw = b58decode(text)
        .ok_or_else(|| refuse("UOL-ADDR-001", format!("{:?} contains a character outside the Base58 alphabet", text)))?;
    if raw.len() != 32 {
        return Err(refuse("UOL-ADDR-001", format!("{:?} decodes to {} bytes; a Solana address is 32", text, raw.len())));
    }
    Ok(Checked { family: "sol", network: None, kind: "account" })
}

/// Whether this module has rules for `chain`'s addresses: the Bitcoin
/// family, the EVM chains and Solana (not the beacon chain, which has none).
pub fn validates(chain: &str) -> bool {
    let (family, _) = split_chain(chain);
    bitcoin_params(&family).is_some() || EVM.contains(&family.as_str()) || family == "sol"
}

/// Validate `address` for `chain`. `strict` is for the destination of a
/// signature: an EVM address without its EIP-55 checksum is refused there.
/// A chain this module has no rules for returns `Ok(None)`: the sidecar is the
/// authority and will refuse it at run time.
pub fn validate(chain: &str, address: &str, strict: bool) -> Result<Option<Checked>, Refused> {
    let (family, network) = split_chain(chain);
    if address.is_empty() {
        return Err(refuse("UOL-ADDR-001", "an address must be a non-empty string".to_string()));
    }
    if bitcoin_params(&family).is_some() {
        return bitcoin(&family, network.as_deref(), address).map(Some);
    }
    if EVM.contains(&family.as_str()) {
        return evm(address, strict).map(Some);
    }
    if family == "sol" {
        return solana(address).map(Some);
    }
    Ok(None)
}

// ------------------------------------------------------------------ look-alikes

/// One known address that `address` resembles without being it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Lookalike {
    pub known: String,
    pub prefix: usize,
    pub suffix: usize,
    pub distance: usize,
}

/// The part of an address a person compares: hex without `0x` and in one case,
/// the data part of a Bech32 address, a Base58 address as it is (its case
/// matters).
fn comparable(address: &str) -> String {
    let a = address.trim();
    if let Some(hex) = a.strip_prefix("0x").or_else(|| a.strip_prefix("0X")) {
        return hex.to_ascii_lowercase();
    }
    let low = a.to_ascii_lowercase();
    if let Some(pos) = low.rfind('1') {
        let (hrp, data) = (&low[..pos], &low[pos + 1..]);
        let bech = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";
        if !hrp.is_empty() && data.len() >= 6 && data.chars().all(|c| bech.contains(c)) && a.chars().all(|c| !c.is_ascii_uppercase()) {
            return data.to_string();
        }
    }
    a.to_string()
}

fn levenshtein(a: &[char], b: &[char]) -> usize {
    let mut prev: Vec<usize> = (0..=b.len()).collect();
    for (i, ca) in a.iter().enumerate() {
        let mut cur = vec![i + 1; b.len() + 1];
        for (j, cb) in b.iter().enumerate() {
            cur[j + 1] = (prev[j] + usize::from(ca != cb)).min(prev[j + 1] + 1).min(cur[j] + 1);
        }
        prev = cur;
    }
    prev[b.len()]
}

/// Is `address` one of `known`, and which known addresses does it resemble?
///
/// Address poisoning sends a dust transfer from an address that shares the
/// first and last characters of one the victim uses, hoping it is copied from
/// the history later. So an address counts as a look-alike of a known one when
/// it is not that address and either shares at least three characters at each
/// end (seven or more in all), or is within two edits of it.
pub fn lookalikes(address: &str, known: &[String]) -> (bool, Vec<Lookalike>) {
    let mine = comparable(address);
    let a: Vec<char> = mine.chars().collect();
    let mut exact = false;
    let mut out = Vec::new();
    for k in known {
        let theirs = comparable(k);
        if theirs == mine {
            exact = true;
            continue;
        }
        let b: Vec<char> = theirs.chars().collect();
        let prefix = a.iter().zip(&b).take_while(|(x, y)| x == y).count();
        let suffix = a.iter().rev().zip(b.iter().rev()).take_while(|(x, y)| x == y).count();
        let distance = levenshtein(&a, &b);
        if (prefix >= 3 && suffix >= 3 && prefix + suffix >= 7) || distance <= 2 {
            out.push(Lookalike { known: k.clone(), prefix, suffix, distance });
        }
    }
    out.sort_by_key(|l| l.distance);
    (exact, out)
}
