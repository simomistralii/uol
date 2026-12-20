//! The UOL signer: key derivation and signatures from audited crates.
//!
//! Everything that touches a secret is done here with the RustCrypto `k256`
//! crate (constant-time field and scalar arithmetic) and `ed25519-dalek`.
//! Secrets live in `Zeroizing` buffers and are wiped when they go out of scope.
//! The sidecar keeps what involves no secret (address encodings, transaction
//! serialisation) and asks this crate for every derivation and signature.
//!
//! The derivation follows BIP-32 for secp256k1 and SLIP-0010 for Ed25519
//! (hardened only). Signatures are ECDSA over a 32-byte digest with RFC 6979
//! nonces, low-s, with the recovery id, and Ed25519 (RFC 8032).

use hmac::{Hmac, Mac};
use k256::ecdsa::{RecoveryId, Signature, SigningKey};
use k256::elliptic_curve::PrimeField;
use k256::{NonZeroScalar, Scalar};
use sha2::Sha512;
use zeroize::Zeroizing;

type HmacSha512 = Hmac<Sha512>;

const HARDENED: u32 = 0x8000_0000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Curve {
    Secp256k1,
    Ed25519,
}

impl Curve {
    pub fn parse(name: &str) -> Result<Curve, String> {
        match name {
            "secp256k1" => Ok(Curve::Secp256k1),
            "ed25519" => Ok(Curve::Ed25519),
            other => Err(format!("unknown curve {:?} (known: secp256k1, ed25519)", other)),
        }
    }
}

/// A derived private key: 32 secret bytes and the chain code, both wiped on drop.
pub struct Derived {
    pub secret: Zeroizing<[u8; 32]>,
    pub chain_code: Zeroizing<[u8; 32]>,
}

fn hmac512(key: &[u8], parts: &[&[u8]]) -> Zeroizing<[u8; 64]> {
    let mut mac = HmacSha512::new_from_slice(key).expect("HMAC takes a key of any length");
    for p in parts {
        mac.update(p);
    }
    let mut out = Zeroizing::new([0u8; 64]);
    out.copy_from_slice(&mac.finalize().into_bytes());
    out
}

fn split(i: &[u8; 64]) -> Derived {
    let mut secret = Zeroizing::new([0u8; 32]);
    let mut chain_code = Zeroizing::new([0u8; 32]);
    secret.copy_from_slice(&i[..32]);
    chain_code.copy_from_slice(&i[32..]);
    Derived { secret, chain_code }
}

/// Parse `m/44'/60'/0'/0/0`. `'`, `h` and `H` mark a hardened index.
pub fn parse_path(path: &str) -> Result<Vec<u32>, String> {
    let mut p = path.trim();
    if p.is_empty() || p == "m" || p == "M" {
        return Ok(Vec::new());
    }
    if p.starts_with('m') || p.starts_with('M') {
        p = &p[1..];
    }
    let p = p.strip_prefix('/').unwrap_or(p);
    let mut out = Vec::new();
    for part in p.split('/') {
        if part.is_empty() {
            return Err(format!("empty path component in {:?}", path));
        }
        let (digits, hardened) = match part.strip_suffix(['\'', 'h', 'H']) {
            Some(d) => (d, true),
            None => (part, false),
        };
        if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
            return Err(format!("bad path component {:?}", part));
        }
        let idx: u64 = digits.parse().map_err(|_| "path index out of range".to_string())?;
        if idx >= HARDENED as u64 {
            return Err("path index out of range".into());
        }
        out.push(if hardened { idx as u32 + HARDENED } else { idx as u32 });
    }
    Ok(out)
}

fn scalar_from(bytes: &[u8; 32]) -> Option<Scalar> {
    Option::from(Scalar::from_repr((*bytes).into()))
}

fn compressed(secret: &[u8; 32]) -> Result<[u8; 33], String> {
    let sk = SigningKey::from_slice(secret).map_err(|_| "invalid secp256k1 key".to_string())?;
    let point = sk.verifying_key().to_encoded_point(true);
    let mut out = [0u8; 33];
    out.copy_from_slice(point.as_bytes());
    Ok(out)
}

/// BIP-32 private derivation on secp256k1.
pub fn bip32_derive(seed: &[u8], path: &str) -> Result<Derived, String> {
    let master = split(&hmac512(b"Bitcoin seed", &[seed]));
    if scalar_from(&master.secret).map(|s| bool::from(s.is_zero())).unwrap_or(true) {
        return Err("invalid master key".into());
    }
    let mut key = master;
    for index in parse_path(path)? {
        let ser = index.to_be_bytes();
        let i = if index >= HARDENED {
            hmac512(&key.chain_code[..], &[&[0u8], &key.secret[..], &ser])
        } else {
            let pubkey = compressed(&key.secret)?;
            hmac512(&key.chain_code[..], &[&pubkey, &ser])
        };
        let child = split(&i);
        let il = scalar_from(&child.secret)
            .ok_or_else(|| format!("invalid child key at index {}", index))?;
        let parent = scalar_from(&key.secret).ok_or("invalid parent key")?;
        let k = il + parent;
        if bool::from(k.is_zero()) {
            return Err(format!("invalid child key at index {}", index));
        }
        let mut secret = Zeroizing::new([0u8; 32]);
        secret.copy_from_slice(&k.to_repr());
        key = Derived { secret, chain_code: child.chain_code };
    }
    Ok(key)
}

/// SLIP-0010 derivation on Ed25519, hardened indexes only.
pub fn slip10_derive(seed: &[u8], path: &str) -> Result<Derived, String> {
    let mut key = split(&hmac512(b"ed25519 seed", &[seed]));
    for index in parse_path(path)? {
        if index < HARDENED {
            return Err("SLIP-0010 ed25519 supports hardened derivation only".into());
        }
        key = split(&hmac512(&key.chain_code[..], &[&[0u8], &key.secret[..], &index.to_be_bytes()]));
    }
    Ok(key)
}

pub fn derive(seed: &[u8], path: &str, curve: Curve) -> Result<Derived, String> {
    match curve {
        Curve::Secp256k1 => bip32_derive(seed, path),
        Curve::Ed25519 => slip10_derive(seed, path),
    }
}

/// The public key: 33-byte compressed SEC1 for secp256k1, 32 bytes for Ed25519.
pub fn public_key(secret: &[u8; 32], curve: Curve) -> Result<Vec<u8>, String> {
    match curve {
        Curve::Secp256k1 => Ok(compressed(secret)?.to_vec()),
        Curve::Ed25519 => {
            let sk = ed25519_dalek::SigningKey::from_bytes(secret);
            Ok(sk.verifying_key().to_bytes().to_vec())
        }
    }
}

/// The 65-byte uncompressed secp256k1 public key, which EVM addresses hash.
pub fn public_key_uncompressed(secret: &[u8; 32]) -> Result<Vec<u8>, String> {
    let sk = SigningKey::from_slice(secret).map_err(|_| "invalid secp256k1 key".to_string())?;
    Ok(sk.verifying_key().to_encoded_point(false).as_bytes().to_vec())
}

/// ECDSA over a 32-byte digest: RFC 6979 nonce, low-s, and the recovery id.
pub fn sign_ecdsa(secret: &[u8; 32], digest: &[u8]) -> Result<([u8; 32], [u8; 32], u8), String> {
    if digest.len() != 32 {
        return Err(format!("an ECDSA digest is 32 bytes, not {}", digest.len()));
    }
    let nz = NonZeroScalar::try_from(&secret[..]).map_err(|_| "invalid secp256k1 key".to_string())?;
    let sk = SigningKey::from(nz);
    let (sig, recid): (Signature, RecoveryId) =
        sk.sign_prehash_recoverable(digest).map_err(|e| format!("signing failed: {}", e))?;
    // k256 already returns a low-s signature with the matching recovery id;
    // normalising again is a no-op that keeps the guarantee local to this file.
    let (sig, recid) = match sig.normalize_s() {
        Some(low) => (low, RecoveryId::new(!recid.is_y_odd(), recid.is_x_reduced())),
        None => (sig, recid),
    };
    let bytes = sig.to_bytes();
    let mut r = [0u8; 32];
    let mut s = [0u8; 32];
    r.copy_from_slice(&bytes[..32]);
    s.copy_from_slice(&bytes[32..]);
    Ok((r, s, recid.to_byte()))
}

/// Ed25519 (RFC 8032) over a message of any length.
pub fn sign_ed25519(secret: &[u8; 32], message: &[u8]) -> [u8; 64] {
    use ed25519_dalek::Signer;
    let sk = ed25519_dalek::SigningKey::from_bytes(secret);
    sk.sign(message).to_bytes()
}

// ------------------------------------------------------------------ Taproot

fn tagged_hash(tag: &str, parts: &[&[u8]]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let t = Sha256::digest(tag.as_bytes());
    let mut h = Sha256::new();
    h.update(t);
    h.update(t);
    for p in parts {
        h.update(p);
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&h.finalize());
    out
}

/// The x-only internal key P of a secret, and the secret normalised so that P
/// has an even y (BIP-340).
fn even_secret(secret: &[u8; 32]) -> Result<(Scalar, [u8; 32]), String> {
    use k256::elliptic_curve::sec1::ToEncodedPoint;
    let d = Option::<Scalar>::from(Scalar::from_repr((*secret).into()))
        .filter(|s| !bool::from(s.is_zero()))
        .ok_or("invalid secp256k1 key")?;
    let p = (k256::ProjectivePoint::GENERATOR * d).to_affine().to_encoded_point(true);
    let odd = p.as_bytes()[0] == 0x03;
    let mut x = [0u8; 32];
    x.copy_from_slice(&p.as_bytes()[1..33]);
    Ok((if odd { -d } else { d }, x))
}

/// BIP-86 key-path tweak with no script tree: Q = P + H_TapTweak(P)·G. Returns
/// the internal key, the output key (both x-only) and the tweaked secret.
pub fn taproot_tweak(secret: &[u8; 32]) -> Result<([u8; 32], [u8; 32], Zeroizing<[u8; 32]>), String> {
    let (d, internal) = even_secret(secret)?;
    let t = tagged_hash("TapTweak", &[&internal]);
    let t = Option::<Scalar>::from(Scalar::from_repr(t.into())).ok_or("the taproot tweak is out of range")?;
    let tweaked = d + t;
    if bool::from(tweaked.is_zero()) {
        return Err("the tweaked taproot key is zero".into());
    }
    let mut sec = Zeroizing::new([0u8; 32]);
    sec.copy_from_slice(&tweaked.to_repr());
    let (_, output) = even_secret(&sec)?;
    Ok((internal, output, sec))
}

/// BIP-340 Schnorr signature over a 32-byte message.
pub fn sign_schnorr(secret: &[u8; 32], msg: &[u8], aux: &[u8; 32]) -> Result<[u8; 64], String> {
    if msg.len() != 32 {
        return Err(format!("a BIP-340 message here is 32 bytes, not {}", msg.len()));
    }
    let sk = k256::schnorr::SigningKey::from_bytes(secret).map_err(|_| "invalid secp256k1 key".to_string())?;
    let sig = sk.sign_raw(msg, aux).map_err(|e| format!("signing failed: {}", e))?;
    let mut out = [0u8; 64];
    out.copy_from_slice(&sig.to_bytes());
    Ok(out)
}

/// The x-only public key of a BIP-340 secret.
pub fn xonly_public_key(secret: &[u8; 32]) -> Result<[u8; 32], String> {
    Ok(even_secret(secret)?.1)
}

pub fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push(DIGITS[(b >> 4) as usize] as char);
        out.push(DIGITS[(b & 15) as usize] as char);
    }
    out
}

pub fn unhex(s: &str) -> Result<Zeroizing<Vec<u8>>, String> {
    let s = s.trim();
    let s = s.strip_prefix("0x").unwrap_or(s);
    if s.len() % 2 != 0 {
        return Err("odd-length hex".into());
    }
    let mut out = Zeroizing::new(Vec::with_capacity(s.len() / 2));
    let val = |c: u8| -> Result<u8, String> {
        match c {
            b'0'..=b'9' => Ok(c - b'0'),
            b'a'..=b'f' => Ok(c - b'a' + 10),
            b'A'..=b'F' => Ok(c - b'A' + 10),
            _ => Err("not hex".into()),
        }
    };
    for pair in s.as_bytes().chunks(2) {
        out.push((val(pair[0])? << 4) | val(pair[1])?);
    }
    Ok(out)
}

fn key32(s: &str) -> Result<Zeroizing<[u8; 32]>, String> {
    let v = unhex(s)?;
    if v.len() != 32 {
        return Err(format!("a private key is 32 bytes, not {}", v.len()));
    }
    let mut k = Zeroizing::new([0u8; 32]);
    k.copy_from_slice(&v);
    Ok(k)
}

fn field<'a>(req: &'a serde_json::Value, name: &str) -> Result<&'a str, String> {
    req.get(name)
        .and_then(|v| v.as_str())
        .ok_or_else(|| format!("missing string field {:?}", name))
}

/// One request of the line protocol the sidecar speaks. Every answer is a JSON
/// object; a failure is `{"error": "..."}` and never echoes a secret.
pub fn handle(req: &serde_json::Value) -> serde_json::Value {
    use serde_json::json;
    let run = || -> Result<serde_json::Value, String> {
        match field(req, "op")? {
            "version" => Ok(json!({
                "signer": "uol-signer",
                "version": env!("CARGO_PKG_VERSION"),
                "secp256k1": "k256 0.13",
                "ed25519": "ed25519-dalek 2.1",
            })),
            "derive" => {
                let seed = unhex(field(req, "seed")?)?;
                let curve = Curve::parse(field(req, "curve")?)?;
                let d = derive(&seed, field(req, "path")?, curve)?;
                let mut out = json!({
                    "private_key": hex(&d.secret[..]),
                    "public_key": hex(&public_key(&d.secret, curve)?),
                });
                if curve == Curve::Secp256k1 {
                    out["public_key_uncompressed"] = json!(hex(&public_key_uncompressed(&d.secret)?));
                }
                Ok(out)
            }
            "public_key" => {
                let k = key32(field(req, "private_key")?)?;
                let curve = Curve::parse(field(req, "curve")?)?;
                let mut out = json!({ "public_key": hex(&public_key(&k, curve)?) });
                if curve == Curve::Secp256k1 {
                    out["public_key_uncompressed"] = json!(hex(&public_key_uncompressed(&k)?));
                }
                Ok(out)
            }
            "sign_ecdsa" => {
                let k = key32(field(req, "private_key")?)?;
                let digest = unhex(field(req, "digest")?)?;
                let (r, s, recid) = sign_ecdsa(&k, &digest)?;
                Ok(json!({ "r": hex(&r), "s": hex(&s), "recid": recid }))
            }
            "sign_ed25519" => {
                let k = key32(field(req, "private_key")?)?;
                let msg = unhex(field(req, "message")?)?;
                Ok(json!({ "signature": hex(&sign_ed25519(&k, &msg)) }))
            }
            "taproot_key" => {
                let k = key32(field(req, "private_key")?)?;
                let (internal, output, _tweaked) = taproot_tweak(&k)?;
                Ok(json!({ "internal_key": hex(&internal), "output_key": hex(&output) }))
            }
            "sign_schnorr" => {
                // tweak: "taproot" signs with the BIP-86 key-path tweak applied
                let k = key32(field(req, "private_key")?)?;
                let digest = unhex(field(req, "digest")?)?;
                let aux_v = unhex(req.get("aux").and_then(|v| v.as_str()).unwrap_or(""))?;
                let mut aux = [0u8; 32];
                if !aux_v.is_empty() {
                    if aux_v.len() != 32 {
                        return Err("aux is 32 bytes".into());
                    }
                    aux.copy_from_slice(&aux_v);
                }
                let sig = match req.get("tweak").and_then(|v| v.as_str()) {
                    Some("taproot") => sign_schnorr(&taproot_tweak(&k)?.2, &digest, &aux)?,
                    None => sign_schnorr(&k, &digest, &aux)?,
                    Some(other) => return Err(format!("unknown tweak {:?}", other)),
                };
                Ok(json!({ "signature": hex(&sig) }))
            }
            other => Err(format!("unknown op {:?}", other)),
        }
    };
    match run() {
        Ok(v) => v,
        Err(e) => json!({ "error": e }),
    }
}
