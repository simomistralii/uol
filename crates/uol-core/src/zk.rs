//! Zero knowledge on BLS12-381, verified here with zkcrypto's `bls12_381`
//! (the crate the light client in `uol-signer` uses, which re-exports it; these
//! verifiers hold no secret, so they stay out of the signer):
//!
//! - Groth16 proofs in the format snarkjs writes when its curve is `bls12381`
//!   (`verification_key.json`, `proof.json`, `public.json`), checked with one
//!   multi-Miller loop and one final exponentiation;
//! - EIP-4844's KZG point evaluation (`verify_kzg_proof` of the consensus
//!   specification): a blob commitment C opens to y at z, under a trusted
//!   setup's [τ]G2 that the program declares, never one built in here.
//!
//! Before any pairing every point is decoded in full: coordinates below the
//! field modulus, on the curve, in the prime-order subgroup (G1 of BLS12-381
//! has a cofactor, unlike BN254's), and every scalar below the group order r.
//! These are verifiers: everything they read is public, so nothing here needs
//! constant time (BN254's verifier, in the sidecar, is not constant time
//! either). BN254 stays in `sidecar/uol_bn254.py`.
//!
//! Errors are `"UOL-ZK-NNN: message"`, the codes of the BN254 verifier:
//! 001 a shape, 002 a point off its curve or subgroup, 003 another protocol or
//! curve, 004 an input or field element not below its modulus, 005 a KZG check
//! with no declared setup.

use uol_signer::bls12_381::{multi_miller_loop, G1Affine, G1Projective, G2Affine, G2Prepared, G2Projective, Gt, Scalar};
use serde_json::{json, Value as J};
use sha2::{Digest, Sha256};

/// The most public inputs a verification key may take, as for BN254.
pub const MAX_PUBLIC: usize = 64;

/// The base field's modulus p, big-endian.
const P: [u8; 48] = [
    0x1a, 0x01, 0x11, 0xea, 0x39, 0x7f, 0xe6, 0x9a, 0x4b, 0x1b, 0xa7, 0xb6, 0x43, 0x4b, 0xac, 0xd7, 0x64, 0x77,
    0x4b, 0x84, 0xf3, 0x85, 0x12, 0xbf, 0x67, 0x30, 0xd2, 0xa0, 0xf6, 0xb0, 0xf6, 0x24, 0x1e, 0xab, 0xff, 0xfe,
    0xb1, 0x53, 0xff, 0xff, 0xb9, 0xfe, 0xff, 0xff, 0xff, 0xff, 0xaa, 0xab,
];
/// The group order r (EIP-4844's BLS_MODULUS), big-endian.
const R: [u8; 32] = [
    0x73, 0xed, 0xa7, 0x53, 0x29, 0x9d, 0x7d, 0x48, 0x33, 0x39, 0xd8, 0x08, 0x09, 0xa1, 0xd8, 0x05, 0x53, 0xbd,
    0xa4, 0x02, 0xff, 0xfe, 0x5b, 0xfe, 0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x01,
];
/// EIP-4844's version byte for a KZG commitment's versioned hash.
pub const VERSIONED_HASH_VERSION_KZG: u8 = 0x01;

/// The curve names a snarkjs file may give BLS12-381 (snarkjs writes `bls12381`).
pub const BLS_NAMES: &[&str] = &["bls12381", "bls12_381", "bls12-381"];
/// BN254's names, which the sidecar verifies.
pub const BN_NAMES: &[&str] = &["bn128", "bn254", "alt_bn128"];

fn err(code: &str, msg: impl Into<String>) -> String {
    format!("{}: {}", code, msg.into())
}

fn hex0x(b: &[u8]) -> String {
    format!("0x{}", uol_signer::hex(b))
}

// ---------------------------------------------------------------- numbers as snarkjs writes them

/// A non-negative integer of at most 512 bits, big-endian: a JSON number, a
/// decimal string (snarkjs's form, since a coordinate is larger than any JSON
/// number) or a 0x hex string.
fn uint(v: &J, what: &str) -> Result<[u8; 64], String> {
    let mut out = [0u8; 64];
    match v {
        J::Number(n) => {
            let n = n.as_u64().ok_or_else(|| err("UOL-ZK-001", format!("{} is a non-negative whole number", what)))?;
            out[56..].copy_from_slice(&n.to_be_bytes());
            Ok(out)
        }
        J::String(s) => {
            let s = s.trim();
            if let Some(h) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
                if h.is_empty() || h.len() > 128 || !h.bytes().all(|c| c.is_ascii_hexdigit()) {
                    return Err(err("UOL-ZK-001", format!("{} is a decimal string or a number", what)));
                }
                let padded = format!("{:0>128}", h);
                let bytes = uol_signer::unhex(&padded).map_err(|_| err("UOL-ZK-001", format!("{} is not hex", what)))?;
                out.copy_from_slice(&bytes);
                return Ok(out);
            }
            if s.is_empty() || s.len() > 154 || !s.bytes().all(|c| c.is_ascii_digit()) {
                return Err(err("UOL-ZK-001", format!("{} is a decimal string or a number", what)));
            }
            for d in s.bytes() {
                // out = out * 10 + d, which cannot overflow 512 bits for 154 digits
                let mut carry = (d - b'0') as u32;
                for byte in out.iter_mut().rev() {
                    let x = (*byte as u32) * 10 + carry;
                    *byte = (x & 0xff) as u8;
                    carry = x >> 8;
                }
            }
            Ok(out)
        }
        _ => Err(err("UOL-ZK-001", format!("{} is a decimal string or a number", what))),
    }
}

/// Whether a 512-bit big-endian number is below a modulus, and its low bytes.
fn below<const N: usize>(x: &[u8; 64], modulus: &[u8; N]) -> Option<[u8; N]> {
    let (high, low) = x.split_at(64 - N);
    if high.iter().any(|b| *b != 0) || low >= &modulus[..] {
        return None;
    }
    low.try_into().ok()
}

fn is_one(v: &J) -> bool {
    match v {
        J::Number(n) => n.as_u64() == Some(1),
        J::String(s) => matches!(s.trim(), "1" | "0x1" | "0x01"),
        _ => false,
    }
}

fn is_zero(v: &J) -> bool {
    match v {
        J::Number(n) => n.as_u64() == Some(0),
        J::String(s) => {
            let s = s.trim();
            let s = s.strip_prefix("0x").unwrap_or(s);
            !s.is_empty() && s.bytes().all(|c| c == b'0')
        }
        _ => false,
    }
}

fn coordinate(v: &J, what: &str, group: &str) -> Result<[u8; 48], String> {
    below(&uint(v, what)?, &P).ok_or_else(|| err("UOL-ZK-002", format!("a {} coordinate is not below the field modulus", group)))
}

/// A G1 point as snarkjs writes it: `[x, y]` or `[x, y, "1"]`, with `[0, 0]`
/// for the identity, as for BN254.
pub fn g1_json(v: &J, what: &str) -> Result<G1Affine, String> {
    let items = match v {
        J::Array(items) if items.len() == 2 || items.len() == 3 => items,
        _ => return Err(err("UOL-ZK-001", format!("{} is a point, as snarkjs writes it", what))),
    };
    if items.len() == 3 && !is_one(&items[2]) {
        return Err(err("UOL-ZK-001", format!("{} is given in affine form, with z = 1", what)));
    }
    let x = coordinate(&items[0], what, "G1")?;
    let y = coordinate(&items[1], what, "G1")?;
    if x == [0u8; 48] && y == [0u8; 48] {
        return Ok(G1Affine::identity());
    }
    let mut bytes = [0u8; 96];
    bytes[..48].copy_from_slice(&x);
    bytes[48..].copy_from_slice(&y);
    let p = Option::<G1Affine>::from(G1Affine::from_uncompressed_unchecked(&bytes))
        .ok_or_else(|| err("UOL-ZK-002", format!("{} is not a G1 point", what)))?;
    if !bool::from(p.is_on_curve()) {
        return Err(err("UOL-ZK-002", format!("{} is not on the curve", what)));
    }
    if !bool::from(p.is_torsion_free()) {
        return Err(err("UOL-ZK-002", format!("{} is not in the prime-order subgroup", what)));
    }
    Ok(p)
}

/// A G2 point as snarkjs writes it: `[[x0, x1], [y0, y1], ["1", "0"]]` with
/// x = x0 + x1·u, and all zeros for the identity.
pub fn g2_json(v: &J, what: &str) -> Result<G2Affine, String> {
    let items = match v {
        J::Array(items) if items.len() == 2 || items.len() == 3 => items,
        _ => return Err(err("UOL-ZK-001", format!("{} is a point, as snarkjs writes it", what))),
    };
    let pair = |c: &J| -> Result<(J, J), String> {
        match c {
            J::Array(p) if p.len() == 2 => Ok((p[0].clone(), p[1].clone())),
            _ => Err(err("UOL-ZK-001", format!("{} is a G2 point, pairs of coordinates", what))),
        }
    };
    let (x0, x1) = pair(&items[0])?;
    let (y0, y1) = pair(&items[1])?;
    if items.len() == 3 {
        let (z0, z1) = pair(&items[2])?;
        if !is_one(&z0) || !is_zero(&z1) {
            return Err(err("UOL-ZK-001", format!("{} is given in affine form, with z = [1, 0]", what)));
        }
    }
    let c = [
        coordinate(&x1, what, "G2")?,
        coordinate(&x0, what, "G2")?,
        coordinate(&y1, what, "G2")?,
        coordinate(&y0, what, "G2")?,
    ];
    if c.iter().all(|e| *e == [0u8; 48]) {
        return Ok(G2Affine::identity());
    }
    // the crate's uncompressed form is x.c1 || x.c0 || y.c1 || y.c0
    let mut bytes = [0u8; 192];
    for (i, e) in c.iter().enumerate() {
        bytes[i * 48..(i + 1) * 48].copy_from_slice(e);
    }
    let p = Option::<G2Affine>::from(G2Affine::from_uncompressed_unchecked(&bytes))
        .ok_or_else(|| err("UOL-ZK-002", format!("{} is not a G2 point", what)))?;
    if !bool::from(p.is_on_curve()) {
        return Err(err("UOL-ZK-002", format!("{} is not on the twisted curve", what)));
    }
    if !bool::from(p.is_torsion_free()) {
        return Err(err("UOL-ZK-002", format!("{} is not in the prime-order subgroup", what)));
    }
    Ok(p)
}

/// A scalar below r, from its 32 big-endian bytes.
fn scalar_be(be: &[u8; 32]) -> Option<Scalar> {
    let mut le = *be;
    le.reverse();
    Option::<Scalar>::from(Scalar::from_bytes(&le))
}

fn pairing_product_is_one(terms: &[(G1Affine, G2Affine)]) -> bool {
    let prepared: Vec<(G1Affine, G2Prepared)> = terms.iter().map(|(p, q)| (*p, G2Prepared::from(*q))).collect();
    let refs: Vec<(&G1Affine, &G2Prepared)> = prepared.iter().map(|(p, q)| (p, q)).collect();
    multi_miller_loop(&refs).final_exponentiation() == Gt::identity()
}

// ---------------------------------------------------------------- Groth16

fn curve_of(doc: &serde_json::Map<String, J>) -> Option<String> {
    doc.get("curve").map(|c| match c {
        J::String(s) => s.trim().to_lowercase(),
        other => other.to_string(),
    })
}

/// Whether a snarkjs verification key names BLS12-381.
pub fn is_bls12_381(vk: &J) -> bool {
    vk.as_object().and_then(curve_of).map(|c| BLS_NAMES.contains(&c.as_str())).unwrap_or(false)
}

/// Verify a Groth16 proof on BLS12-381, in snarkjs's format:
/// e(-A, B) · e(alpha, beta) · e(vk_x, gamma) · e(C, delta) = 1, with
/// vk_x = IC[0] + Σ input_i · IC[i+1].
pub fn groth16_verify(vk: &J, proof: &J, public: &J) -> Result<J, String> {
    let (vk, proof, public) = match (vk.as_object(), proof.as_object(), public.as_array()) {
        (Some(v), Some(p), Some(i)) => (v, p, i),
        _ => return Err(err("UOL-ZK-001", "a verification key and a proof are maps, the public inputs a list")),
    };
    for (what, doc) in [("the verification key", vk), ("the proof", proof)] {
        match doc.get("protocol") {
            None => {}
            Some(J::String(p)) if p == "groth16" => {}
            Some(other) => {
                let name = other.as_str().map(str::to_string).unwrap_or_else(|| other.to_string());
                return Err(err("UOL-ZK-003", format!("{} is for {}; only Groth16 is verified", what, name)));
            }
        }
        // the proof may leave its curve out; when it names one, it is the key's
        if let Some(c) = curve_of(doc) {
            if !BLS_NAMES.contains(&c.as_str()) {
                return Err(err("UOL-ZK-003", format!("{} is on {}; this verifier is BLS12-381's", what, c)));
            }
        } else if what == "the verification key" {
            return Err(err("UOL-ZK-003", "the verification key names no curve"));
        }
    }
    let ic = match vk.get("IC") {
        Some(J::Array(ic)) if !ic.is_empty() && ic.len() <= MAX_PUBLIC + 1 => ic,
        _ => {
            return Err(err(
                "UOL-ZK-001",
                format!("the verification key's IC has one point and one per public input, at most {}", MAX_PUBLIC),
            ))
        }
    };
    if let Some(n) = vk.get("nPublic") {
        let n = uint(n, "nPublic")?;
        if n[..56].iter().any(|b| *b != 0) || u64::from_be_bytes(n[56..].try_into().unwrap()) != (ic.len() - 1) as u64 {
            return Err(err("UOL-ZK-001", "nPublic does not match the number of IC points"));
        }
    }
    if public.len() != ic.len() - 1 {
        return Err(err(
            "UOL-ZK-004",
            format!("the key takes {} public inputs; {} were given", ic.len() - 1, public.len()),
        ));
    }
    let mut inputs = Vec::with_capacity(public.len());
    for x in public {
        if x.is_boolean() {
            return Err(err("UOL-ZK-001", "a public input is a number"));
        }
        let x = below(&uint(x, "a public input")?, &R)
            .ok_or_else(|| err("UOL-ZK-004", "a public input is not below the group order"))?;
        inputs.push(scalar_be(&x).ok_or_else(|| err("UOL-ZK-004", "a public input is not below the group order"))?);
    }
    let field = |doc: &serde_json::Map<String, J>, name: &str| doc.get(name).cloned().unwrap_or(J::Null);
    let alpha = g1_json(&field(vk, "vk_alpha_1"), "vk_alpha_1")?;
    let beta = g2_json(&field(vk, "vk_beta_2"), "vk_beta_2")?;
    let gamma = g2_json(&field(vk, "vk_gamma_2"), "vk_gamma_2")?;
    let delta = g2_json(&field(vk, "vk_delta_2"), "vk_delta_2")?;
    let mut points = Vec::with_capacity(ic.len());
    for (i, p) in ic.iter().enumerate() {
        points.push(g1_json(p, &format!("IC[{}]", i))?);
    }
    let a = g1_json(&field(proof, "pi_a"), "pi_a")?;
    let b = g2_json(&field(proof, "pi_b"), "pi_b")?;
    let c = g1_json(&field(proof, "pi_c"), "pi_c")?;

    let mut vk_x = G1Projective::from(points[0]);
    for (x, p) in inputs.iter().zip(&points[1..]) {
        vk_x += p * x;
    }
    let valid = pairing_product_is_one(&[(-a, b), (alpha, beta), (G1Affine::from(vk_x), gamma), (c, delta)]);
    Ok(json!({"valid": valid, "protocol": "groth16", "curve": "bls12381", "public_inputs": inputs.len()}))
}

// ---------------------------------------------------------------- KZG point evaluation (EIP-4844)

fn bytes_arg<const N: usize>(s: &str, what: &str) -> Result<[u8; N], String> {
    let raw = s.trim();
    let h = raw
        .strip_prefix("0x")
        .ok_or_else(|| err("UOL-ZK-001", format!("{} is 0x and {} hex digits", what, 2 * N)))?;
    if h.len() != 2 * N {
        return Err(err("UOL-ZK-001", format!("{} is 0x and {} hex digits ({} bytes)", what, 2 * N, N)));
    }
    let b = uol_signer::unhex(h).map_err(|_| err("UOL-ZK-001", format!("{} is not hex", what)))?;
    b.as_slice().try_into().map_err(|_| err("UOL-ZK-001", format!("{} is {} bytes", what, N)))
}

/// A KZG commitment or proof: 48 bytes, a compressed G1 point in the subgroup
/// (the point at infinity, 0xc0 then zeros, included), as `validate_kzg_g1`.
pub fn kzg_g1(s: &str, what: &str) -> Result<G1Affine, String> {
    let b: [u8; 48] = bytes_arg(s, what)?;
    Option::<G1Affine>::from(G1Affine::from_compressed(&b))
        .ok_or_else(|| err("UOL-ZK-002", format!("{} is not a compressed G1 point in the subgroup", what)))
}

/// A field element: 32 bytes, big-endian, below the BLS modulus, as `bytes_to_bls_field`.
pub fn kzg_field(s: &str, what: &str) -> Result<Scalar, String> {
    let b: [u8; 32] = bytes_arg(s, what)?;
    if b >= R {
        return Err(err("UOL-ZK-004", format!("{} is not below the BLS modulus", what)));
    }
    scalar_be(&b).ok_or_else(|| err("UOL-ZK-004", format!("{} is not below the BLS modulus", what)))
}

/// The trusted setup a KZG check rests on, as the program declares it:
/// `{"protocol": "kzg", "tau_g2": "0x..."}` (the curve, when named, is
/// BLS12-381; other entries, such as where it comes from, are the program's).
/// [τ]G2 is 96 bytes, compressed, in the subgroup, and neither the identity
/// nor the generator (τ = 0 or 1 would let anyone open a commitment anywhere).
pub fn kzg_setup(setup: &J) -> Result<G2Affine, String> {
    let declared = || {
        err(
            "UOL-ZK-005",
            "kzg_verify rests on a trusted setup the program declares: {\"protocol\": \"kzg\", \"tau_g2\": \"0x...\"}",
        )
    };
    let doc = setup.as_object().ok_or_else(declared)?;
    if doc.get("protocol").and_then(|p| p.as_str()) != Some("kzg") {
        return Err(declared());
    }
    if let Some(c) = curve_of(doc) {
        if !BLS_NAMES.contains(&c.as_str()) {
            return Err(err("UOL-ZK-003", format!("the setup is on {}; KZG is verified on BLS12-381", c)));
        }
    }
    let tau = doc.get("tau_g2").and_then(|t| t.as_str()).ok_or_else(declared)?;
    let b: [u8; 96] = bytes_arg(tau, "the setup's tau_g2")?;
    let p = Option::<G2Affine>::from(G2Affine::from_compressed(&b))
        .ok_or_else(|| err("UOL-ZK-002", "the setup's tau_g2 is not a compressed G2 point in the subgroup"))?;
    if bool::from(p.is_identity()) || p == G2Affine::generator() {
        return Err(err("UOL-ZK-002", "the setup's tau_g2 is the identity or the generator: no setup at all"));
    }
    Ok(p)
}

/// EIP-4844's `kzg_to_versioned_hash`: 0x01 || SHA-256(commitment)[1..].
pub fn versioned_hash(commitment: &[u8; 48]) -> [u8; 32] {
    let mut h: [u8; 32] = Sha256::digest(commitment).into();
    h[0] = VERSIONED_HASH_VERSION_KZG;
    h
}

/// `verify_kzg_proof_impl`: e(C - [y]G1, -G2) · e(proof, [τ]G2 - [z]G2) = 1.
pub fn kzg_check(tau_g2: &G2Affine, commitment: &G1Affine, z: &Scalar, y: &Scalar, proof: &G1Affine) -> bool {
    let p_minus_y = G1Projective::from(commitment) - G1Projective::generator() * y;
    let x_minus_z = G2Projective::from(tau_g2) - G2Projective::generator() * z;
    pairing_product_is_one(&[
        (G1Affine::from(p_minus_y), -G2Affine::generator()),
        (*proof, G2Affine::from(x_minus_z)),
    ])
}

/// `verify_kzg_proof(commitment, z, y, proof)` in EIP-4844's byte formats,
/// under the declared setup, and, when given, the blob's versioned hash.
pub fn kzg_verify(setup: &J, commitment: &str, z: &str, y: &str, proof: &str, expected_hash: Option<&str>) -> Result<J, String> {
    let tau = kzg_setup(setup)?;
    let c_bytes: [u8; 48] = bytes_arg(commitment, "the commitment")?;
    let c = kzg_g1(commitment, "the commitment")?;
    let z = kzg_field(z, "z")?;
    let y = kzg_field(y, "y")?;
    let pi = kzg_g1(proof, "the proof")?;
    let opens = kzg_check(&tau, &c, &z, &y, &pi);
    let vh = versioned_hash(&c_bytes);
    let mut out = json!({"valid": opens, "opens": opens, "protocol": "kzg", "curve": "bls12381",
                         "versioned_hash": hex0x(&vh)});
    if let Some(want) = expected_hash {
        let want: [u8; 32] = bytes_arg(want, "the versioned hash")?;
        let matches = want == vh;
        out["versioned_hash_matches"] = json!(matches);
        out["valid"] = json!(opens && matches);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn numbers_are_read_in_every_form_and_bounded() {
        let mut seven = [0u8; 64];
        seven[63] = 7;
        assert_eq!(uint(&json!(7), "x").unwrap(), seven);
        assert_eq!(uint(&json!("7"), "x").unwrap(), seven);
        assert_eq!(uint(&json!("0x07"), "x").unwrap(), seven);
        assert!(uint(&json!(-1), "x").unwrap_err().starts_with("UOL-ZK-001"));
        assert!(uint(&json!("1e5"), "x").unwrap_err().starts_with("UOL-ZK-001"));
        assert!(uint(&json!(true), "x").unwrap_err().starts_with("UOL-ZK-001"));
        // p itself is not below p, p - 1 is
        let mut p = [0u8; 64];
        p[16..].copy_from_slice(&P);
        assert!(below(&p, &P).is_none());
        p[63] -= 1;
        assert!(below(&p, &P).is_some());
        let mut r = [0u8; 64];
        r[32..].copy_from_slice(&R);
        assert!(below(&r, &R).is_none());
    }

    #[test]
    fn r_is_the_crate_s_group_order() {
        // -1 in the crate is r - 1
        let minus_one = (-Scalar::one()).to_bytes();
        let mut be = minus_one;
        be.reverse();
        let mut r_minus_one = R;
        r_minus_one[31] -= 1;
        assert_eq!(be, r_minus_one);
    }

    #[test]
    fn the_generators_parse_from_snarkjs_form() {
        let g = G1Affine::generator().to_uncompressed();
        let x = uol_signer::hex(&g[..48]);
        let y = uol_signer::hex(&g[48..]);
        let p = g1_json(&json!([format!("0x{}", x), format!("0x{}", y), "1"]), "g").unwrap();
        assert_eq!(p, G1Affine::generator());
        assert_eq!(g1_json(&json!(["0", "0", "1"]), "g").unwrap(), G1Affine::identity());
        assert!(g1_json(&json!([format!("0x{}", x), "0x01", "1"]), "g").unwrap_err().contains("not on the curve"));
        assert!(g1_json(&json!([format!("0x{}", x), format!("0x{}", y), "2"]), "g").unwrap_err().starts_with("UOL-ZK-001"));
        let q = G2Affine::generator().to_uncompressed();
        let part = |i: usize| format!("0x{}", uol_signer::hex(&q[i * 48..(i + 1) * 48]));
        let p2 = g2_json(&json!([[part(1), part(0)], [part(3), part(2)], ["1", "0"]]), "q").unwrap();
        assert_eq!(p2, G2Affine::generator());
        // the two halves of x swapped is another x, off the twist
        assert!(g2_json(&json!([[part(0), part(1)], [part(3), part(2)], ["1", "0"]]), "q").unwrap_err().starts_with("UOL-ZK-002"));
    }

    #[test]
    fn a_kzg_setup_is_declared_and_checked() {
        let tau = (G2Projective::generator() * Scalar::from(5u64)).to_affine_vartime();
        let ok = json!({"protocol": "kzg", "tau_g2": hex0x(&tau.to_compressed())});
        assert_eq!(kzg_setup(&ok).unwrap(), tau);
        for bad in [json!("0x00"), json!({"tau_g2": hex0x(&tau.to_compressed())}), json!({"protocol": "kzg"})] {
            assert!(kzg_setup(&bad).unwrap_err().starts_with("UOL-ZK-005"), "{}", bad);
        }
        let other = json!({"protocol": "kzg", "curve": "bn128", "tau_g2": hex0x(&tau.to_compressed())});
        assert!(kzg_setup(&other).unwrap_err().starts_with("UOL-ZK-003"));
        let gen = json!({"protocol": "kzg", "tau_g2": hex0x(&G2Affine::generator().to_compressed())});
        assert!(kzg_setup(&gen).unwrap_err().starts_with("UOL-ZK-002"));
    }

    #[test]
    fn a_toy_setup_opens_a_polynomial_at_a_point_and_nowhere_else() {
        // p(X) = 3 + 2X + X^2 committed under a setup whose tau is known here
        let tau = Scalar::from(1234567u64);
        let setup = json!({"protocol": "kzg", "tau_g2": hex0x(&(G2Projective::generator() * tau).to_affine_vartime().to_compressed())});
        let eval = |x: Scalar| Scalar::from(3u64) + Scalar::from(2u64) * x + x * x;
        let commit = (G1Projective::generator() * eval(tau)).to_affine_vartime();
        let z = Scalar::from(9u64);
        let y = eval(z);
        // q(X) = (p(X) - y) / (X - z) = X + z + 2
        let q = tau + z + Scalar::from(2u64);
        let proof = (G1Projective::generator() * q).to_affine_vartime();
        let be = |s: Scalar| {
            let mut b = s.to_bytes();
            b.reverse();
            hex0x(&b)
        };
        let c = hex0x(&commit.to_compressed());
        let pi = hex0x(&proof.to_compressed());
        let out = kzg_verify(&setup, &c, &be(z), &be(y), &pi, None).unwrap();
        assert_eq!(out["valid"], json!(true));
        assert!(out["versioned_hash"].as_str().unwrap().starts_with("0x01"));
        let vh = out["versioned_hash"].as_str().unwrap().to_string();
        assert_eq!(kzg_verify(&setup, &c, &be(z), &be(y), &pi, Some(&vh)).unwrap()["valid"], json!(true));
        let mut wrong = vh.clone();
        wrong.replace_range(4..6, if &vh[4..6] == "00" { "11" } else { "00" });
        let out = kzg_verify(&setup, &c, &be(z), &be(y), &pi, Some(&wrong)).unwrap();
        assert_eq!((out["valid"].clone(), out["opens"].clone()), (json!(false), json!(true)));
        // another value, another point, another setup: no
        assert_eq!(kzg_verify(&setup, &c, &be(z), &be(y + Scalar::one()), &pi, None).unwrap()["valid"], json!(false));
        assert_eq!(kzg_verify(&setup, &c, &be(z + Scalar::one()), &be(y), &pi, None).unwrap()["valid"], json!(false));
        let other = json!({"protocol": "kzg", "tau_g2": hex0x(&(G2Projective::generator() * (tau + Scalar::one())).to_affine_vartime().to_compressed())});
        assert_eq!(kzg_verify(&other, &c, &be(z), &be(y), &pi, None).unwrap()["valid"], json!(false));
        // malformed inputs are refused, not answered
        assert!(kzg_verify(&setup, &c[..90], &be(z), &be(y), &pi, None).unwrap_err().starts_with("UOL-ZK-001"));
        let r = hex0x(&R);
        assert!(kzg_verify(&setup, &c, &r, &be(y), &pi, None).unwrap_err().starts_with("UOL-ZK-004"));
        assert!(kzg_verify(&setup, &c, &be(z), &r, &pi, None).unwrap_err().starts_with("UOL-ZK-004"));
        let mut off = commit.to_compressed();
        off[47] ^= 1;
        let refused = kzg_verify(&setup, &hex0x(&off), &be(z), &be(y), &pi, None);
        assert!(refused.is_err());
    }
}
