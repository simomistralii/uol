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

pub mod ct;
pub mod slip39;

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

// ---------------------------------------------------------------- MuSig2

fn point_bytes(point: &k256::ProjectivePoint) -> [u8; 33] {
    use k256::elliptic_curve::sec1::ToEncodedPoint;
    let mut out = [0u8; 33];
    out.copy_from_slice(point.to_affine().to_encoded_point(true).as_bytes());
    out
}

fn reduce(bytes: [u8; 32]) -> Scalar {
    use k256::elliptic_curve::ops::Reduce;
    <Scalar as Reduce<k256::U256>>::reduce_bytes(&bytes.into())
}

fn public_scalar(bytes: &[u8], what: &str) -> Result<Scalar, String> {
    if bytes.len() != 32 {
        return Err(format!("{} is 32 bytes", what));
    }
    let mut b = [0u8; 32];
    b.copy_from_slice(bytes);
    Option::<Scalar>::from(Scalar::from_repr(b.into())).ok_or_else(|| format!("{} is out of range", what))
}

/// BIP-327 NonceGen: a secret nonce (k1, k2, pk) and its public nonce. `rand_` must
/// be fresh randomness; the other inputs only make a repeated `rand_` less harmful.
pub fn musig_nonce_gen(
    sk: &[u8; 32],
    pk: &[u8],
    aggpk: Option<&[u8]>,
    msg: Option<&[u8]>,
    extra_in: Option<&[u8]>,
    rand_: &[u8; 32],
) -> Result<(Zeroizing<[u8; 97]>, [u8; 66]), String> {
    if pk.len() != 33 {
        return Err("a MuSig2 public key is 33 bytes".into());
    }
    let aux = tagged_hash("MuSig/aux", &[rand_]);
    let mut rand = Zeroizing::new([0u8; 32]);
    for i in 0..32 {
        rand[i] = sk[i] ^ aux[i];
    }
    let aggpk = aggpk.unwrap_or(&[]);
    if !aggpk.is_empty() && aggpk.len() != 32 {
        return Err("aggpk is 32 bytes".into());
    }
    let mut msg_prefixed = Vec::new();
    match msg {
        None => msg_prefixed.push(0u8),
        Some(m) => {
            msg_prefixed.push(1u8);
            msg_prefixed.extend_from_slice(&(m.len() as u64).to_be_bytes());
            msg_prefixed.extend_from_slice(m);
        }
    }
    let extra = extra_in.unwrap_or(&[]);
    let mut secnonce = Zeroizing::new([0u8; 97]);
    let mut pubnonce = [0u8; 66];
    for i in 0..2u8 {
        let h = Zeroizing::new(tagged_hash(
            "MuSig/nonce",
            &[
                &rand[..],
                &[pk.len() as u8],
                pk,
                &[aggpk.len() as u8],
                aggpk,
                &msg_prefixed,
                &(extra.len() as u32).to_be_bytes(),
                extra,
                &[i],
            ],
        ));
        let k = reduce(*h);
        if bool::from(k.is_zero()) {
            return Err("a secret nonce is zero".into());
        }
        let at = 32 * i as usize;
        secnonce[at..at + 32].copy_from_slice(&k.to_repr());
        pubnonce[33 * i as usize..33 * (i as usize + 1)].copy_from_slice(&point_bytes(&(k256::ProjectivePoint::GENERATOR * k)));
    }
    secnonce[64..97].copy_from_slice(pk);
    Ok((secnonce, pubnonce))
}

/// BIP-327 Sign, for the secret part only: s = k1 + b*k2 + e*a*g*d, with k1 and k2
/// negated when the aggregate nonce R has an odd y. b, e, a and g (the parity of
/// the aggregate key times the tweak accumulator) are public and computed by the
/// caller from the session. Returns the partial signature, the public nonce and
/// the public key, so the caller can check the partial signature.
pub fn musig_sign(
    sk: &[u8; 32],
    secnonce: &[u8],
    b: Scalar,
    e: Scalar,
    a: Scalar,
    g: Scalar,
    negate_nonce: bool,
) -> Result<([u8; 32], [u8; 66], [u8; 33]), String> {
    if secnonce.len() != 97 {
        return Err("a secret nonce is 97 bytes".into());
    }
    let nonce = |at: usize| -> Result<Scalar, String> {
        let mut raw = Zeroizing::new([0u8; 32]);
        raw.copy_from_slice(&secnonce[at..at + 32]);
        Option::<Scalar>::from(Scalar::from_repr((*raw).into()))
            .filter(|k| !bool::from(k.is_zero()))
            .ok_or_else(|| "first or second secret nonce value is out of range.".to_string())
    };
    let k1_ = nonce(0)?;
    let k2_ = nonce(32)?;
    let d_ = Option::<Scalar>::from(Scalar::from_repr((*sk).into()))
        .filter(|d| !bool::from(d.is_zero()))
        .ok_or("secret key value is out of range.")?;
    let pk = point_bytes(&(k256::ProjectivePoint::GENERATOR * d_));
    if pk[..] != secnonce[64..97] {
        return Err("Public key does not match nonce_gen argument".into());
    }
    let (k1, k2) = if negate_nonce { (-k1_, -k2_) } else { (k1_, k2_) };
    let s = k1 + b * k2 + e * a * g * d_;
    let mut pubnonce = [0u8; 66];
    pubnonce[..33].copy_from_slice(&point_bytes(&(k256::ProjectivePoint::GENERATOR * k1_)));
    pubnonce[33..].copy_from_slice(&point_bytes(&(k256::ProjectivePoint::GENERATOR * k2_)));
    let mut psig = [0u8; 32];
    psig.copy_from_slice(&s.to_repr());
    Ok((psig, pubnonce, pk))
}

// ---------------------------------------------------------------- FROST (RFC 9591)

/// expand_message_xmd with SHA-256 (RFC 9380, 5.3.1), for 48 bytes.
fn expand_xmd_48(msg: &[&[u8]], dst: &[u8]) -> Zeroizing<[u8; 48]> {
    use sha2::{Digest, Sha256};
    let dst_prime: Vec<u8> = dst.iter().copied().chain(std::iter::once(dst.len() as u8)).collect();
    let mut h = Sha256::new();
    h.update([0u8; 64]);
    for m in msg {
        h.update(m);
    }
    h.update(48u16.to_be_bytes());
    h.update([0u8]);
    h.update(&dst_prime);
    let b0 = Zeroizing::new(h.finalize());
    let mut out = Zeroizing::new([0u8; 48]);
    let mut prev = Zeroizing::new([0u8; 32]);
    for i in 1..=2u8 {
        let mut h = Sha256::new();
        if i == 1 {
            h.update(&b0[..]);
        } else {
            let x: Vec<u8> = b0.iter().zip(prev.iter()).map(|(a, b)| a ^ b).collect();
            h.update(&x);
        }
        h.update([i]);
        h.update(&dst_prime);
        prev.copy_from_slice(&h.finalize());
        let at = (i as usize - 1) * 32;
        let take = if i == 1 { 32 } else { 16 };
        out[at..at + take].copy_from_slice(&prev[..take]);
    }
    out
}

/// A 48-byte big-endian number reduced mod n: hash_to_field for one scalar.
fn scalar_from_48(bytes: &[u8; 48]) -> Scalar {
    // value = hi * 2^256 + lo, with hi < 2^128
    let mut hi = [0u8; 32];
    hi[16..].copy_from_slice(&bytes[..16]);
    let mut lo = [0u8; 32];
    lo.copy_from_slice(&bytes[16..]);
    let two128 = {
        let mut b = [0u8; 32];
        b[15] = 1;
        reduce(b)
    };
    reduce(hi) * two128 * two128 + reduce(lo)
}

/// RFC 9591 round 1 for one signer: the hiding and binding nonces, each
/// H3(random || share) under the ciphersuite's context, and their commitments.
pub fn frost_commit(
    share: &[u8; 32],
    hiding_rand: &[u8; 32],
    binding_rand: &[u8; 32],
    context: &str,
) -> Result<([u8; 32], [u8; 32], [u8; 33], [u8; 33]), String> {
    let s = Option::<Scalar>::from(Scalar::from_repr((*share).into()))
        .filter(|d| !bool::from(d.is_zero()))
        .ok_or("the signing share is out of range")?;
    let mut dst = context.as_bytes().to_vec();
    dst.extend_from_slice(b"nonce");
    let enc = Zeroizing::new(s.to_repr());
    let d = scalar_from_48(&expand_xmd_48(&[hiding_rand, &enc[..]], &dst));
    let e = scalar_from_48(&expand_xmd_48(&[binding_rand, &enc[..]], &dst));
    let mut dh = [0u8; 32];
    dh.copy_from_slice(&d.to_repr());
    let mut eh = [0u8; 32];
    eh.copy_from_slice(&e.to_repr());
    Ok((
        dh,
        eh,
        point_bytes(&(k256::ProjectivePoint::GENERATOR * d)),
        point_bytes(&(k256::ProjectivePoint::GENERATOR * e)),
    ))
}

/// RFC 9591 round 2 for one signer, the secret part only:
/// z = d + e*rho + lambda*c*(±share + offset), with d and e negated when the
/// group commitment needs an even y (the BIP-340 variant). rho, lambda, c, the
/// offset (a Taproot tweak) and both signs are public; the caller computes them.
#[allow(clippy::too_many_arguments)]
pub fn frost_sign(
    share: &[u8; 32],
    hiding: &[u8; 32],
    binding: &[u8; 32],
    rho: Scalar,
    lambda: Scalar,
    c: Scalar,
    negate_share: bool,
    offset: Scalar,
    negate_nonces: bool,
) -> Result<[u8; 32], String> {
    let secret = |b: &[u8; 32], what: &str| -> Result<Scalar, String> {
        Option::<Scalar>::from(Scalar::from_repr((*b).into()))
            .filter(|d| !bool::from(d.is_zero()))
            .ok_or_else(|| format!("the {} is out of range", what))
    };
    let s = secret(share, "signing share")?;
    let d = secret(hiding, "hiding nonce")?;
    let e = secret(binding, "binding nonce")?;
    let s = if negate_share { -s } else { s } + offset;
    let (d, e) = if negate_nonces { (-d, -e) } else { (d, e) };
    let z = d + e * rho + lambda * c * s;
    let mut out = [0u8; 32];
    out.copy_from_slice(&z.to_repr());
    Ok(out)
}

// ---------------------------------------------------------------- ML-DSA (FIPS 204)

/// The ML-DSA-65 seed of a package signing key: derived from the package's 32-byte
/// seed with a tag of its own, so the Ed25519 key and the ML-DSA key come from one
/// secret and neither reveals the other.
pub fn mldsa_seed(package_seed: &[u8; 32]) -> Zeroizing<[u8; 32]> {
    Zeroizing::new(tagged_hash("UOL/pkg/ML-DSA-65", &[package_seed]))
}

fn mldsa_key(xi: &[u8; 32]) -> ml_dsa::SigningKey<ml_dsa::MlDsa65> {
    let seed = ml_dsa::B32::from(*xi);
    ml_dsa::SigningKey::<ml_dsa::MlDsa65>::from_seed(&seed)
}

/// The encoded ML-DSA-65 public key (1952 bytes) of a FIPS 204 seed.
pub fn mldsa_public_key(xi: &[u8; 32]) -> Vec<u8> {
    use ml_dsa::Keypair;
    mldsa_key(xi).verifying_key().encode().to_vec()
}

/// An ML-DSA-65 signature (3309 bytes), the deterministic variant of FIPS 204's
/// ML-DSA.Sign, with a context string of at most 255 bytes.
pub fn mldsa_sign(xi: &[u8; 32], msg: &[u8], ctx: &[u8]) -> Result<Vec<u8>, String> {
    let key = mldsa_key(xi);
    let sig = key
        .expanded_key()
        .sign_deterministic(msg, ctx)
        .map_err(|_| "ML-DSA signing failed (a context is at most 255 bytes)".to_string())?;
    Ok(sig.encode().to_vec())
}

/// FIPS 204 ML-DSA.Verify for ML-DSA-65: false for a key or signature of the wrong
/// size or encoding, as for one that does not verify.
pub fn mldsa_verify(pk: &[u8], msg: &[u8], ctx: &[u8], sig: &[u8]) -> bool {
    let Ok(pk) = ml_dsa::EncodedVerifyingKey::<ml_dsa::MlDsa65>::try_from(pk) else { return false };
    let Ok(sig) = ml_dsa::EncodedSignature::<ml_dsa::MlDsa65>::try_from(sig) else { return false };
    let Some(sig) = ml_dsa::Signature::<ml_dsa::MlDsa65>::decode(&sig) else { return false };
    ml_dsa::VerifyingKey::<ml_dsa::MlDsa65>::decode(&pk).verify_with_context(msg, ctx, &sig)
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
                "ml-dsa": "ml-dsa 0.1 (FIPS 204, ML-DSA-65)",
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
            "musig_nonce_gen" => {
                let k = key32(field(req, "private_key")?)?;
                let pk = unhex(field(req, "public_key")?)?;
                let opt = |name: &str| -> Result<Option<Zeroizing<Vec<u8>>>, String> {
                    match req.get(name).and_then(|v| v.as_str()) {
                        Some(v) => Ok(Some(unhex(v)?)),
                        None => Ok(None),
                    }
                };
                let aggpk = opt("aggpk")?;
                let msg = opt("msg")?;
                let extra = opt("extra_in")?;
                let r = unhex(field(req, "rand")?)?;
                if r.len() != 32 {
                    return Err("rand is 32 bytes".into());
                }
                let mut rand_ = Zeroizing::new([0u8; 32]);
                rand_.copy_from_slice(&r);
                let (sec, pubn) = musig_nonce_gen(
                    &k,
                    &pk,
                    aggpk.as_deref().map(|v| &v[..]),
                    msg.as_deref().map(|v| &v[..]),
                    extra.as_deref().map(|v| &v[..]),
                    &rand_,
                )?;
                Ok(json!({ "secnonce": hex(&sec[..]), "pubnonce": hex(&pubn) }))
            }
            "musig_sign" => {
                let k = key32(field(req, "private_key")?)?;
                let secnonce = unhex(field(req, "secnonce")?)?;
                let b = public_scalar(&unhex(field(req, "b")?)?, "b")?;
                let e = public_scalar(&unhex(field(req, "e")?)?, "e")?;
                let a = public_scalar(&unhex(field(req, "a")?)?, "a")?;
                let g = public_scalar(&unhex(field(req, "g")?)?, "g")?;
                let negate = req.get("negate_nonce").and_then(|v| v.as_bool()).unwrap_or(false);
                let (psig, pubn, pk) = musig_sign(&k, &secnonce, b, e, a, g, negate)?;
                Ok(json!({ "psig": hex(&psig), "pubnonce": hex(&pubn), "public_key": hex(&pk) }))
            }
            "frost_commit" => {
                let k = key32(field(req, "share")?)?;
                let hr = unhex(field(req, "hiding_rand")?)?;
                let br = unhex(field(req, "binding_rand")?)?;
                if hr.len() != 32 || br.len() != 32 {
                    return Err("the nonce randomness is 32 bytes".into());
                }
                let mut h = [0u8; 32];
                h.copy_from_slice(&hr);
                let mut b = [0u8; 32];
                b.copy_from_slice(&br);
                let (d, e, dc, ec) = frost_commit(&k, &h, &b, field(req, "context")?)?;
                let (d, e) = (Zeroizing::new(d), Zeroizing::new(e));
                Ok(json!({ "hiding": hex(&d[..]), "binding": hex(&e[..]),
                           "hiding_commitment": hex(&dc), "binding_commitment": hex(&ec) }))
            }
            "frost_sign" => {
                let k = key32(field(req, "share")?)?;
                let d = key32(field(req, "hiding")?)?;
                let e = key32(field(req, "binding")?)?;
                let rho = public_scalar(&unhex(field(req, "rho")?)?, "rho")?;
                let lambda = public_scalar(&unhex(field(req, "lambda")?)?, "lambda")?;
                let c = public_scalar(&unhex(field(req, "challenge")?)?, "challenge")?;
                let offset = public_scalar(&unhex(field(req, "offset")?)?, "offset")?;
                let neg_share = req.get("negate_share").and_then(|v| v.as_bool()).unwrap_or(false);
                let neg_nonces = req.get("negate_nonces").and_then(|v| v.as_bool()).unwrap_or(false);
                let z = frost_sign(&k, &d, &e, rho, lambda, c, neg_share, offset, neg_nonces)?;
                Ok(json!({ "share": hex(&z) }))
            }
            "mldsa_public_key" => {
                // the ML-DSA-65 key of a package seed (see mldsa_seed)
                let k = key32(field(req, "seed")?)?;
                Ok(json!({ "public_key": hex(&mldsa_public_key(&mldsa_seed(&k))), "scheme": "ml-dsa-65" }))
            }
            "mldsa_sign" => {
                let k = key32(field(req, "seed")?)?;
                let msg = unhex(field(req, "message")?)?;
                let ctx = unhex(req.get("context").and_then(|v| v.as_str()).unwrap_or(""))?;
                let xi = mldsa_seed(&k);
                Ok(json!({
                    "public_key": hex(&mldsa_public_key(&xi)),
                    "signature": hex(&mldsa_sign(&xi, &msg, &ctx)?),
                    "scheme": "ml-dsa-65",
                }))
            }
            "mldsa_verify" => {
                let pk = unhex(field(req, "public_key")?)?;
                let msg = unhex(field(req, "message")?)?;
                let ctx = unhex(req.get("context").and_then(|v| v.as_str()).unwrap_or(""))?;
                let sig = unhex(field(req, "signature")?)?;
                Ok(json!({ "valid": mldsa_verify(&pk, &msg, &ctx, &sig) }))
            }
            "slip39_split" => {
                // SLIP-39 shares of a secret; "random" supplies every random byte
                let secret = unhex(field(req, "secret")?)?;
                let random_pool = unhex(field(req, "random")?)?;
                let passphrase = req.get("passphrase").and_then(|v| v.as_str()).unwrap_or("").as_bytes().to_vec();
                let group_threshold = req.get("group_threshold").and_then(|v| v.as_u64()).unwrap_or(1) as u8;
                let groups: Vec<(u8, u8)> = req
                    .get("groups")
                    .and_then(|v| v.as_array())
                    .ok_or("missing groups")?
                    .iter()
                    .map(|g| {
                        let t = g.get(0).and_then(|v| v.as_u64()).ok_or("a group is [threshold, count]")?;
                        let n = g.get(1).and_then(|v| v.as_u64()).ok_or("a group is [threshold, count]")?;
                        if t > 16 || n > 16 {
                            return Err("a group has at most 16 members".to_string());
                        }
                        Ok((t as u8, n as u8))
                    })
                    .collect::<Result<_, String>>()?;
                if groups.is_empty() || groups.len() > 16 {
                    return Err("between 1 and 16 groups".into());
                }
                let e = req.get("iteration_exponent").and_then(|v| v.as_u64()).unwrap_or(1) as u8;
                let extendable = req.get("extendable").and_then(|v| v.as_bool()).unwrap_or(true);
                let mut at = 0usize;
                let mut random = |n: usize| -> Result<slip39::Secret, String> {
                    if at + n > random_pool.len() {
                        return Err("not enough random bytes given".into());
                    }
                    let out = Zeroizing::new(random_pool[at..at + n].to_vec());
                    at += n;
                    Ok(out)
                };
                let shares = slip39::split(group_threshold, &groups, &secret, &passphrase, e, extendable, &mut random)?;
                let out: Vec<Vec<String>> = shares.iter().map(|g| g.iter().map(|m| m.to_string()).collect()).collect();
                Ok(json!({ "groups": out }))
            }
            "slip39_combine" => {
                let list: Vec<String> = req
                    .get("mnemonics")
                    .and_then(|v| v.as_array())
                    .ok_or("missing mnemonics")?
                    .iter()
                    .map(|m| m.as_str().map(|s| s.to_string()).ok_or("a mnemonic is a string".to_string()))
                    .collect::<Result<_, _>>()?;
                let refs: Vec<&str> = list.iter().map(|s| s.as_str()).collect();
                let passphrase = req.get("passphrase").and_then(|v| v.as_str()).unwrap_or("").as_bytes().to_vec();
                let secret = slip39::combine(&refs, &passphrase)?;
                Ok(json!({ "secret": hex(&secret) }))
            }
            other => Err(format!("unknown op {:?}", other)),
        }
    };
    match run() {
        Ok(v) => v,
        Err(e) => json!({ "error": e }),
    }
}
