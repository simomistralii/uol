//! Post-quantum backups: a phrase (or a share of one) sealed to a vault's key so
//! that someone who keeps the box today and has a quantum computer later still
//! cannot open it.
//!
//! The key is hybrid, as the IETF's X-Wing and the TLS hybrids are: ML-KEM-768
//! (FIPS 203, RustCrypto `ml-kem`) beside secp256k1 Diffie-Hellman, so the box
//! holds while either one does. Both halves come from the vault's own BIP-39
//! phrase, inside this signer:
//!
//! - ML-KEM-768's 64-byte seed (d || z) is HMAC-SHA512(seed, "uol/pqbox/ml-kem-768");
//! - the secp256k1 key is HMAC-SHA256(seed, "uol/pqbox/secp256k1" || counter), the
//!   first counter that gives a valid scalar.
//!
//! Sealing encapsulates to the ML-KEM key, makes an ephemeral secp256k1 key and its
//! shared x coordinate with the vault's, and derives the box key as
//! HMAC-SHA256(ml-kem secret || dh x, "uol/pqbox/v1" || SHA-256(public key) ||
//! ML-KEM ciphertext || ephemeral public key). The text is sealed with
//! ChaCha20-Poly1305 under a fresh nonce, with the version and the key's hash as
//! associated data. A changed byte, or another vault, fails to open.
//!
//! Text forms: `uol-pqkey1:` and `uol-pqbox1:` followed by hex.

use hmac::{Hmac, Mac};
use k256::elliptic_curve::sec1::{FromEncodedPoint, ToEncodedPoint};
use ml_kem::{Decapsulate, KeyExport};
use serde_json::{json, Value as J};
use sha2::{Digest, Sha256, Sha512};
use zeroize::Zeroizing;

pub const KEY_PREFIX: &str = "uol-pqkey1:";
pub const BOX_PREFIX: &str = "uol-pqbox1:";
const VERSION: u8 = 1;
const EK_LEN: usize = 1184;
const CT_LEN: usize = 1088;
/// The most text a box holds: a phrase, a share, or a few of them.
pub const MAX_TEXT: usize = 4096;

type Ek = ml_kem::ml_kem_768::EncapsulationKey;
type Dk = ml_kem::ml_kem_768::DecapsulationKey;

fn err(code: &str, msg: impl Into<String>) -> String {
    format!("{}: {}", code, msg.into())
}

fn random<const N: usize>() -> Result<Zeroizing<[u8; N]>, String> {
    let mut out = Zeroizing::new([0u8; N]);
    getrandom::getrandom(&mut out[..]).map_err(|e| format!("the operating system gave no randomness: {}", e))?;
    Ok(out)
}

struct Vault {
    dk: Dk,
    ecdh: k256::NonZeroScalar,
}

fn vault(phrase: &str, passphrase: &str) -> Result<Vault, String> {
    if !phrase.is_ascii() || !crate::bip39::valid(phrase) {
        return Err(err("UOL-PQ-001", "the vault's phrase is not a valid BIP-39 phrase (word, count or checksum)"));
    }
    if !passphrase.is_ascii() {
        return Err(err("UOL-PQ-001", "a vault's passphrase is ASCII here"));
    }
    let words = Zeroizing::new(phrase.split_whitespace().collect::<Vec<_>>().join(" "));
    let seed = crate::bip39_seed(&words, passphrase);
    let mut mac = Hmac::<Sha512>::new_from_slice(&seed[..]).expect("HMAC takes a key of any length");
    mac.update(b"uol/pqbox/ml-kem-768");
    let kem_seed = Zeroizing::new(mac.finalize().into_bytes());
    let mut s = ml_kem::Seed::default();
    s.copy_from_slice(&kem_seed[..]);
    let dk = Dk::from_seed(s);
    for counter in 0u32..256 {
        let mut mac = Hmac::<Sha256>::new_from_slice(&seed[..]).expect("HMAC takes a key of any length");
        mac.update(b"uol/pqbox/secp256k1");
        mac.update(&counter.to_be_bytes());
        let bytes = Zeroizing::new(mac.finalize().into_bytes());
        if let Some(k) = Option::<k256::NonZeroScalar>::from(k256::NonZeroScalar::from_repr(k256::FieldBytes::clone_from_slice(&bytes[..]))) {
            return Ok(Vault { dk, ecdh: k });
        }
    }
    Err(err("UOL-PQ-001", "no secp256k1 key could be derived"))
}

fn point(k: &k256::NonZeroScalar) -> [u8; 33] {
    let p = (k256::ProjectivePoint::GENERATOR * k.as_ref()).to_affine().to_encoded_point(true);
    let mut out = [0u8; 33];
    out.copy_from_slice(p.as_bytes());
    out
}

fn public_bytes(v: &Vault) -> Vec<u8> {
    let mut out = v.dk.encapsulation_key().to_bytes().to_vec();
    out.extend_from_slice(&point(&v.ecdh));
    out
}

fn fingerprint(public: &[u8]) -> String {
    crate::hex(&Sha256::digest(public)[..8])
}

/// The vault's public key, from its phrase.
pub fn key(phrase: &str, passphrase: &str) -> Result<J, String> {
    let v = vault(phrase, passphrase)?;
    let public = public_bytes(&v);
    Ok(json!({"public": format!("{}{}", KEY_PREFIX, crate::hex(&public)), "fingerprint": fingerprint(&public),
              "scheme": "ml-kem-768+secp256k1"}))
}

fn parse_public(text: &str) -> Result<(Ek, k256::AffinePoint, Vec<u8>), String> {
    let body = text
        .strip_prefix(KEY_PREFIX)
        .ok_or_else(|| err("UOL-PQ-002", format!("a vault key starts with {}", KEY_PREFIX)))?;
    let raw = crate::unhex(body).map_err(|_| err("UOL-PQ-002", "a vault key is hex after its prefix"))?;
    if raw.len() != EK_LEN + 33 {
        return Err(err("UOL-PQ-002", format!("a vault key is {} bytes", EK_LEN + 33)));
    }
    let mut ek_bytes = ml_kem::array::Array::<u8, _>::default();
    ek_bytes.copy_from_slice(&raw[..EK_LEN]);
    // FIPS 203's input check: every coefficient below q (the "modulus check")
    let ek = Ek::new(&ek_bytes).map_err(|_| err("UOL-PQ-002", "the ML-KEM half of the vault key is not a valid key"))?;
    let enc = k256::EncodedPoint::from_bytes(&raw[EK_LEN..])
        .map_err(|_| err("UOL-PQ-002", "the secp256k1 half of the vault key is not a point"))?;
    let p = Option::<k256::AffinePoint>::from(k256::AffinePoint::from_encoded_point(&enc))
        .ok_or_else(|| err("UOL-PQ-002", "the secp256k1 half of the vault key is not a point"))?;
    Ok((ek, p, raw.to_vec()))
}

fn dh_x(secret: &k256::NonZeroScalar, other: &k256::AffinePoint) -> Zeroizing<[u8; 32]> {
    let shared = (k256::ProjectivePoint::from(*other) * secret.as_ref()).to_affine().to_encoded_point(false);
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(shared.x().expect("not the identity: both keys are nonzero on a prime-order group"));
    out
}

fn box_key(kem_ss: &[u8], dh: &[u8; 32], public: &[u8], ct: &[u8], eph: &[u8]) -> Zeroizing<[u8; 32]> {
    let mut ikm = Zeroizing::new(kem_ss.to_vec());
    ikm.extend_from_slice(&dh[..]);
    let mut mac = Hmac::<Sha256>::new_from_slice(&ikm).expect("HMAC takes a key of any length");
    mac.update(b"uol/pqbox/v1");
    mac.update(&Sha256::digest(public));
    mac.update(ct);
    mac.update(eph);
    let mut k = Zeroizing::new([0u8; 32]);
    k.copy_from_slice(&mac.finalize().into_bytes());
    k
}

fn aad(public: &[u8]) -> Vec<u8> {
    let mut a = BOX_PREFIX.as_bytes().to_vec();
    a.extend_from_slice(&Sha256::digest(public));
    a
}

/// Seal `text` to a vault's public key.
pub fn seal(public_text: &str, text: &str) -> Result<J, String> {
    use chacha20poly1305::aead::{Aead, KeyInit, Payload};
    if text.is_empty() || text.len() > MAX_TEXT {
        return Err(err("UOL-PQ-003", format!("a box holds 1 to {} bytes of text", MAX_TEXT)));
    }
    let (ek, vault_point, public) = parse_public(public_text)?;
    let m = random::<32>()?;
    let (ct, kem_ss) = ek.encapsulate_deterministic(&ml_kem::B32::from(*m));
    let kem_ss = Zeroizing::new(kem_ss);
    let eph_bytes = random::<32>()?;
    let eph = Option::<k256::NonZeroScalar>::from(k256::NonZeroScalar::from_repr((*eph_bytes).into()))
        .ok_or_else(|| err("UOL-PQ-003", "the ephemeral key was out of range; try again"))?;
    let eph_pub = point(&eph);
    let k = box_key(&kem_ss[..], &dh_x(&eph, &vault_point), &public, &ct[..], &eph_pub);
    let nonce = random::<12>()?;
    let sealed = chacha20poly1305::ChaCha20Poly1305::new(chacha20poly1305::Key::from_slice(&k[..]))
        .encrypt(chacha20poly1305::Nonce::from_slice(&nonce[..]), Payload { msg: text.as_bytes(), aad: &aad(&public) })
        .map_err(|_| err("UOL-PQ-003", "the text could not be sealed"))?;
    let mut out = vec![VERSION];
    out.extend_from_slice(&ct[..]);
    out.extend_from_slice(&eph_pub);
    out.extend_from_slice(&nonce[..]);
    out.extend_from_slice(&sealed);
    Ok(json!({"box": format!("{}{}", BOX_PREFIX, crate::hex(&out)), "fingerprint": fingerprint(&public),
              "scheme": "ml-kem-768+secp256k1, chacha20poly1305"}))
}

/// Open a box with the vault's phrase.
pub fn open(phrase: &str, passphrase: &str, box_text: &str) -> Result<J, String> {
    use chacha20poly1305::aead::{Aead, KeyInit, Payload};
    let body = box_text
        .strip_prefix(BOX_PREFIX)
        .ok_or_else(|| err("UOL-PQ-004", format!("a box starts with {}", BOX_PREFIX)))?;
    let raw = crate::unhex(body).map_err(|_| err("UOL-PQ-004", "a box is hex after its prefix"))?;
    let fixed = 1 + CT_LEN + 33 + 12 + 16;
    if raw.len() <= fixed || raw[0] != VERSION {
        return Err(err("UOL-PQ-004", "not a box this version of UOL made"));
    }
    let v = vault(phrase, passphrase)?;
    let public = public_bytes(&v);
    let ct_bytes = &raw[1..1 + CT_LEN];
    let eph_bytes = &raw[1 + CT_LEN..1 + CT_LEN + 33];
    let nonce = &raw[1 + CT_LEN + 33..1 + CT_LEN + 45];
    let mut ct = ml_kem::ml_kem_768::Ciphertext::default();
    ct.copy_from_slice(ct_bytes);
    // ML-KEM rejects implicitly: a wrong ciphertext gives a wrong secret, and the tag below fails
    let kem_ss = Zeroizing::new(v.dk.decapsulate(&ct));
    let enc = k256::EncodedPoint::from_bytes(eph_bytes).map_err(|_| err("UOL-PQ-004", "the box is damaged"))?;
    let eph = Option::<k256::AffinePoint>::from(k256::AffinePoint::from_encoded_point(&enc))
        .ok_or_else(|| err("UOL-PQ-004", "the box is damaged"))?;
    let k = box_key(&kem_ss[..], &dh_x(&v.ecdh, &eph), &public, ct_bytes, eph_bytes);
    let plain = chacha20poly1305::ChaCha20Poly1305::new(chacha20poly1305::Key::from_slice(&k[..]))
        .decrypt(chacha20poly1305::Nonce::from_slice(nonce), Payload { msg: &raw[1 + CT_LEN + 45..], aad: &aad(&public) })
        .map(Zeroizing::new)
        .map_err(|_| err("UOL-PQ-004", "the box does not open with this phrase: it is for another vault, or it was changed"))?;
    let text = std::str::from_utf8(&plain).map_err(|_| err("UOL-PQ-004", "the box holds no text"))?;
    Ok(json!({"text": text, "fingerprint": fingerprint(&public)}))
}
