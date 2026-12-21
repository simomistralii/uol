//! BIP-39 in the signer: the English word list, the checksum, and new phrases
//! made from a declared entropy source. With these here, a phrase the program
//! holds goes from the interpreter to the signer in the same process and never
//! crosses into the Python sidecar.

use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

const WORDS: &str = include_str!("../../../assets/bip39-english.txt");

fn words() -> Vec<&'static str> {
    WORDS.lines().map(str::trim).filter(|w| !w.is_empty()).collect()
}

/// Words per phrase and the entropy bytes they carry.
fn entropy_len(words: usize) -> Option<usize> {
    match words {
        12 => Some(16),
        15 => Some(20),
        18 => Some(24),
        21 => Some(28),
        24 => Some(32),
        _ => None,
    }
}

/// The entropy of a phrase whose words and checksum are right, or None. The
/// phrase is read as the sidecar reads it: split on whitespace, words as typed.
pub fn entropy(phrase: &str) -> Option<Zeroizing<Vec<u8>>> {
    let list = words();
    let parts: Vec<&str> = phrase.split_whitespace().collect();
    let size = entropy_len(parts.len())?;
    let mut bits = Zeroizing::new(Vec::with_capacity(parts.len() * 11));
    for part in &parts {
        let idx = list.iter().position(|w| w == part)?;
        for i in (0..11).rev() {
            bits.push(((idx >> i) & 1) as u8);
        }
    }
    let mut out = Zeroizing::new(vec![0u8; size]);
    for (i, bit) in bits[..size * 8].iter().enumerate() {
        out[i / 8] |= bit << (7 - i % 8);
    }
    let digest = Sha256::digest(&out[..]);
    let cs = size / 4;
    for i in 0..cs {
        if bits[size * 8 + i] != (digest[0] >> (7 - i)) & 1 {
            return None;
        }
    }
    Some(out)
}

pub fn valid(phrase: &str) -> bool {
    phrase.is_ascii() && entropy(phrase).is_some()
}

/// The phrase that carries these entropy bytes.
pub fn phrase_of(entropy: &[u8]) -> Result<Zeroizing<String>, String> {
    if !matches!(entropy.len(), 16 | 20 | 24 | 28 | 32) {
        return Err("entropy must be 128, 160, 192, 224 or 256 bits".to_string());
    }
    let list = words();
    let checksum = Sha256::digest(entropy)[0];
    let total = entropy.len() * 8 + entropy.len() / 4;
    let bit = |i: usize| -> usize {
        if i < entropy.len() * 8 {
            ((entropy[i / 8] >> (7 - i % 8)) & 1) as usize
        } else {
            ((checksum >> (7 - (i - entropy.len() * 8))) & 1) as usize
        }
    };
    let mut out = Zeroizing::new(String::new());
    for w in 0..total / 11 {
        let idx = (0..11).fold(0usize, |acc, j| (acc << 1) | bit(w * 11 + j));
        if w > 0 {
            out.push(' ');
        }
        out.push_str(list[idx]);
    }
    Ok(out)
}

/// The only randomness the signer produces, from the source the program
/// declared. The derivations match the sidecar's reference byte for byte.
pub fn entropy_from(kind: &str, arg: Option<&str>, test_only: bool, size: usize) -> Result<Zeroizing<Vec<u8>>, String> {
    let mut out = Zeroizing::new(vec![0u8; size]);
    match kind.to_lowercase().as_str() {
        "hardware" => {
            getrandom::getrandom(&mut out[..]).map_err(|e| format!("the operating system gave no randomness: {}", e))?;
        }
        "seed_file" => {
            let path = arg.filter(|a| !a.is_empty()).ok_or("entropy seed_file needs a path")?;
            let raw = std::fs::read(path).map_err(|e| format!("entropy seed_file {:?} cannot be read: {}", path, e))?;
            let raw = Zeroizing::new(raw);
            let raw = &raw[..raw.len().min(65536)];
            if raw.len() < 16 {
                return Err(format!("entropy seed_file {:?} holds fewer than 16 bytes", path));
            }
            let mut h = Sha256::new();
            h.update(b"uol-seed-file");
            h.update(raw);
            let d = h.finalize();
            let n = size.min(32);
            out[..n].copy_from_slice(&d[..n]);
        }
        "deterministic" => {
            if !test_only {
                return Err("deterministic entropy is test-only and must be marked @test-only".to_string());
            }
            let seed = arg.unwrap_or("");
            let mut filled = 0;
            let mut counter = 0u8;
            while filled < size {
                let mut h = Sha256::new();
                h.update(b"uol-deterministic");
                h.update(seed.as_bytes());
                h.update([counter]);
                let d = h.finalize();
                let n = (size - filled).min(32);
                out[filled..filled + n].copy_from_slice(&d[..n]);
                filled += n;
                counter = counter.wrapping_add(1);
            }
        }
        "" => {
            return Err("no entropy source declared: a program that generates key material must declare one \
                        (entropy hardware, entropy seed_file(\"path\") or @test-only entropy deterministic(\"seed\"))"
                .to_string())
        }
        other => return Err(format!("unknown entropy source {:?}", other)),
    }
    Ok(out)
}

/// A new phrase of `words` words from the declared source.
pub fn generate(words: usize, kind: &str, arg: Option<&str>, test_only: bool) -> Result<Zeroizing<String>, String> {
    let size = entropy_len(words).ok_or("word count must be 12, 15, 18, 21 or 24")?;
    let e = entropy_from(kind, arg, test_only, size)?;
    phrase_of(&e)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_word_list_and_the_bip39_vectors() {
        assert_eq!(words().len(), 2048);
        // BIP-39 reference vectors (Trezor's list)
        let p = phrase_of(&[0u8; 16]).unwrap();
        assert_eq!(&*p, "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about");
        let p = phrase_of(&[0x7f; 16]).unwrap();
        assert_eq!(&*p, "legal winner thank year wave sausage worth useful legal winner thank yellow");
        let p = phrase_of(&[0xff; 32]).unwrap();
        assert_eq!(&*p, "zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo vote");
        assert!(valid("test test test test test test test test test test test junk"));
        assert!(!valid("test test test test test test test test test test test test"));
        assert!(!valid("abandon abandon"));
        assert_eq!(&entropy(&p).unwrap()[..], &[0xff; 32]);
    }

    #[test]
    fn deterministic_entropy_is_test_only_and_a_source_is_required() {
        assert!(generate(12, "deterministic", Some("x"), false).is_err());
        assert!(generate(12, "", None, false).unwrap_err().starts_with("no entropy source declared"));
        let a = generate(12, "deterministic", Some("x"), true).unwrap();
        assert_eq!(a, generate(12, "deterministic", Some("x"), true).unwrap());
        assert!(valid(&a));
        assert!(valid(&generate(24, "hardware", None, false).unwrap()));
        assert!(generate(13, "hardware", None, false).is_err());
        // the sidecar's reference makes the same phrase from the same seed
        assert_eq!(&*a, "okay burger filter absurd issue adjust found expire fatigue today project chimney");
    }
}
