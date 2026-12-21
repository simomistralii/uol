//! SLIP-0039: a secret split into word shares, any `threshold` of which give it back.
//!
//! This follows the reference implementation (trezor/python-shamir-mnemonic) and
//! is checked against its published test vectors. Every value here is secret:
//! shares, the encrypted master secret and the master secret itself are kept in
//! `Zeroizing` buffers. The randomness a split needs is passed in by the caller,
//! so a split is reproducible in tests and the operating system's generator is
//! the only source in use.
//!
//! GF(256) arithmetic uses log and exp tables, as the reference does; the table
//! lookups depend on the secret bytes, so this code is not constant time. It runs
//! once per backup or recovery, on the user's own machine.

use hmac::{Hmac, Mac};
use sha2::Sha256;
use zeroize::Zeroizing;

const RADIX_BITS: usize = 10;
const ID_BITS: usize = 15;
const ITER_EXP_BITS: usize = 4;
const CHECKSUM_WORDS: usize = 3;
const METADATA_WORDS: usize = 7; // id+ext+e (2), group/member parameters (2), checksum (3)
const MIN_STRENGTH_BITS: usize = 128;
const MIN_MNEMONIC_WORDS: usize = METADATA_WORDS + (MIN_STRENGTH_BITS + RADIX_BITS - 1) / RADIX_BITS;
const DIGEST_INDEX: u8 = 254;
const SECRET_INDEX: u8 = 255;
const DIGEST_BYTES: usize = 4;
const MAX_SHARES: usize = 16;
const BASE_ITERATIONS: u32 = 10000;
const ROUNDS: u8 = 4;

const WORDLIST: &str = include_str!("data/slip39-wordlist.txt");

fn words() -> Vec<&'static str> {
    WORDLIST.split_whitespace().collect()
}

pub type Secret = Zeroizing<Vec<u8>>;

#[derive(Clone)]
pub struct Share {
    pub identifier: u16,
    pub extendable: bool,
    pub iteration_exponent: u8,
    pub group_index: u8,
    pub group_threshold: u8,
    pub group_count: u8,
    pub index: u8,
    pub member_threshold: u8,
    pub value: Secret,
}

// ------------------------------------------------------------------ GF(256)

fn tables() -> ([u8; 255], [u8; 256]) {
    let mut exp = [0u8; 255];
    let mut log = [0u8; 256];
    let mut poly: u16 = 1;
    for i in 0..255 {
        exp[i] = poly as u8;
        log[poly as usize] = i as u8;
        poly = (poly << 1) ^ poly;
        if poly & 0x100 != 0 {
            poly ^= 0x11B;
        }
    }
    (exp, log)
}

fn interpolate(shares: &[(u8, &[u8])], x: u8) -> Result<Secret, String> {
    let mut xs: Vec<u8> = shares.iter().map(|s| s.0).collect();
    xs.sort_unstable();
    xs.dedup();
    if xs.len() != shares.len() {
        return Err("Invalid set of shares. Share indices must be unique.".into());
    }
    let len = shares[0].1.len();
    if shares.iter().any(|s| s.1.len() != len) {
        return Err("Invalid set of shares. All share values must have the same length.".into());
    }
    if let Some(s) = shares.iter().find(|s| s.0 == x) {
        return Ok(Zeroizing::new(s.1.to_vec()));
    }
    let (exp, log) = tables();
    let log_prod: u32 = shares.iter().map(|s| log[(s.0 ^ x) as usize] as u32).sum();
    let mut out = Zeroizing::new(vec![0u8; len]);
    for (sx, value) in shares {
        let others: u32 = shares.iter().map(|o| log[(sx ^ o.0) as usize] as u32).sum();
        let basis = (log_prod + 255 * 32 - log[(sx ^ x) as usize] as u32 - others) % 255;
        for (o, v) in out.iter_mut().zip(value.iter()) {
            if *v != 0 {
                *o ^= exp[((log[*v as usize] as u32 + basis) % 255) as usize];
            }
        }
    }
    Ok(out)
}

fn digest(random_part: &[u8], secret: &[u8]) -> [u8; DIGEST_BYTES] {
    let mut mac = Hmac::<Sha256>::new_from_slice(random_part).expect("any key length");
    mac.update(secret);
    let full = mac.finalize().into_bytes();
    let mut out = [0u8; DIGEST_BYTES];
    out.copy_from_slice(&full[..DIGEST_BYTES]);
    out
}

/// Split `secret` into `count` shares, any `threshold` of which recover it.
/// `random` must hold enough fresh bytes: (threshold - 2) shares, plus one
/// random part, when threshold > 1.
fn split_secret(threshold: u8, count: u8, secret: &[u8], random: &mut dyn FnMut(usize) -> Result<Secret, String>) -> Result<Vec<(u8, Secret)>, String> {
    if threshold < 1 {
        return Err("The requested threshold must be a positive integer.".into());
    }
    if threshold > count {
        return Err("The requested threshold must not exceed the number of shares.".into());
    }
    if count as usize > MAX_SHARES {
        return Err(format!("The requested number of shares must not exceed {}.", MAX_SHARES));
    }
    if threshold == 1 {
        return Ok((0..count).map(|i| (i, Zeroizing::new(secret.to_vec()))).collect());
    }
    let random_count = threshold - 2;
    let mut shares: Vec<(u8, Secret)> = Vec::new();
    for i in 0..random_count {
        shares.push((i, random(secret.len())?));
    }
    let random_part = random(secret.len() - DIGEST_BYTES)?;
    let mut digest_share = Zeroizing::new(digest(&random_part, secret).to_vec());
    digest_share.extend_from_slice(&random_part);
    let mut base: Vec<(u8, &[u8])> = shares.iter().map(|(i, v)| (*i, &v[..])).collect();
    base.push((DIGEST_INDEX, &digest_share[..]));
    base.push((SECRET_INDEX, secret));
    let mut more = Vec::new();
    for i in random_count..count {
        more.push((i, interpolate(&base, i)?));
    }
    shares.extend(more);
    Ok(shares)
}

fn recover_secret(threshold: u8, shares: &[(u8, &[u8])]) -> Result<Secret, String> {
    if threshold == 1 {
        return Ok(Zeroizing::new(shares[0].1.to_vec()));
    }
    let secret = interpolate(shares, SECRET_INDEX)?;
    let digest_share = interpolate(shares, DIGEST_INDEX)?;
    if digest(&digest_share[DIGEST_BYTES..], &secret)[..] != digest_share[..DIGEST_BYTES] {
        return Err("Invalid digest of the shared secret.".into());
    }
    Ok(secret)
}

// ------------------------------------------------------------------ encryption

fn round_function(i: u8, passphrase: &[u8], e: u8, salt: &[u8], r: &[u8]) -> Secret {
    let mut password = Zeroizing::new(vec![i]);
    password.extend_from_slice(passphrase);
    let mut s = salt.to_vec();
    s.extend_from_slice(r);
    let mut out = Zeroizing::new(vec![0u8; r.len()]);
    pbkdf2::pbkdf2_hmac::<Sha256>(&password, &s, (BASE_ITERATIONS << e) / ROUNDS as u32, &mut out);
    out
}

fn salt(identifier: u16, extendable: bool) -> Vec<u8> {
    if extendable {
        return Vec::new();
    }
    let mut s = b"shamir".to_vec();
    s.extend_from_slice(&identifier.to_be_bytes());
    s
}

fn feistel(input: &[u8], passphrase: &[u8], e: u8, identifier: u16, extendable: bool, decrypt: bool) -> Secret {
    let half = input.len() / 2;
    let mut l = Zeroizing::new(input[..half].to_vec());
    let mut r = Zeroizing::new(input[half..].to_vec());
    let salt = salt(identifier, extendable);
    let order: Vec<u8> = if decrypt { (0..ROUNDS).rev().collect() } else { (0..ROUNDS).collect() };
    for i in order {
        let f = round_function(i, passphrase, e, &salt, &r);
        let next: Secret = Zeroizing::new(l.iter().zip(f.iter()).map(|(a, b)| a ^ b).collect());
        l = r;
        r = next;
    }
    let mut out = Zeroizing::new(r.to_vec());
    out.extend_from_slice(&l);
    out
}

// ------------------------------------------------------------------ words

const GEN: [u32; 10] = [
    0xE0E040, 0x1C1C080, 0x3838100, 0x7070200, 0xE0E0009, 0x1C0C2412, 0x38086C24, 0x3090FC48, 0x21B1F890, 0x3F3F120,
];

fn polymod(values: &[u32]) -> u32 {
    let mut chk: u32 = 1;
    for v in values {
        let b = chk >> 20;
        chk = ((chk & 0xFFFFF) << 10) ^ v;
        for (i, g) in GEN.iter().enumerate() {
            if (b >> i) & 1 == 1 {
                chk ^= g;
            }
        }
    }
    chk
}

fn customization(extendable: bool) -> &'static [u8] {
    if extendable {
        b"shamir_extendable"
    } else {
        b"shamir"
    }
}

fn checksum(data: &[u32], extendable: bool) -> [u32; 3] {
    let mut values: Vec<u32> = customization(extendable).iter().map(|b| *b as u32).collect();
    values.extend_from_slice(data);
    values.extend_from_slice(&[0, 0, 0]);
    let p = polymod(&values) ^ 1;
    [(p >> 20) & 1023, (p >> 10) & 1023, p & 1023]
}

fn checksum_ok(data: &[u32], extendable: bool) -> bool {
    let mut values: Vec<u32> = customization(extendable).iter().map(|b| *b as u32).collect();
    values.extend_from_slice(data);
    polymod(&values) == 1
}

pub fn encode(share: &Share) -> Zeroizing<String> {
    let list = words();
    let id_exp = ((share.identifier as u32) << (ITER_EXP_BITS + 1)) | ((share.extendable as u32) << ITER_EXP_BITS) | share.iteration_exponent as u32;
    let params = ((share.group_index as u32) << 16)
        | (((share.group_threshold - 1) as u32) << 12)
        | (((share.group_count - 1) as u32) << 8)
        | ((share.index as u32) << 4)
        | (share.member_threshold - 1) as u32;
    let mut data = vec![id_exp >> 10, id_exp & 1023, params >> 10, params & 1023];
    let value_words = (share.value.len() * 8 + RADIX_BITS - 1) / RADIX_BITS;
    // the value as a big-endian bit string, padded with zeros on the left
    let mut bits: Vec<u8> = vec![0; value_words * RADIX_BITS - share.value.len() * 8];
    for byte in share.value.iter() {
        for k in (0..8).rev() {
            bits.push((byte >> k) & 1);
        }
    }
    for chunk in bits.chunks(RADIX_BITS) {
        data.push(chunk.iter().fold(0u32, |a, b| (a << 1) | *b as u32));
    }
    let cs = checksum(&data, share.extendable);
    data.extend_from_slice(&cs);
    Zeroizing::new(data.iter().map(|i| list[*i as usize]).collect::<Vec<_>>().join(" "))
}

pub fn decode(mnemonic: &str) -> Result<Share, String> {
    let list = words();
    let mut data = Vec::new();
    for w in mnemonic.split_whitespace() {
        let w = w.to_lowercase();
        let i = list.iter().position(|x| *x == w).ok_or_else(|| "Invalid mnemonic word.".to_string())?;
        data.push(i as u32);
    }
    if data.len() < MIN_MNEMONIC_WORDS {
        return Err(format!("Invalid mnemonic length. The length of each mnemonic must be at least {} words.", MIN_MNEMONIC_WORDS));
    }
    let padding = (RADIX_BITS * (data.len() - METADATA_WORDS)) % 16;
    if padding > 8 {
        return Err("Invalid mnemonic length.".into());
    }
    let id_exp = (data[0] << 10) | data[1];
    let extendable = (id_exp >> ITER_EXP_BITS) & 1 == 1;
    if !checksum_ok(&data, extendable) {
        return Err("Invalid mnemonic checksum.".into());
    }
    let params = (data[2] << 10) | data[3];
    let value_data = &data[4..data.len() - CHECKSUM_WORDS];
    if value_data[0] >= 1 << (RADIX_BITS - padding) {
        return Err("Invalid mnemonic padding.".into());
    }
    let byte_count = (RADIX_BITS * value_data.len() - padding) / 8;
    let mut bits: Vec<u8> = Vec::new();
    for v in value_data {
        for k in (0..RADIX_BITS).rev() {
            bits.push(((v >> k) & 1) as u8);
        }
    }
    let bits = &bits[padding..];
    let value: Secret = Zeroizing::new(bits.chunks(8).map(|c| c.iter().fold(0u8, |a, b| (a << 1) | b)).collect());
    debug_assert_eq!(value.len(), byte_count);
    let group_threshold = ((params >> 12) & 15) as u8 + 1;
    let group_count = ((params >> 8) & 15) as u8 + 1;
    if group_threshold > group_count {
        return Err("Invalid mnemonic. Group threshold cannot be greater than group count.".into());
    }
    Ok(Share {
        identifier: (id_exp >> (ITER_EXP_BITS + 1)) as u16,
        extendable,
        iteration_exponent: (id_exp & 15) as u8,
        group_index: ((params >> 16) & 15) as u8,
        group_threshold,
        group_count,
        index: ((params >> 4) & 15) as u8,
        member_threshold: (params & 15) as u8 + 1,
        value,
    })
}

// ------------------------------------------------------------------ the whole scheme

/// Recover the master secret from SLIP-39 mnemonics.
pub fn combine(mnemonics: &[&str], passphrase: &[u8]) -> Result<Secret, String> {
    if mnemonics.is_empty() {
        return Err("The list of mnemonics is empty.".into());
    }
    if passphrase.iter().any(|c| !(32..=126).contains(c)) {
        return Err("The passphrase must contain only printable ASCII characters.".into());
    }
    let shares: Vec<Share> = mnemonics.iter().map(|m| decode(m)).collect::<Result<_, _>>()?;
    let first = &shares[0];
    for s in &shares {
        if s.identifier != first.identifier || s.extendable != first.extendable || s.iteration_exponent != first.iteration_exponent {
            return Err("Invalid set of mnemonics. All mnemonics must begin with the same 2 words.".into());
        }
        if s.group_threshold != first.group_threshold {
            return Err("Invalid set of mnemonics. All mnemonics must have the same group threshold.".into());
        }
        if s.group_count != first.group_count {
            return Err("Invalid set of mnemonics. All mnemonics must have the same group count.".into());
        }
        if s.value.len() != first.value.len() {
            return Err("Invalid set of mnemonics. All mnemonics must have the same length.".into());
        }
    }
    let mut groups: Vec<(u8, Vec<&Share>)> = Vec::new();
    for s in &shares {
        match groups.iter_mut().find(|g| g.0 == s.group_index) {
            Some(g) => g.1.push(s),
            None => groups.push((s.group_index, vec![s])),
        }
    }
    if groups.len() < first.group_threshold as usize {
        return Err(format!("Insufficient number of mnemonic groups. The required number of groups is {}.", first.group_threshold));
    }
    if groups.len() != first.group_threshold as usize {
        return Err(format!("Wrong number of mnemonic groups. Expected {} groups, but {} were provided.", first.group_threshold, groups.len()));
    }
    let mut group_secrets: Vec<(u8, Secret)> = Vec::new();
    for (gi, members) in &groups {
        let t = members[0].member_threshold;
        if members.iter().any(|m| m.member_threshold != t) {
            return Err("Invalid set of mnemonics. All mnemonics in a group must have the same member threshold.".into());
        }
        if members.len() != t as usize {
            return Err(format!("Wrong number of mnemonics. Expected {} mnemonics starting with the same 3 words, but {} were provided.", t, members.len()));
        }
        let points: Vec<(u8, &[u8])> = members.iter().map(|m| (m.index, &m.value[..])).collect();
        group_secrets.push((*gi, recover_secret(t, &points)?));
    }
    let points: Vec<(u8, &[u8])> = group_secrets.iter().map(|(i, v)| (*i, &v[..])).collect();
    let ems = recover_secret(first.group_threshold, &points)?;
    Ok(feistel(&ems, passphrase, first.iteration_exponent, first.identifier, first.extendable, true))
}

/// Split `secret` into groups of SLIP-39 mnemonics. `groups` is a list of
/// (member threshold, member count); `group_threshold` groups are needed.
/// `random` supplies every random byte, the identifier's included.
pub fn split(
    group_threshold: u8,
    groups: &[(u8, u8)],
    secret: &[u8],
    passphrase: &[u8],
    iteration_exponent: u8,
    extendable: bool,
    random: &mut dyn FnMut(usize) -> Result<Secret, String>,
) -> Result<Vec<Vec<Zeroizing<String>>>, String> {
    if secret.len() * 8 < MIN_STRENGTH_BITS {
        return Err(format!("The length of the master secret must be at least {} bytes.", MIN_STRENGTH_BITS / 8));
    }
    if secret.len() % 2 != 0 {
        return Err("The length of the master secret in bytes must be an even number.".into());
    }
    if passphrase.iter().any(|c| !(32..=126).contains(c)) {
        return Err("The passphrase must contain only printable ASCII characters.".into());
    }
    if iteration_exponent > 15 {
        return Err("The iteration exponent must be between 0 and 15.".into());
    }
    if group_threshold as usize > groups.len() {
        return Err("The requested group threshold must not exceed the number of groups.".into());
    }
    if groups.iter().any(|(t, n)| *t == 1 && *n > 1) {
        return Err("Creating multiple member shares with member threshold 1 is not allowed. Use 1-of-1 member sharing instead.".into());
    }
    let id_bytes = random(2)?;
    let identifier = u16::from_be_bytes([id_bytes[0], id_bytes[1]]) & ((1 << ID_BITS) - 1);
    let ems = feistel(secret, passphrase, iteration_exponent, identifier, extendable, false);
    let group_shares = split_secret(group_threshold, groups.len() as u8, &ems, random)?;
    let mut out = Vec::new();
    for ((gi, gsecret), (mt, mc)) in group_shares.iter().zip(groups.iter()) {
        let members = split_secret(*mt, *mc, gsecret, random)?;
        out.push(
            members
                .iter()
                .map(|(mi, value)| {
                    encode(&Share {
                        identifier,
                        extendable,
                        iteration_exponent,
                        group_index: *gi,
                        group_threshold,
                        group_count: groups.len() as u8,
                        index: *mi,
                        member_threshold: *mt,
                        value: value.clone(),
                    })
                })
                .collect(),
        );
    }
    Ok(out)
}
