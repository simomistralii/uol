//! A ctgrind-style check of the secret operations, after Adam Langley's
//! ctgrind (2010): the secret bytes are marked *undefined* for Valgrind's
//! memcheck, the operation runs, and memcheck reports every conditional jump
//! and every memory address that depends on them, as it would for a read of
//! uninitialised memory. The public results are marked *defined* again before
//! anything branches on them or prints them.
//!
//! The marks are memcheck's client requests, issued here with the magic
//! instruction sequence of `valgrind.h` for x86-64 Linux: four rotations of
//! `rdi` that add up to two full turns (a no-op on the processor), then
//! `xchg rbx, rbx`. Under Valgrind the sequence is recognised and the request
//! is served; on the bare processor it does nothing, and the answer is the
//! default value passed in `rdx`. So the binary is safe to run outside Valgrind,
//! where it only exercises the code.
//!
//! What it shows is about the code that ran, compiled for this target: a
//! secret-dependent branch or index on a path the chosen inputs did not take
//! is not seen, and neither is an instruction whose time depends on its
//! operands (a division, a multiplication on some processors), which memcheck
//! does not treat as a use. See `docs/deviations.md` section 130.

use std::hint::black_box;

/// `VG_USERREQ__RUNNING_ON_VALGRIND` (valgrind.h).
const RUNNING_ON_VALGRIND: usize = 0x1001;
/// `VG_USERREQ_TOOL_BASE('M','C')`, memcheck's first request (memcheck.h).
const MC_BASE: usize = (b'M' as usize) << 24 | (b'C' as usize) << 16;
/// `VG_USERREQ__MAKE_MEM_UNDEFINED` (memcheck.h).
const MAKE_MEM_UNDEFINED: usize = MC_BASE + 1;
/// `VG_USERREQ__MAKE_MEM_DEFINED` (memcheck.h).
const MAKE_MEM_DEFINED: usize = MC_BASE + 2;
/// `VG_USERREQ__GET_VBITS` (memcheck.h): copies the definedness bits out.
const GET_VBITS: usize = MC_BASE + 8;

/// Whether client requests are issued on this target. Elsewhere the check
/// refuses to run rather than report nothing.
pub fn supported() -> bool {
    cfg!(all(target_arch = "x86_64", target_os = "linux"))
}

/// One client request, `VALGRIND_DO_CLIENT_REQUEST_EXPR` of valgrind.h for
/// `PLAT_amd64_linux`: the answer, or `default` when not under Valgrind.
#[cfg(all(target_arch = "x86_64", target_os = "linux"))]
#[inline(never)]
fn request(default: usize, code: usize, a1: usize, a2: usize, a3: usize) -> usize {
    let args: [usize; 6] = [code, a1, a2, a3, 0, 0];
    let args = black_box(args);
    let result: usize;
    // SAFETY: the rotations of rdi add up to 128 bits, two full turns, so rdi
    // is unchanged; `xchg rbx, rbx` changes nothing. Valgrind reads the six
    // words at rax and writes its answer in rdx. The asm is not marked
    // `nomem` and the marked bytes' address reaches it, so the compiler keeps
    // their stores before it; the callers pass that address from a mutable
    // borrow, so it also reloads them after.
    unsafe {
        core::arch::asm!(
            "rol rdi, 3",
            "rol rdi, 13",
            "rol rdi, 61",
            "rol rdi, 51",
            "xchg rbx, rbx",
            inout("rdx") default => result,
            in("rax") args.as_ptr(),
            options(nostack),
        );
    }
    result
}

#[cfg(not(all(target_arch = "x86_64", target_os = "linux")))]
fn request(default: usize, _code: usize, _a1: usize, _a2: usize, _a3: usize) -> usize {
    default
}

/// How many Valgrinds deep this process runs: 0 on the bare processor.
pub fn running_on_valgrind() -> usize {
    request(0, RUNNING_ON_VALGRIND, 0, 0, 0)
}

/// Mark `bytes` as secret: memcheck reports any branch or address computed
/// from them until they are marked defined again.
///
/// It takes the bytes mutably so the compiler cannot keep a copy of them from
/// before the mark: their address is handed to code that may write them.
pub fn secret(bytes: &mut [u8]) {
    request(0, MAKE_MEM_UNDEFINED, bytes.as_mut_ptr() as usize, bytes.len(), 0);
}

/// Mark `bytes` as public again: a result that is meant to be published.
pub fn public(bytes: &mut [u8]) {
    request(0, MAKE_MEM_DEFINED, bytes.as_mut_ptr() as usize, bytes.len(), 0);
}

/// Declassify a value computed from a secret that the code is about to make
/// public anyway: whether a key is valid (an invalid key is refused), or a
/// public key or commitment before it is encoded. Under Valgrind it marks the
/// value defined, so memcheck does not report the branch on it; on the bare
/// processor it returns the value unchanged, after a few instructions that do
/// nothing (BoringSSL's `constant_time_declassify`). Every use in this crate is
/// listed in `docs/deviations.md` section 130.
#[inline]
pub fn declassify<T>(mut value: T) -> T {
    // through a mutable place: a shared borrow would let the compiler keep
    // the value in a register, where the mark does not reach
    public_value(&mut value);
    value
}

/// Whether any bit of `bytes` is undefined for memcheck, that is, depends on a
/// secret: `None` when not under Valgrind. The check uses it to make sure the
/// secret reached the result, so that a target with nothing to report did run
/// on the marked bytes.
pub fn tainted(bytes: &[u8]) -> Option<bool> {
    let mut vbits = vec![0u8; bytes.len()];
    match request(0, GET_VBITS, bytes.as_ptr() as usize, vbits.as_mut_ptr() as usize, bytes.len()) {
        1 => Some(black_box(&vbits).iter().any(|v| *v != 0)),
        _ => None,
    }
}

/// Fail the run when the secret did not reach `what`: the marks would then
/// have checked nothing.
fn reached(target: &str, what: Option<bool>) {
    if what == Some(false) {
        eprintln!("uol-ctgrind: {}: the secret did not reach the result, so nothing was checked", target);
        std::process::exit(4);
    }
}

/// Mark a value of any type as public, byte for byte.
pub fn public_value<T>(value: &mut T) {
    // only the address and length are passed on, and memcheck changes only
    // its own record of the bytes, never the bytes
    request(0, MAKE_MEM_DEFINED, value as *mut T as usize, std::mem::size_of::<T>(), 0);
}

/// The targets: the leaky controls first, which must be reported, a constant
/// time compare that must not be, then the operations `uol-ct` times and a few
/// more that handle a secret: the MuSig2 nonce and signature, the Taproot tweak,
/// SLIP-10, and the locked pool's copy and wipe.
pub fn targets() -> Vec<&'static str> {
    vec![
        "control-leaky-branch",
        "control-leaky-index",
        "control-ct-compare",
        "ecdsa-secp256k1-sign",
        "schnorr-bip340-sign",
        "taproot-tweak",
        "ed25519-sign",
        "bip32-derive",
        "slip10-derive",
        "ml-dsa-65-sign",
        "frost-commit",
        "frost-sign-share",
        "musig-nonce-gen",
        "musig-sign",
        "ml-kem-768-decapsulate",
        "chacha20poly1305-seal",
        "locked-copy-wipe",
    ]
}

/// Whether memcheck must report the target: the two leaky controls.
pub fn must_leak(target: &str) -> bool {
    matches!(target, "control-leaky-branch" | "control-leaky-index")
}

/// Whether the target is not meant to be free of secret-dependent branches.
/// ML-DSA signing is not: its rejection loop runs a key- and message-dependent
/// number of times, which FIPS 204 accepts (as in `uol-ct`), and the key it
/// expands from the seed is sampled by rejection too.
pub fn expected_to_branch(target: &str) -> bool {
    matches!(target, "ml-dsa-65-sign")
}

/// Test bytes, varied so that no path is special. Not for keys.
fn bytes<const N: usize>(seed: u64) -> [u8; N] {
    let mut out = [0u8; N];
    crate::ct::Rng::new(seed).fill(&mut out);
    out
}

/// 32 bytes in the range of secp256k1's scalars: the top bit is cleared, so the
/// order (just below 2^256) is never reached.
fn scalar_bytes(seed: u64) -> [u8; 32] {
    let mut out = bytes::<32>(seed);
    out[0] &= 0x7f;
    out
}

/// A public scalar for the arguments the caller computes from the session.
fn public_scalar(seed: u64) -> k256::Scalar {
    use k256::elliptic_curve::ops::Reduce;
    <k256::Scalar as Reduce<k256::U256>>::reduce_bytes(&bytes::<32>(seed).into())
}

/// A 256-entry table, for the leaky index control.
static TABLE: [u8; 256] = {
    let mut t = [0u8; 256];
    let mut i = 0;
    while i < 256 {
        t[i] = (i as u8).wrapping_mul(167).wrapping_add(13);
        i += 1;
    }
    t
};

/// Check that the secret reached `part` of the result (bytes computed from it:
/// a whole value would count its padding, which is never written and so always
/// undefined), then mark the result public: the result is what the caller
/// publishes or keeps, and what is checked is what the operation did on the way.
fn done<T>(target: &str, out: &mut T, part: impl Fn(&T) -> Vec<u8>) {
    reached(target, tainted(&part(out)));
    public_value(out);
}

/// Run one target once with its secrets marked. `None` for an unknown name.
pub fn run(target: &str) -> Option<()> {
    let digest = [0x5au8; 32];
    match target {
        "control-leaky-branch" => {
            // an early-exit compare: the loop stops at the first differing
            // byte, so its branch depends on the secret
            let mut s = bytes::<64>(1);
            let reference = black_box(s);
            secret(&mut s);
            let mut eq = crate::ct::leaky_eq(&black_box(&mut s)[..], &reference[..]);
            // the answer is chosen by the branches, not computed from the
            // secret, so memcheck sees it as defined: nothing to check here
            public_value(&mut eq);
            black_box(eq);
        }
        "control-leaky-index" => {
            // a table read at a secret index: the address depends on the secret
            let mut s = bytes::<1>(2);
            secret(&mut s);
            let mut v = black_box(&TABLE)[black_box(&mut s)[0] as usize];
            public_value(&mut v);
            black_box(v);
        }
        "control-ct-compare" => {
            let mut s = bytes::<64>(3);
            let reference = black_box(s);
            secret(&mut s);
            let mut eq = crate::ct::ct_eq(&black_box(&mut s)[..], &reference[..]);
            // the answer is a function of the secret, and is published
            done(target, &mut eq, |eq| vec![*eq as u8]);
            black_box(eq);
        }
        "ecdsa-secp256k1-sign" => {
            let mut k = scalar_bytes(4);
            secret(&mut k);
            let mut out = crate::sign_ecdsa(black_box(&k), &digest);
            // the signature is declassified inside `sign_ecdsa`, where it
            // becomes public, so it is defined here; that the secret reached
            // the signing is shown by the branches tools/ctgrind.supp names,
            // which the runner fails on when they stop being reported
            public_value(&mut out);
            black_box(out).expect("ECDSA signs");
            black_box(&mut k);
        }
        "schnorr-bip340-sign" => {
            let mut k = scalar_bytes(5);
            let mut aux = bytes::<32>(6);
            secret(&mut k);
            secret(&mut aux);
            let mut out = crate::sign_schnorr(black_box(&k), &digest, black_box(&aux));
            done(target, &mut out, |o| o.as_ref().map(|sig| sig.to_vec()).unwrap_or_default());
            black_box(out).expect("BIP-340 signs");
            black_box((&mut k, &mut aux));
        }
        "taproot-tweak" => {
            let mut k = scalar_bytes(32);
            secret(&mut k);
            let mut out = crate::taproot_tweak(black_box(&k));
            done(target, &mut out, |o| o.as_ref().map(|(_, _, sec)| sec.to_vec()).unwrap_or_default());
            // the tweaked secret stays secret; it is wiped on drop, unread
            black_box(out).expect("the key tweaks");
            black_box(&mut k);
        }
        "ed25519-sign" => {
            let mut k = bytes::<32>(7);
            secret(&mut k);
            let mut sig = crate::sign_ed25519(black_box(&k), &digest);
            done(target, &mut sig, |sig| sig.to_vec());
            black_box(sig);
            black_box(&mut k);
        }
        "bip32-derive" => {
            // hardened and normal steps both: a normal step hashes the parent's
            // public key, so it computes one from the parent's secret
            let mut seed = bytes::<64>(8);
            secret(&mut seed);
            let mut out = crate::bip32_derive(black_box(&seed[..]), "m/84'/0'/0'/0/0");
            done(target, &mut out, |o| o.as_ref().map(|d| d.secret.to_vec()).unwrap_or_default());
            black_box(out).expect("BIP-32 derives");
            black_box(&mut seed);
        }
        "slip10-derive" => {
            let mut seed = bytes::<64>(9);
            secret(&mut seed);
            let mut out = crate::slip10_derive(black_box(&seed[..]), "m/44'/501'/0'/0'");
            done(target, &mut out, |o| o.as_ref().map(|d| d.secret.to_vec()).unwrap_or_default());
            black_box(out).expect("SLIP-10 derives");
            black_box(&mut seed);
        }
        "ml-dsa-65-sign" => {
            let mut xi = bytes::<32>(10);
            secret(&mut xi);
            let mut out = crate::mldsa_sign(black_box(&xi), &digest, b"uol-ctgrind");
            public_value(&mut out);
            let mut sig = black_box(out).expect("ML-DSA signs");
            reached(target, tainted(&sig));
            public(&mut sig);
            black_box(sig);
            black_box(&mut xi);
        }
        "frost-commit" => {
            let mut share = scalar_bytes(11);
            let mut hiding = bytes::<32>(12);
            let mut binding = bytes::<32>(13);
            secret(&mut share);
            secret(&mut hiding);
            secret(&mut binding);
            let mut out = crate::frost_commit(black_box(&share), &hiding, &binding, "FROST-secp256k1-SHA256-TR-v1");
            done(target, &mut out, |o| o.as_ref().map(|(d, e, _, _)| [&d[..], &e[..]].concat()).unwrap_or_default());
            black_box(out).expect("FROST commits");
            black_box((&mut share, &mut hiding, &mut binding));
        }
        "frost-sign-share" => {
            let mut share = scalar_bytes(14);
            let mut hiding = scalar_bytes(15);
            let mut binding = scalar_bytes(16);
            secret(&mut share);
            secret(&mut hiding);
            secret(&mut binding);
            let mut out = crate::frost_sign(
                black_box(&share),
                black_box(&hiding),
                black_box(&binding),
                public_scalar(17),
                public_scalar(18),
                public_scalar(19),
                black_box(true),
                public_scalar(20),
                black_box(true),
            );
            done(target, &mut out, |o| o.as_ref().map(|z| z.to_vec()).unwrap_or_default());
            black_box(out).expect("FROST signs");
            black_box((&mut share, &mut hiding, &mut binding));
        }
        "musig-nonce-gen" => {
            // the private key and the fresh randomness are secret; the public
            // key, the message and the rest are not
            let mut sk = scalar_bytes(33);
            let pk = crate::public_key(&sk, crate::Curve::Secp256k1).expect("a public key");
            let mut rand = bytes::<32>(34);
            secret(&mut sk);
            secret(&mut rand);
            let mut out = crate::musig_nonce_gen(black_box(&sk), &pk, None, Some(&digest), None, black_box(&rand));
            done(target, &mut out, |o| o.as_ref().map(|(sec, _)| sec[..64].to_vec()).unwrap_or_default());
            black_box(out).expect("a nonce");
            black_box((&mut sk, &mut rand));
        }
        "musig-sign" => {
            // the nonce is made outside the marks; the key and the two secret
            // nonces are secret for the signature itself
            let mut sk = scalar_bytes(21);
            let pk = crate::public_key(&sk, crate::Curve::Secp256k1).expect("a public key");
            let (mut secnonce, _pubnonce) =
                crate::musig_nonce_gen(&sk, &pk, None, Some(&digest), None, &bytes::<32>(22)).expect("a nonce");
            secret(&mut sk);
            secret(&mut secnonce[..64]);
            let mut out = crate::musig_sign(
                black_box(&sk),
                black_box(&secnonce[..]),
                public_scalar(23),
                public_scalar(24),
                public_scalar(25),
                public_scalar(26),
                black_box(true),
            );
            done(target, &mut out, |o| o.as_ref().map(|(psig, _, _)| psig.to_vec()).unwrap_or_default());
            black_box(out).expect("MuSig2 signs");
            black_box((&mut sk, &mut *secnonce));
        }
        "ml-kem-768-decapsulate" => {
            // the decryption key and the implicit-rejection value z are
            // secret, and so is whether the ciphertext is valid: it is made for
            // this key, then one byte is changed, so FIPS 203's implicit
            // rejection runs and must not branch on whether the re-encryption
            // matched. The key is rebuilt from its expanded form (FIPS 203:
            // dk_pke || ek || H(ek) || z) with only dk_pke and z marked: the
            // encapsulation key and its hash are public, and expanding the key
            // from a seed would mark the public matrix seed too.
            #[allow(deprecated)]
            use ml_kem::{Decapsulate, ExpandedKeyEncoding};
            type Dk = ml_kem::ml_kem_768::DecapsulationKey;
            let mut seed = ml_kem::Seed::default();
            seed.copy_from_slice(&bytes::<64>(27));
            let made = Dk::from_seed(seed);
            let m = ml_kem::B32::from(bytes::<32>(28));
            let mut ct = made.encapsulation_key().encapsulate_deterministic(&m).0;
            ct[17] ^= 1;
            #[allow(deprecated)]
            let mut expanded = made.to_expanded_bytes();
            let len = expanded.len();
            secret(&mut expanded[..1152]);
            secret(&mut expanded[len - 32..]);
            #[allow(deprecated)]
            let dk = Dk::from_expanded(black_box(&expanded)).expect("the expanded key decodes");
            let mut shared = dk.decapsulate(black_box(&ct));
            done(target, &mut shared, |k| k.to_vec());
            black_box(shared);
            drop(dk);
            black_box(&mut expanded);
        }
        "chacha20poly1305-seal" => {
            let mut k = bytes::<32>(29);
            let mut nonces = bytes::<97>(30);
            secret(&mut k);
            secret(&mut nonces);
            let mut out = crate::aead_seal(black_box(&k), b"uol/musig/secnonce", &digest, black_box(&nonces));
            public_value(&mut out);
            let mut sealed = black_box(out).expect("ChaCha20-Poly1305 seals");
            reached(target, tainted(&sealed));
            public(&mut sealed);
            black_box(sealed);
            black_box((&mut k, &mut nonces));
        }
        "locked-copy-wipe" => {
            // a seed copied into the locked pool and read back, then wiped on
            // drop: the wipe must leave every byte of the slot defined (zero),
            // or reading the slot back below is reported
            let mut seed = bytes::<64>(31);
            secret(&mut seed);
            let mut slot = crate::locked::Locked::<64>::copy_of(black_box(&seed[..]));
            public_value(&mut slot);
            let slot = black_box(slot).expect("a locked slot");
            reached(target, tainted(&slot[..]));
            let at = slot.slot();
            drop(slot);
            if crate::locked::slot_is_clear(at) == Some(false) {
                eprintln!("uol-ctgrind: {}: the slot was not wiped", target);
                std::process::exit(4);
            }
            black_box(&mut seed);
        }
        _ => return None,
    }
    Some(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_requests_are_no_ops_outside_valgrind() {
        // `cargo test` does not run under Valgrind: every request answers its
        // default and changes nothing
        if running_on_valgrind() == 0 {
            assert_eq!(tainted(&[1, 2, 3]), None);
        }
        let mut k = [7u8; 32];
        secret(&mut k);
        public(&mut k);
        k[0] ^= 1;
        assert_eq!(k[0], 6);
        assert!(declassify(true));
        assert_eq!(declassify([3u8; 33]), [3u8; 33]);
    }

    #[test]
    fn the_request_codes_are_memchecks() {
        // memcheck.h: VG_USERREQ_TOOL_BASE('M','C') + 1, + 2 and + 8
        assert_eq!(MAKE_MEM_UNDEFINED, 0x4d43_0001);
        assert_eq!(MAKE_MEM_DEFINED, 0x4d43_0002);
        assert_eq!(GET_VBITS, 0x4d43_0008);
        assert_eq!(RUNNING_ON_VALGRIND, 0x1001);
    }

    #[test]
    fn every_target_runs_outside_valgrind() {
        for t in targets() {
            assert!(run(t).is_some(), "{}", t);
        }
        assert!(run("nope").is_none());
        assert!(must_leak("control-leaky-branch") && must_leak("control-leaky-index"));
        assert!(!must_leak("ecdsa-secp256k1-sign"));
    }
}
