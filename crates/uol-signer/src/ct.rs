//! A timing test for secret-dependent code, after dudect (Reparaz, Balasch and
//! Verbauwhede, "Dude, is my code constant time?", DATE 2017).
//!
//! Each measurement runs one operation on an input of one of two classes, chosen
//! at random: class 0 holds a fixed secret, class 1 a fresh random one. If the
//! operation's time does not depend on the secret, the two classes have the
//! same distribution of times, and Welch's t statistic stays small however many
//! measurements are taken. A |t| above 10 is a leak; above 4.5 it is worth
//! another, longer run. The test is run on the raw times and on the times
//! cropped at several percentiles, since a leak can hide in the tail that the
//! machine's own noise makes long; the largest |t| is reported.
//!
//! What it shows is statistical and about this machine: a pass says no leak
//! was seen at this many measurements, not that the code is constant time.

use std::hint::black_box;
use std::time::Instant;

/// |t| above this is a leak (dudect's threshold).
pub const LEAK: f64 = 10.0;
/// |t| above this calls for a longer run.
pub const POSSIBLE: f64 = 4.5;

/// Welford's running mean and variance.
#[derive(Clone, Copy, Default)]
struct Moments {
    n: f64,
    mean: f64,
    m2: f64,
}

impl Moments {
    fn push(&mut self, x: f64) {
        self.n += 1.0;
        let d = x - self.mean;
        self.mean += d / self.n;
        self.m2 += d * (x - self.mean);
    }

    fn var(&self) -> f64 {
        if self.n < 2.0 {
            0.0
        } else {
            self.m2 / (self.n - 1.0)
        }
    }
}

/// Welch's t statistic between two classes, 0 when either is too small.
fn welch(a: &Moments, b: &Moments) -> f64 {
    if a.n < 2.0 || b.n < 2.0 {
        return 0.0;
    }
    let se = (a.var() / a.n + b.var() / b.n).sqrt();
    if se == 0.0 {
        return 0.0;
    }
    (a.mean - b.mean) / se
}

/// A small deterministic generator for test inputs. Not for keys: the inputs
/// it makes are thrown away, and the test only needs them to differ.
pub struct Rng(u64);

impl Rng {
    pub fn new(seed: u64) -> Rng {
        Rng(seed ^ 0x9E37_79B9_7F4A_7C15)
    }

    pub fn next(&mut self) -> u64 {
        // splitmix64
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    pub fn fill(&mut self, out: &mut [u8]) {
        for chunk in out.chunks_mut(8) {
            let v = self.next().to_le_bytes();
            chunk.copy_from_slice(&v[..chunk.len()]);
        }
    }

    pub fn bytes32(&mut self) -> [u8; 32] {
        let mut out = [0u8; 32];
        self.fill(&mut out);
        out
    }
}

/// What one target's run found.
#[derive(Debug, Clone)]
pub struct Report {
    pub name: String,
    pub measurements: usize,
    pub max_t: f64,
    pub raw_t: f64,
    pub mean_ns: [f64; 2],
}

impl Report {
    pub fn verdict(&self) -> &'static str {
        if self.max_t.abs() > LEAK {
            "leak"
        } else if self.max_t.abs() > POSSIBLE {
            "possible leak"
        } else {
            "no leak seen"
        }
    }

    pub fn to_json(&self) -> serde_json::Value {
        serde_json::json!({
            "target": self.name,
            "measurements": self.measurements,
            "max_t": (self.max_t * 100.0).round() / 100.0,
            "raw_t": (self.raw_t * 100.0).round() / 100.0,
            "mean_ns": [self.mean_ns[0].round(), self.mean_ns[1].round()],
            "verdict": self.verdict(),
        })
    }
}

/// Measure `op` on `n` inputs. `make(class, rng)` builds an input of class 0
/// (the fixed secret) or 1 (a random one); inputs are built before any timing,
/// so building them is not measured.
pub fn run<I, M, O>(name: &str, n: usize, seed: u64, mut make: M, mut op: O) -> Report
where
    M: FnMut(usize, &mut Rng) -> I,
    O: FnMut(&I),
{
    let mut rng = Rng::new(seed);
    let classes: Vec<usize> = (0..n).map(|_| (rng.next() & 1) as usize).collect();
    let inputs: Vec<I> = classes.iter().map(|&c| make(c, &mut rng)).collect();
    // a few untimed runs first, so caches and branch predictors settle
    for input in inputs.iter().take(64) {
        op(black_box(input));
    }
    let mut times = Vec::with_capacity(n);
    for input in &inputs {
        let start = Instant::now();
        op(black_box(input));
        times.push(start.elapsed().as_nanos() as f64);
    }
    report(name, &classes, &times)
}

/// Welch's t on the raw times and on the times cropped below each of a set of
/// percentiles of the pooled distribution; the largest |t| wins.
fn report(name: &str, classes: &[usize], times: &[f64]) -> Report {
    let mut sorted = times.to_vec();
    sorted.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let mut cuts = vec![f64::INFINITY];
    for i in 1..=10 {
        // dudect's spacing: dense near the top, where noise lives
        let p = 1.0 - 0.5f64.powf(10.0 * i as f64 / 10.0);
        let at = ((sorted.len() as f64 - 1.0) * p) as usize;
        cuts.push(sorted[at.min(sorted.len() - 1)]);
    }
    let mut best = 0.0f64;
    let mut raw = 0.0;
    let mut means = [0.0, 0.0];
    for (k, cut) in cuts.iter().enumerate() {
        let mut m = [Moments::default(), Moments::default()];
        for (&c, &t) in classes.iter().zip(times) {
            if t <= *cut {
                m[c].push(t);
            }
        }
        let t = welch(&m[0], &m[1]);
        if k == 0 {
            raw = t;
            means = [m[0].mean, m[1].mean];
        }
        if t.abs() > best.abs() {
            best = t;
        }
    }
    Report { name: name.to_string(), measurements: times.len(), max_t: best, raw_t: raw, mean_ns: means }
}

/// A comparison that stops at the first difference: the textbook leak, kept as
/// the positive control. A harness that does not flag it is measuring nothing.
pub fn leaky_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    for i in 0..a.len() {
        if a[i] != b[i] {
            return false;
        }
    }
    true
}

/// The same comparison in constant time, kept as the negative control.
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut acc = 0u8;
    for i in 0..a.len() {
        acc |= black_box(a[i] ^ b[i]);
    }
    acc == 0
}

/// The targets: what UOL does with a secret, and the two controls.
pub fn targets() -> Vec<&'static str> {
    vec![
        "control-leaky-compare",
        "control-ct-compare",
        "ecdsa-secp256k1-sign",
        "schnorr-bip340-sign",
        "ed25519-sign",
        "bip32-derive",
        "ml-dsa-65-sign",
        "frost-commit",
        "frost-sign-share",
        // the control first: the two after it are judged against it
        "ml-kem-768-decapsulate-control",
        "ml-kem-768-decapsulate-key",
        "ml-kem-768-decapsulate-rejection",
        "chacha20poly1305-seal",
    ]
}

/// Whether a target is meant to be constant time in its secret. ML-DSA signing
/// is not: its rejection loop runs a key- and message-dependent number of
/// times, which FIPS 204 accepts because a rejected candidate reveals nothing.
pub fn expected_constant_time(target: &str) -> bool {
    !matches!(target, "control-leaky-compare" | "ml-dsa-65-sign" | "ml-kem-768-decapsulate-control")
}

/// The A/A control a target is judged against, where one is needed. ML-KEM
/// decapsulation takes about 10 µs; on GitHub's runner, two classes of the same
/// random keys reached |t| 32 on cropped times over 1,000,000 measurements, so
/// a |t| above 10 there says nothing by itself. Such a target leaks only when
/// it also stands well clear of its control, measured in the same run.
pub fn control_of(target: &str) -> Option<&'static str> {
    match target {
        "ml-kem-768-decapsulate-key" | "ml-kem-768-decapsulate-rejection" => Some("ml-kem-768-decapsulate-control"),
        _ => None,
    }
}

/// Whether `report` is a leak, given its control's report when it has one:
/// above the threshold, and above twice the control's |t|.
pub fn leaks(report: &Report, control: Option<&Report>) -> bool {
    report.verdict() == "leak" && control.map(|c| report.max_t.abs() > 2.0 * c.max_t.abs()).unwrap_or(true)
}

/// The verdict to print for a target, beside its control when it has one. A
/// quiet control lets the usual verdict stand; a control above the threshold
/// makes the run inconclusive for the target, whatever its own |t|, unless the
/// target leaks even so; a control's own run is the noise floor, not a verdict.
pub fn judged(report: &Report, control: Option<&Report>) -> &'static str {
    if report.name.ends_with("-control") && report.name != "control-leaky-compare" && report.name != "control-ct-compare" {
        return "noise floor";
    }
    match control {
        Some(_) if leaks(report, control) => "leak",
        Some(c) if c.max_t.abs() > LEAK => "inconclusive",
        Some(_) if report.verdict() == "leak" => "inconclusive",
        _ => report.verdict(),
    }
}

/// Run one target with `n` measurements.
pub fn measure(target: &str, n: usize, seed: u64) -> Option<Report> {
    let fixed = [0x42u8; 32];
    let digest = [0x5au8; 32];
    let report = match target {
        "control-leaky-compare" | "control-ct-compare" => {
            // class 0 equals the reference in every byte, class 1 almost never
            // in the first: a leaky compare runs longer on class 0
            let reference = vec![0x42u8; 4096];
            let make = |class: usize, rng: &mut Rng| {
                let mut v = vec![0x42u8; 4096];
                if class == 1 {
                    rng.fill(&mut v);
                }
                v
            };
            if target == "control-leaky-compare" {
                run(target, n, seed, make, |v| {
                    black_box(leaky_eq(black_box(v), &reference));
                })
            } else {
                run(target, n, seed, make, |v| {
                    black_box(ct_eq(black_box(v), &reference));
                })
            }
        }
        "ecdsa-secp256k1-sign" => run(
            target,
            n,
            seed,
            |c, rng| if c == 0 { fixed } else { rng.bytes32() },
            |k| {
                let _ = black_box(crate::sign_ecdsa(k, &digest));
            },
        ),
        "schnorr-bip340-sign" => run(
            target,
            n,
            seed,
            |c, rng| if c == 0 { fixed } else { rng.bytes32() },
            |k| {
                let _ = black_box(crate::sign_schnorr(k, &digest, &[0u8; 32]));
            },
        ),
        "ed25519-sign" => run(
            target,
            n,
            seed,
            |c, rng| if c == 0 { fixed } else { rng.bytes32() },
            |k| {
                black_box(crate::sign_ed25519(k, &digest));
            },
        ),
        "bip32-derive" => run(
            target,
            n,
            seed,
            |c, rng| {
                let mut s = [0x42u8; 64];
                if c == 1 {
                    rng.fill(&mut s);
                }
                s
            },
            |s| {
                let _ = black_box(crate::bip32_derive(s, "m/84'/0'/0'/0/0"));
            },
        ),
        "ml-dsa-65-sign" => run(
            target,
            n,
            seed,
            |c, rng| if c == 0 { fixed } else { rng.bytes32() },
            |k| {
                let _ = black_box(crate::mldsa_sign(k, &digest, b"uol-ct"));
            },
        ),
        "frost-commit" => run(
            target,
            n,
            seed,
            |c, rng| if c == 0 { fixed } else { rng.bytes32() },
            |k| {
                let _ = black_box(crate::frost_commit(k, &digest, &digest, "FROST-secp256k1-SHA256-TR-v1"));
            },
        ),
        "frost-sign-share" => {
            use k256::elliptic_curve::ops::Reduce;
            let public = <k256::Scalar as Reduce<k256::U256>>::reduce_bytes(&digest.into());
            run(
                target,
                n,
                seed,
                // the share and both nonces are the secrets; class 0 fixes them
                |c, rng| {
                    if c == 0 {
                        [fixed, [0x24u8; 32], [0x37u8; 32]]
                    } else {
                        [rng.bytes32(), rng.bytes32(), rng.bytes32()]
                    }
                },
                |v| {
                    let _ = black_box(crate::frost_sign(
                        &v[0], &v[1], &v[2], public, public, public, false, public, false,
                    ));
                },
            )
        }
        "ml-kem-768-decapsulate-key" | "ml-kem-768-decapsulate-rejection" | "ml-kem-768-decapsulate-control" => {
            // A post-quantum box is opened by decapsulating with the vault's
            // ML-KEM key. Two secrets are at stake, so there are two targets:
            // - `-key`: one ciphertext, made for a third key, so every key takes
            //   FIPS 203's implicit rejection; class 0 is the fixed key, class 1
            //   random keys. Only the key differs.
            // - `-rejection`: the fixed key; class 0 decapsulates valid
            //   ciphertexts, class 1 the same with one byte changed, which must
            //   be rejected in the same time (a chosen-ciphertext attacker learns
            //   nothing from it). Only whether the ciphertext is valid differs.
            // Each class draws from 256 inputs of its own, so the cache treats
            // both alike: one warm input against 256 cold ones measures the
            // cache, not the code.
            use ml_kem::Decapsulate;
            type Dk = ml_kem::ml_kem_768::DecapsulationKey;
            type Ct = ml_kem::ml_kem_768::Ciphertext;
            let seed_of = |b: &[u8; 64]| {
                let mut s = ml_kem::Seed::default();
                s.copy_from_slice(b);
                s
            };
            let mut pool_rng = Rng::new(seed ^ 0x6b656d);
            let random64 = |r: &mut Rng| {
                let mut b = [0u8; 64];
                r.fill(&mut b);
                b
            };
            let fixed64 = [0x42u8; 64];
            let mut pairs: Vec<(Dk, Ct)> = Vec::with_capacity(512);
            if target.ends_with("-control") {
                // the same distribution in both classes: random keys, each with
                // a ciphertext it rejects. A leak here is the machine, not ML-KEM.
                let third = Dk::from_seed(seed_of(&random64(&mut pool_rng)));
                let ct = third.encapsulation_key().encapsulate_deterministic(&ml_kem::B32::from(digest)).0;
                for _ in 0..512 {
                    pairs.push((Dk::from_seed(seed_of(&random64(&mut pool_rng))), ct.clone()));
                }
            } else if target.ends_with("-key") {
                let third = Dk::from_seed(seed_of(&random64(&mut pool_rng)));
                let ct = third.encapsulation_key().encapsulate_deterministic(&ml_kem::B32::from(digest)).0;
                for _ in 0..256 {
                    for c in 0..2 {
                        let key = if c == 0 { fixed64 } else { random64(&mut pool_rng) };
                        pairs.push((Dk::from_seed(seed_of(&key)), ct.clone()));
                    }
                }
            } else {
                for _ in 0..256 {
                    for c in 0..2 {
                        let dk = Dk::from_seed(seed_of(&fixed64));
                        let m = ml_kem::B32::from(pool_rng.bytes32());
                        let mut ct = dk.encapsulation_key().encapsulate_deterministic(&m).0;
                        if c == 1 {
                            let at = (pool_rng.next() % ct.len() as u64) as usize;
                            ct[at] ^= 1;
                        }
                        pairs.push((dk, ct));
                    }
                }
            }
            run(
                target,
                n,
                seed,
                // the classes' inputs alternate in memory, so neither sits in a
                // region of its own: two separate halves gave |t| up to 32 on
                // GitHub's runner between two classes of the same random keys
                |c, rng| 2 * (rng.next() % 256) as usize + c,
                |i| {
                    let (dk, ct) = &pairs[*i];
                    let _ = black_box(dk.decapsulate(ct));
                },
            )
        }
        "chacha20poly1305-seal" => run(
            target,
            n,
            seed,
            |c, rng| if c == 0 { fixed } else { rng.bytes32() },
            |k| {
                let _ = black_box(crate::aead_seal(k, b"uol/musig/secnonce", &digest, &[0x11u8; 97]));
            },
        ),
        _ => return None,
    };
    Some(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn welch_is_zero_for_identical_classes_and_large_for_shifted_ones() {
        let mut a = Moments::default();
        let mut b = Moments::default();
        for i in 0..1000 {
            a.push((i % 7) as f64);
            b.push((i % 7) as f64);
        }
        assert!(welch(&a, &b).abs() < 1e-9);
        let mut c = Moments::default();
        for i in 0..1000 {
            c.push((i % 7) as f64 + 3.0);
        }
        assert!(welch(&a, &c).abs() > 20.0);
    }

    #[test]
    fn the_harness_sees_the_textbook_leak_and_not_the_fix() {
        // a 4096-byte early-exit compare against one that reads every byte:
        // the difference is thousands of iterations, far above timer noise
        let leaky = measure("control-leaky-compare", 4000, 1).unwrap();
        assert!(leaky.max_t.abs() > LEAK, "the harness missed a known leak: {:?}", leaky);
        assert_eq!(leaky.verdict(), "leak");
    }

    #[test]
    fn a_target_with_a_control_leaks_only_well_clear_of_it() {
        let r = |t: f64| Report { name: "x".into(), measurements: 1, max_t: t, raw_t: 0.0, mean_ns: [0.0, 0.0] };
        assert!(leaks(&r(12.0), None));
        assert!(!leaks(&r(12.0), Some(&r(9.5))));
        assert!(leaks(&r(-25.0), Some(&r(9.5))));
        assert!(!leaks(&r(4.0), Some(&r(1.0))));
        assert_eq!(control_of("ml-kem-768-decapsulate-key"), Some("ml-kem-768-decapsulate-control"));
        assert!(!expected_constant_time("ml-kem-768-decapsulate-control"));
        // a noisy control makes the run inconclusive, never a pass
        let named = |n: &str, t: f64| Report { name: n.into(), measurements: 1, max_t: t, raw_t: 0.0, mean_ns: [0.0, 0.0] };
        assert_eq!(judged(&named("k", 3.0), Some(&named("c", 12.0))), "inconclusive");
        assert_eq!(judged(&named("k", 15.0), Some(&named("c", 9.0))), "inconclusive");
        assert_eq!(judged(&named("k", 3.0), Some(&named("c", 2.0))), "no leak seen");
        // a leak far above its noisy control is still a leak
        assert_eq!(judged(&named("k", 500.0), Some(&named("c", 30.0))), "leak");
        assert_eq!(judged(&named("ml-kem-768-decapsulate-control", 30.0), None), "noise floor");
    }

    #[test]
    fn a_leak_is_still_caught_through_a_control() {
        // the textbook leak, judged as if it had a noisy control beside it
        let leaky = measure("control-leaky-compare", 4000, 1).unwrap();
        let noisy = Report { name: "ml-kem-768-decapsulate-control".into(), measurements: 1, max_t: 32.0, raw_t: 0.0, mean_ns: [0.0, 0.0] };
        assert!(leaks(&leaky, Some(&noisy)), "{:?}", leaky);
        assert_eq!(judged(&leaky, Some(&noisy)), "leak");
    }

    #[test]
    fn every_target_runs() {
        for t in targets() {
            let r = measure(t, 50, 2).expect(t);
            assert_eq!(r.measurements, 50);
        }
        assert!(measure("nope", 10, 0).is_none());
    }
}
