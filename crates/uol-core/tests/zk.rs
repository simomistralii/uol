//! Zero knowledge on BLS12-381 against proofs that were really made.
//!
//! Groth16: no snarkjs BLS12-381 proof could be obtained without running
//! snarkjs (npm code, which is not run here), so this file holds a small
//! Groth16 of its own, written from the paper with `bls12_381`: an R1CS for
//! x³ + x + 5 = y, a setup whose trapdoor is dropped once the keys are made,
//! and an honest prover that sees only the proving key and the witness. Its
//! verification key and proof, in snarkjs's JSON format, are
//! `tests/vectors/groth16-bls12-381/cubic.json`, which this test regenerates
//! deterministically and compares (`UOL_REGEN_ZK=1` rewrites it).
//!
//! KZG: the consensus specification's `verify_kzg_proof` cases (122, valid,
//! invalid and refused), under the mainnet ceremony's [τ]G2.

use uol_signer::bls12_381::{G1Affine, G1Projective, G2Affine, G2Projective, Scalar};
use serde_json::{json, Value as J};
use sha2::{Digest, Sha256};
use uol_core::zk;

fn vector_path(path: &str) -> String {
    format!("{}/../../tests/vectors/{}", env!("CARGO_MANIFEST_DIR"), path)
}

fn vectors(path: &str) -> J {
    serde_json::from_str(&std::fs::read_to_string(vector_path(path)).unwrap()).unwrap()
}

// ---------------------------------------------------------------- numbers and points in snarkjs's form

/// A big-endian number in decimal, as snarkjs writes coordinates.
fn decimal(be: &[u8]) -> String {
    let mut n = be.to_vec();
    let mut digits = Vec::new();
    while n.iter().any(|b| *b != 0) {
        let mut rem = 0u32;
        for b in n.iter_mut() {
            let cur = (rem << 8) | *b as u32;
            *b = (cur / 10) as u8;
            rem = cur % 10;
        }
        digits.push(b'0' + rem as u8);
    }
    if digits.is_empty() {
        return "0".into();
    }
    digits.reverse();
    String::from_utf8(digits).unwrap()
}

fn g1j(p: &G1Affine) -> J {
    if bool::from(p.is_identity()) {
        return json!(["0", "0", "1"]);
    }
    let b = p.to_uncompressed();
    json!([decimal(&b[..48]), decimal(&b[48..]), "1"])
}

fn g2j(p: &G2Affine) -> J {
    let b = p.to_uncompressed();
    // the crate writes x.c1, x.c0, y.c1, y.c0; snarkjs writes [[x.c0, x.c1], [y.c0, y.c1]]
    json!([[decimal(&b[48..96]), decimal(&b[..48])], [decimal(&b[144..]), decimal(&b[96..144])], ["1", "0"]])
}

fn scalar_dec(s: &Scalar) -> String {
    let mut be = s.to_bytes();
    be.reverse();
    decimal(&be)
}

/// A scalar drawn from a label, deterministically: the test's own randomness.
fn draw(label: &str) -> Scalar {
    let mut wide = [0u8; 64];
    wide[..32].copy_from_slice(&Sha256::digest(format!("uol/zk-test/{}/0", label)));
    wide[32..].copy_from_slice(&Sha256::digest(format!("uol/zk-test/{}/1", label)));
    Scalar::from_bytes_wide(&wide)
}

fn inv(s: Scalar) -> Scalar {
    Option::<Scalar>::from(s.invert()).expect("not zero")
}

// ---------------------------------------------------------------- polynomials, low degree first

fn poly_mul(a: &[Scalar], b: &[Scalar]) -> Vec<Scalar> {
    let mut out = vec![Scalar::zero(); a.len() + b.len() - 1];
    for (i, x) in a.iter().enumerate() {
        for (j, y) in b.iter().enumerate() {
            out[i + j] += x * y;
        }
    }
    out
}

fn poly_eval(p: &[Scalar], x: Scalar) -> Scalar {
    p.iter().rev().fold(Scalar::zero(), |acc, c| acc * x + c)
}

/// The polynomial through (xs[j], ys[j]), by Lagrange.
fn interpolate(xs: &[Scalar], ys: &[Scalar]) -> Vec<Scalar> {
    let mut out = vec![Scalar::zero(); xs.len()];
    for j in 0..xs.len() {
        let mut basis = vec![Scalar::one()];
        let mut denom = Scalar::one();
        for m in 0..xs.len() {
            if m != j {
                basis = poly_mul(&basis, &[-xs[m], Scalar::one()]);
                denom *= xs[j] - xs[m];
            }
        }
        let k = ys[j] * inv(denom);
        for (o, b) in out.iter_mut().zip(&basis) {
            *o += k * b;
        }
    }
    out
}

/// p / d for a monic d: (quotient, remainder).
fn poly_divmod(p: &[Scalar], d: &[Scalar]) -> (Vec<Scalar>, Vec<Scalar>) {
    let mut rem = p.to_vec();
    let n = d.len() - 1;
    if rem.len() <= n {
        return (vec![Scalar::zero()], rem);
    }
    let mut q = vec![Scalar::zero(); rem.len() - n];
    for k in (n..rem.len()).rev() {
        let c = rem[k];
        q[k - n] = c;
        for (i, di) in d.iter().enumerate() {
            rem[k - n + i] -= c * di;
        }
    }
    rem.truncate(n);
    (q, rem)
}

// ---------------------------------------------------------------- the circuit: x³ + x + 5 = y

/// Variables: 0 the constant one, 1 y (public), 2 x, 3 x², 4 x³ (private).
const VARS: usize = 5;
const PUBLIC: usize = 2; // the one and y

/// Each constraint is (A, B, C), sparse rows over the variables, with
/// (A·z)(B·z) = C·z. The last two are those snarkjs adds for every public
/// signal, A = that signal and B = C = 0, so that no public input's
/// polynomial is a combination of others'.
fn constraints() -> Vec<[Vec<(usize, u64)>; 3]> {
    vec![
        [vec![(2, 1)], vec![(2, 1)], vec![(3, 1)]],
        [vec![(3, 1)], vec![(2, 1)], vec![(4, 1)]],
        [vec![(4, 1), (2, 1), (0, 5)], vec![(0, 1)], vec![(1, 1)]],
        [vec![(0, 1)], vec![], vec![]],
        [vec![(1, 1)], vec![], vec![]],
    ]
}

fn witness(x: u64) -> Vec<Scalar> {
    let x = Scalar::from(x);
    let x2 = x * x;
    let x3 = x2 * x;
    vec![Scalar::one(), x3 + x + Scalar::from(5u64), x, x2, x3]
}

fn domain() -> Vec<Scalar> {
    (1..=constraints().len() as u64).map(Scalar::from).collect()
}

/// For each variable, its column of one matrix as a polynomial over the domain.
fn columns(which: usize) -> Vec<Vec<Scalar>> {
    let cs = constraints();
    (0..VARS)
        .map(|i| {
            let ys: Vec<Scalar> = cs
                .iter()
                .map(|c| c[which].iter().filter(|(v, _)| *v == i).map(|(_, k)| Scalar::from(*k)).sum())
                .collect();
            interpolate(&domain(), &ys)
        })
        .collect()
}

fn vanishing() -> Vec<Scalar> {
    domain().iter().fold(vec![Scalar::one()], |acc, x| poly_mul(&acc, &[-x, Scalar::one()]))
}

struct ProvingKey {
    alpha1: G1Affine,
    beta1: G1Affine,
    beta2: G2Affine,
    delta1: G1Affine,
    delta2: G2Affine,
    a_query: Vec<G1Affine>,
    b_g1: Vec<G1Affine>,
    b_g2: Vec<G2Affine>,
    l_query: Vec<G1Affine>,
    h_query: Vec<G1Affine>,
}

/// Groth16's setup. The trapdoor (tau, alpha, beta, gamma, delta) lives in
/// this function only; what leaves is the two keys.
fn setup(seed: &str) -> (ProvingKey, J) {
    let tau = draw(&format!("{}/tau", seed));
    let alpha = draw(&format!("{}/alpha", seed));
    let beta = draw(&format!("{}/beta", seed));
    let gamma = draw(&format!("{}/gamma", seed));
    let delta = draw(&format!("{}/delta", seed));
    let (u, v, w) = (columns(0), columns(1), columns(2));
    let at = |p: &Vec<Scalar>| poly_eval(p, tau);
    let g1 = |s: Scalar| G1Affine::from(G1Projective::generator() * s);
    let g2 = |s: Scalar| G2Affine::from(G2Projective::generator() * s);
    let mix = |i: usize| beta * at(&u[i]) + alpha * at(&v[i]) + at(&w[i]);
    let n = constraints().len();
    let z_tau = poly_eval(&vanishing(), tau);
    let pk = ProvingKey {
        alpha1: g1(alpha),
        beta1: g1(beta),
        beta2: g2(beta),
        delta1: g1(delta),
        delta2: g2(delta),
        a_query: (0..VARS).map(|i| g1(at(&u[i]))).collect(),
        b_g1: (0..VARS).map(|i| g1(at(&v[i]))).collect(),
        b_g2: (0..VARS).map(|i| g2(at(&v[i]))).collect(),
        l_query: (PUBLIC..VARS).map(|i| g1(mix(i) * inv(delta))).collect(),
        h_query: (0..n - 1)
            .map(|k| {
                let mut t = Scalar::one();
                for _ in 0..k {
                    t *= tau;
                }
                g1(t * z_tau * inv(delta))
            })
            .collect(),
    };
    let vk = json!({
        "protocol": "groth16",
        "curve": "bls12381",
        "nPublic": PUBLIC - 1,
        "vk_alpha_1": g1j(&g1(alpha)),
        "vk_beta_2": g2j(&g2(beta)),
        "vk_gamma_2": g2j(&g2(gamma)),
        "vk_delta_2": g2j(&g2(delta)),
        "IC": (0..PUBLIC).map(|i| g1j(&g1(mix(i) * inv(gamma)))).collect::<Vec<_>>(),
    });
    (pk, vk)
}

/// Groth16's prover: the proving key, the witness, and two blinding scalars.
/// It refuses a witness that does not satisfy the constraints unless
/// `force` is set, which is how a cheating prover is made below.
fn prove(pk: &ProvingKey, z: &[Scalar], seed: &str, force: bool) -> J {
    let cs = constraints();
    let row = |c: &Vec<(usize, u64)>| -> Scalar { c.iter().map(|(i, k)| z[*i] * Scalar::from(*k)).sum() };
    let (mut av, mut bv, mut cv) = (Vec::new(), Vec::new(), Vec::new());
    for c in &cs {
        av.push(row(&c[0]));
        bv.push(row(&c[1]));
        cv.push(row(&c[2]));
    }
    let d = domain();
    let (a, b, c) = (interpolate(&d, &av), interpolate(&d, &bv), interpolate(&d, &cv));
    let mut p = poly_mul(&a, &b);
    for (pi, ci) in p.iter_mut().zip(&c) {
        *pi -= ci;
    }
    let (h, rem) = poly_divmod(&p, &vanishing());
    assert!(force || rem.iter().all(|x| *x == Scalar::zero()), "the witness does not satisfy the circuit");
    let r = draw(&format!("{}/r", seed));
    let s = draw(&format!("{}/s", seed));
    let msm1 = |points: &[G1Affine], k: &[Scalar]| -> G1Projective {
        points.iter().zip(k).fold(G1Projective::identity(), |acc, (p, x)| acc + p * x)
    };
    let msm2 = |points: &[G2Affine], k: &[Scalar]| -> G2Projective {
        points.iter().zip(k).fold(G2Projective::identity(), |acc, (p, x)| acc + p * x)
    };
    let pi_a = G1Projective::from(pk.alpha1) + msm1(&pk.a_query, z) + pk.delta1 * r;
    let pi_b = G2Projective::from(pk.beta2) + msm2(&pk.b_g2, z) + pk.delta2 * s;
    let b1 = G1Projective::from(pk.beta1) + msm1(&pk.b_g1, z) + pk.delta1 * s;
    let pi_c = msm1(&pk.l_query, &z[PUBLIC..]) + msm1(&pk.h_query, &h) + pi_a * s + b1 * r - pk.delta1 * (r * s);
    json!({
        "protocol": "groth16",
        "curve": "bls12381",
        "pi_a": g1j(&G1Affine::from(pi_a)),
        "pi_b": g2j(&G2Affine::from(pi_b)),
        "pi_c": g1j(&G1Affine::from(pi_c)),
    })
}

/// Points on the curves but outside the prime-order subgroups, from
/// ethereum/bls12-381-tests' deserialization cases.
fn off_subgroup() -> (G1Affine, G2Affine) {
    let v = vectors("bls/bls12-381-tests.json");
    let g1: [u8; 48] = uol_signer::unhex(v["deserialization_G1"]["deserialization_fails_not_in_G1"]["input"]["pubkey"].as_str().unwrap())
        .unwrap()
        .as_slice()
        .try_into()
        .unwrap();
    let g2: [u8; 96] = uol_signer::unhex(v["deserialization_G2"]["deserialization_fails_not_in_G2"]["input"]["signature"].as_str().unwrap())
        .unwrap()
        .as_slice()
        .try_into()
        .unwrap();
    let p1 = Option::<G1Affine>::from(G1Affine::from_compressed_unchecked(&g1)).unwrap();
    let p2 = Option::<G2Affine>::from(G2Affine::from_compressed_unchecked(&g2)).unwrap();
    assert!(bool::from(p1.is_on_curve()) && !bool::from(p1.is_torsion_free()));
    assert!(bool::from(p2.is_on_curve()) && !bool::from(p2.is_torsion_free()));
    (p1, p2)
}

fn fixture() -> J {
    let (pk, vk) = setup("cubic");
    let proof = prove(&pk, &witness(3), "cubic", false);
    let (o1, o2) = off_subgroup();
    json!({
        "circuit": "x^3 + x + 5 = y, with x private and y public; x = 3, y = 35",
        "made_by": "crates/uol-core/tests/zk.rs (setup and prover written in the test, with bls12_381 0.9)",
        "verification_key": vk,
        "proof": proof,
        "public": [scalar_dec(&witness(3)[1])],
        "g1_off_subgroup": g1j(&o1),
        "g2_off_subgroup": g2j(&o2),
    })
}

fn code(r: Result<J, String>) -> String {
    match r {
        Ok(v) => format!("answered {}", v),
        Err(e) => e.split(':').next().unwrap_or("").to_string(),
    }
}

fn valid(vk: &J, proof: &J, public: &J) -> bool {
    zk::groth16_verify(vk, proof, public).unwrap_or_else(|e| panic!("{}", e))["valid"] == json!(true)
}

#[test]
fn the_fixture_is_what_the_test_prover_makes() {
    let made = fixture();
    let path = vector_path("groth16-bls12-381/cubic.json");
    if std::env::var("UOL_REGEN_ZK").is_ok() {
        std::fs::write(&path, serde_json::to_string_pretty(&made).unwrap() + "\n").unwrap();
    }
    assert_eq!(vectors("groth16-bls12-381/cubic.json"), made, "rerun with UOL_REGEN_ZK=1");
}

#[test]
fn an_honest_groth16_proof_verifies_for_its_input_only() {
    let (pk, vk) = setup("cubic");
    let proof = prove(&pk, &witness(3), "cubic", false);
    assert!(valid(&vk, &proof, &json!(["35"])));
    assert!(valid(&vk, &proof, &json!([35])));
    assert!(valid(&vk, &proof, &json!(["0x23"])));
    assert!(!valid(&vk, &proof, &json!(["36"])));
    assert!(!valid(&vk, &proof, &json!(["0"])));
    // other blinding: another proof of the same statement, also valid
    let again = prove(&pk, &witness(3), "cubic-again", false);
    assert_ne!(again, proof);
    assert!(valid(&vk, &again, &json!(["35"])));
    // another witness, another statement: x = 4 gives y = 73
    let four = prove(&pk, &witness(4), "four", false);
    assert!(valid(&vk, &four, &json!(["73"])));
    assert!(!valid(&vk, &four, &json!(["35"])));
    // under another setup's key, no
    let (_, other_vk) = setup("other");
    assert!(!valid(&other_vk, &proof, &json!(["35"])));
}

#[test]
fn a_cheating_prover_s_proof_does_not_verify() {
    // claim y = 36 with x = 3: the constraints do not hold, and the quotient
    // the prover computes anyway has a remainder it cannot hide
    let (pk, vk) = setup("cubic");
    let mut z = witness(3);
    z[1] = Scalar::from(36u64);
    let forged = prove(&pk, &z, "cubic", true);
    assert!(!valid(&vk, &forged, &json!(["36"])));
    assert!(!valid(&vk, &forged, &json!(["35"])));
}

#[test]
fn tampered_proofs_are_answered_invalid() {
    let f = fixture();
    let (vk, proof, public) = (&f["verification_key"], &f["proof"], &f["public"]);
    assert!(valid(vk, proof, public));
    let point = |p: &J, two: bool| -> J {
        // the point doubled: still on the curve and in the subgroup, but another
        if two {
            let g = zk::g2_json(p, "p").unwrap();
            g2j(&G2Affine::from(G2Projective::from(g).double()))
        } else {
            let g = zk::g1_json(p, "p").unwrap();
            g1j(&G1Affine::from(G1Projective::from(g).double()))
        }
    };
    for (field, two) in [("pi_a", false), ("pi_b", true), ("pi_c", false)] {
        let mut t = proof.clone();
        t[field] = point(&proof[field], two);
        assert!(!valid(vk, &t, public), "{}", field);
    }
    let mut swapped = proof.clone();
    swapped["pi_a"] = proof["pi_c"].clone();
    swapped["pi_c"] = proof["pi_a"].clone();
    assert!(!valid(vk, &swapped, public));
    let mut zero = proof.clone();
    zero["pi_a"] = json!(["0", "0", "1"]);
    assert!(!valid(vk, &zero, public));
    for field in ["vk_alpha_1", "vk_beta_2", "vk_gamma_2", "vk_delta_2"] {
        let mut t = vk.clone();
        t[field] = point(&vk[field], field != "vk_alpha_1");
        assert!(!valid(&t, proof, public), "{}", field);
    }
    let mut t = vk.clone();
    t["IC"][1] = point(&vk["IC"][1], false);
    assert!(!valid(&t, proof, public));
    // the last input below r is an input like any other
    let r_minus_one = "52435875175126190479447740508185965837690552500527637822603658699938581184512";
    assert!(!valid(vk, proof, &json!([r_minus_one])));
}

#[test]
fn malformed_keys_proofs_and_inputs_are_refused_with_their_codes() {
    let f = fixture();
    let (vk, proof, public) = (&f["verification_key"], &f["proof"], &f["public"]);
    let refuse = |vk: &J, proof: &J, public: &J| code(zk::groth16_verify(vk, proof, public));
    // a point off its curve: y + 1
    let mut t = proof.clone();
    let y: String = t["pi_c"][1].as_str().unwrap().to_string();
    let last = y.as_bytes()[y.len() - 1];
    let bumped = format!("{}{}", &y[..y.len() - 1], if last == b'9' { '8' } else { (last + 1) as char });
    t["pi_c"][1] = json!(bumped);
    assert_eq!(refuse(vk, &t, public), "UOL-ZK-002");
    let mut t = proof.clone();
    t["pi_b"][0][0] = proof["pi_b"][0][1].clone();
    assert_eq!(refuse(vk, &t, public), "UOL-ZK-002");
    // on the curve, outside the subgroup: in the proof and in the key
    let mut t = proof.clone();
    t["pi_a"] = f["g1_off_subgroup"].clone();
    assert_eq!(refuse(vk, &t, public), "UOL-ZK-002");
    let mut t = proof.clone();
    t["pi_b"] = f["g2_off_subgroup"].clone();
    assert_eq!(refuse(vk, &t, public), "UOL-ZK-002");
    let mut t = vk.clone();
    t["IC"][0] = f["g1_off_subgroup"].clone();
    assert_eq!(refuse(&t, proof, public), "UOL-ZK-002");
    let mut t = vk.clone();
    t["vk_delta_2"] = f["g2_off_subgroup"].clone();
    assert_eq!(refuse(&t, proof, public), "UOL-ZK-002");
    // a coordinate equal to p
    let p = "4002409555221667393417789825735904156556882819939007885332058136124031650490837864442687629129015664037894272559787";
    let mut t = proof.clone();
    t["pi_a"][0] = json!(p);
    assert_eq!(refuse(vk, &t, public), "UOL-ZK-002");
    // the key's length: IC one too many, nPublic against IC, IC empty, too many inputs
    let mut t = vk.clone();
    t["IC"].as_array_mut().unwrap().push(vk["IC"][1].clone());
    assert_eq!(refuse(&t, proof, &json!(["35", "1"])), "UOL-ZK-001");
    t["nPublic"] = json!(2);
    assert_eq!(refuse(&t, proof, public), "UOL-ZK-004");
    let mut t = vk.clone();
    t["IC"] = json!([]);
    assert_eq!(refuse(&t, proof, &json!([])), "UOL-ZK-001");
    let mut t = vk.clone();
    t["IC"] = J::Array(vec![vk["IC"][0].clone(); zk::MAX_PUBLIC + 2]);
    t.as_object_mut().unwrap().remove("nPublic");
    assert_eq!(refuse(&t, proof, public), "UOL-ZK-001");
    // inputs: count, r itself, not a number
    assert_eq!(refuse(vk, proof, &json!([])), "UOL-ZK-004");
    assert_eq!(refuse(vk, proof, &json!(["35", "1"])), "UOL-ZK-004");
    let r = "52435875175126190479447740508185965837690552500527637822603658699938581184513";
    assert_eq!(refuse(vk, proof, &json!([r])), "UOL-ZK-004");
    assert_eq!(refuse(vk, proof, &json!([true])), "UOL-ZK-001");
    assert_eq!(refuse(vk, proof, &json!(["1e5"])), "UOL-ZK-001");
    // shapes of points
    let mut t = proof.clone();
    t["pi_a"] = json!(["1", "2", "2"]);
    assert_eq!(refuse(vk, &t, public), "UOL-ZK-001");
    let mut t = proof.clone();
    t["pi_b"] = json!(["1", "2"]);
    assert_eq!(refuse(vk, &t, public), "UOL-ZK-001");
    // other protocols and curves
    let mut t = vk.clone();
    t["protocol"] = json!("plonk");
    assert_eq!(refuse(&t, proof, public), "UOL-ZK-003");
    let mut t = proof.clone();
    t["curve"] = json!("bn128");
    assert_eq!(refuse(vk, &t, public), "UOL-ZK-003");
    let mut t = vk.clone();
    t.as_object_mut().unwrap().remove("curve");
    assert_eq!(refuse(&t, proof, public), "UOL-ZK-003");
    assert_eq!(refuse(&json!([]), proof, public), "UOL-ZK-001");
}

// ---------------------------------------------------------------- KZG

#[test]
fn the_mainnet_setup_file_is_the_ceremony_s_second_g2_power() {
    let setup = vectors("kzg/mainnet-setup.json");
    let tau = zk::kzg_setup(&setup).unwrap();
    // the ceremony file's first G2 power is the generator, in the same encoding
    let g2 = "93e02b6052719f607dacd3a088274f65596bd0d09920b61ab5da61bbdc7f5049334cf11213945d57e5ac7d055d042b7e024aa2b2f08f0a91260805272dc51051c6e47ad4fa403b02b4510b647ae3d1770bac0326a805bbefd48056c8c121bdb8";
    assert_eq!(uol_signer::hex(&G2Affine::generator().to_compressed()), g2);
    assert_ne!(tau, G2Affine::generator());
}

#[test]
fn kzg_point_evaluation_agrees_with_the_consensus_specification() {
    let setup = vectors("kzg/mainnet-setup.json");
    let v = vectors("kzg/verify_kzg_proof.json");
    let (mut ok, mut no, mut refused) = (0, 0, 0);
    for (name, case) in v["cases"].as_object().unwrap() {
        let i = &case["input"];
        let s = |k: &str| i[k].as_str().unwrap().to_string();
        let got = zk::kzg_verify(&setup, &s("commitment"), &s("z"), &s("y"), &s("proof"), None);
        match (&case["output"], got) {
            (J::Bool(want), Ok(out)) => {
                assert_eq!(out["valid"], json!(*want), "{}", name);
                if *want {
                    ok += 1
                } else {
                    no += 1
                }
            }
            (J::Null, Err(e)) => {
                assert!(["UOL-ZK-001", "UOL-ZK-002", "UOL-ZK-004"].iter().any(|c| e.starts_with(c)), "{}: {}", name, e);
                // a field element not below the modulus is the input code, a point the point code
                if name.contains("invalid_z") || name.contains("invalid_y") {
                    assert!(e.starts_with("UOL-ZK-004") || e.starts_with("UOL-ZK-001"), "{}: {}", name, e);
                }
                refused += 1;
            }
            (want, got) => panic!("{}: wanted {}, got {:?}", name, want, got),
        }
    }
    assert_eq!((ok, no, refused), (54, 48, 20));
}

#[test]
fn a_kzg_proof_holds_under_its_own_setup_only() {
    let setup = vectors("kzg/mainnet-setup.json");
    let v = vectors("kzg/verify_kzg_proof.json");
    let case = &v["cases"]["verify_kzg_proof_case_correct_proof_3_1"];
    let i = &case["input"];
    let s = |k: &str| i[k].as_str().unwrap().to_string();
    assert_eq!(zk::kzg_verify(&setup, &s("commitment"), &s("z"), &s("y"), &s("proof"), None).unwrap()["valid"], json!(true));
    // another declared setup ([τ]G2 doubled) does not open it; a constant
    // polynomial, whose proof is the point at infinity (case 1_0), would open
    // under any setup, so this case is one of degree above zero
    let tau = zk::kzg_setup(&setup).unwrap();
    let other = json!({"protocol": "kzg", "tau_g2": format!("0x{}", uol_signer::hex(&G2Affine::from(G2Projective::from(tau).double()).to_compressed()))});
    assert_eq!(zk::kzg_verify(&other, &s("commitment"), &s("z"), &s("y"), &s("proof"), None).unwrap()["valid"], json!(false));
    // the versioned hash is 0x01 || SHA-256(C)[1..], and a wrong one fails the check
    let c = uol_signer::unhex(&s("commitment")).unwrap();
    let mut want: [u8; 32] = Sha256::digest(&c[..]).into();
    want[0] = 1;
    let vh = format!("0x{}", uol_signer::hex(&want));
    let out = zk::kzg_verify(&setup, &s("commitment"), &s("z"), &s("y"), &s("proof"), Some(&vh)).unwrap();
    assert_eq!((out["valid"].clone(), out["versioned_hash"].clone()), (json!(true), json!(vh)));
    want[0] = 0;
    let out = zk::kzg_verify(&setup, &s("commitment"), &s("z"), &s("y"), &s("proof"), Some(&format!("0x{}", uol_signer::hex(&want)))).unwrap();
    assert_eq!((out["valid"].clone(), out["opens"].clone(), out["versioned_hash_matches"].clone()), (json!(false), json!(true), json!(false)));
    assert!(zk::kzg_verify(&setup, &s("commitment"), &s("z"), &s("y"), &s("proof"), Some("0x01")).unwrap_err().starts_with("UOL-ZK-001"));
    // no setup, no answer
    assert!(zk::kzg_verify(&json!({}), &s("commitment"), &s("z"), &s("y"), &s("proof"), None).unwrap_err().starts_with("UOL-ZK-005"));
}
