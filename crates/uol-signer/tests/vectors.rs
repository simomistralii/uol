//! Published test vectors, and checks that every signature verifies and
//! recovers to the right key.

use k256::ecdsa::{RecoveryId, Signature, VerifyingKey};
use uol_signer::*;

const SEED1: &str = "000102030405060708090a0b0c0d0e0f";

fn secret(hexstr: &str) -> [u8; 32] {
    let v = unhex(hexstr).unwrap();
    let mut k = [0u8; 32];
    k.copy_from_slice(&v);
    k
}

#[test]
fn bip32_test_vector_1() {
    let seed = unhex(SEED1).unwrap();
    let cases = [
        ("m/0H", "edb2e14f9ee77d26dd93b4ecede8d16ed408ce149b6cd80b0715a2d911a0afea"),
        ("m/0H/1", "3c6cb8d0f6a264c91ea8b5030fadaa8e538b020f0a387421a12de9319dc93368"),
        ("m/0H/1/2H/2/1000000000", "471b76e389e528d6de6d816857e012c5455051cad6660850e58372a6c3e6e7c8"),
    ];
    for (path, want) in cases {
        let d = bip32_derive(&seed, path).unwrap();
        assert_eq!(hex(&d.secret[..]), want, "{}", path);
    }
}

#[test]
fn slip10_ed25519_test_vector_1() {
    let seed = unhex(SEED1).unwrap();
    let d = slip10_derive(&seed, "m/0H").unwrap();
    assert_eq!(hex(&d.secret[..]), "68e0fe46dfb67e368c75379acec591dad19df3cde26e63b93a8e704f1dade7a3");
    assert_eq!(
        hex(&public_key(&d.secret, Curve::Ed25519).unwrap()),
        "8c8a13df77a28f3445213a0f432fde644acaa215fc72dcdf300d5efaa85d350c"
    );
    let d = slip10_derive(&seed, "m/0H/1H/2H/2H/1000000000H").unwrap();
    assert_eq!(hex(&d.secret[..]), "8f94d394a8e8fd6b1bc2f3f49f5c47e385281d5c17e65324b0f62483e37e8793");
}

#[test]
fn slip10_refuses_a_normal_index() {
    let seed = unhex(SEED1).unwrap();
    assert!(slip10_derive(&seed, "m/0H/1").is_err());
}

#[test]
fn rfc8032_test_1() {
    let k = secret("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60");
    assert_eq!(
        hex(&public_key(&k, Curve::Ed25519).unwrap()),
        "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
    );
    assert_eq!(
        hex(&sign_ed25519(&k, b"")),
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
    );
}

#[test]
fn anvil_account_zero() {
    // The "test ... junk" mnemonic at m/44'/60'/0'/0/0 is the first anvil and
    // hardhat account, whose private key is published with both tools.
    let mnemonic = "test test test test test test test test test test test junk";
    let mut seed = [0u8; 64];
    pbkdf2::pbkdf2_hmac::<sha2::Sha512>(mnemonic.as_bytes(), b"mnemonic", 2048, &mut seed);
    let d = bip32_derive(&seed, "m/44'/60'/0'/0/0").unwrap();
    assert_eq!(hex(&d.secret[..]), "ac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80");
    assert_eq!(public_key_uncompressed(&d.secret).unwrap().len(), 65);
}

#[test]
fn ecdsa_signatures_are_low_s_verify_and_recover() {
    let half_n = unhex("7fffffffffffffffffffffffffffffff5d576e7357a4501ddfe92f46681b20a0").unwrap();
    for i in 1u8..=40 {
        let mut k = [0u8; 32];
        k[0] = 0x11;
        k[31] = i;
        let digest = {
            use sha2::Digest;
            sha2::Sha256::digest([i, 7, 9]).to_vec()
        };
        let (r, s, recid) = sign_ecdsa(&k, &digest).unwrap();
        assert!(s.as_slice() <= half_n.as_slice(), "s is not low");
        let mut rs = [0u8; 64];
        rs[..32].copy_from_slice(&r);
        rs[32..].copy_from_slice(&s);
        let sig = Signature::from_slice(&rs).unwrap();
        let vk = VerifyingKey::from_sec1_bytes(&public_key_uncompressed(&k).unwrap()).unwrap();
        use k256::ecdsa::signature::hazmat::PrehashVerifier;
        vk.verify_prehash(&digest, &sig).unwrap();
        let rec = VerifyingKey::recover_from_prehash(&digest, &sig, RecoveryId::from_byte(recid).unwrap()).unwrap();
        assert_eq!(rec, vk);
        // deterministic
        assert_eq!(sign_ecdsa(&k, &digest).unwrap(), (r, s, recid));
    }
}

#[test]
fn rfc6979_secp256k1_known_answer() {
    // private key 1, SHA-256("Satoshi Nakamoto"), the widely published vector.
    let mut k = [0u8; 32];
    k[31] = 1;
    use sha2::Digest;
    let digest = sha2::Sha256::digest(b"Satoshi Nakamoto");
    let (r, s, _) = sign_ecdsa(&k, &digest).unwrap();
    assert_eq!(hex(&r), "934b1ea10a4b3c1757e2b0c017d0b6143ce3c9a7e6a4a49860d7a6ab210ee3d8");
    assert_eq!(hex(&s), "2442ce9d2b916064108014783e923ec36b49743e2ffa1c4496f01a512aafd9e5");
}

#[test]
fn bad_inputs_are_errors_not_panics() {
    assert!(parse_path("m/x").is_err());
    assert!(parse_path("m//1").is_err());
    assert!(parse_path("m/2147483648").is_err());
    assert!(sign_ecdsa(&[0u8; 32], &[0u8; 32]).is_err());
    assert!(sign_ecdsa(&[1u8; 32], &[0u8; 31]).is_err());
    let v = handle(&serde_json::json!({"op": "sign_ecdsa", "private_key": "zz", "digest": "00"}));
    assert!(v["error"].as_str().is_some());
    let v = handle(&serde_json::json!({"op": "nope"}));
    assert!(v["error"].as_str().unwrap().contains("unknown op"));
}

#[test]
fn bip340_test_vectors_0_and_1() {
    let mut k = [0u8; 32];
    k[31] = 3;
    assert_eq!(hex(&xonly_public_key(&k).unwrap()), "f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9");
    let sig = sign_schnorr(&k, &[0u8; 32], &[0u8; 32]).unwrap();
    assert_eq!(hex(&sig), "e907831f80848d1069a5371b402410364bdf1c5f8307b0084c55f1ce2dca821525f66a4a85ea8b71e482a74f382d2ce5ebeee8fdb2172f477df4900d310536c0");

    let k = secret("b7e151628aed2a6abf7158809cf4f3c762e7160f38b4da56a784d9045190cfef");
    assert_eq!(hex(&xonly_public_key(&k).unwrap()), "dff1d77f2a671c5f36183726db2341be58feae1da2deced843240f7b502ba659");
    let mut aux = [0u8; 32];
    aux[31] = 1;
    let msg = unhex("243f6a8885a308d313198a2e03707344a4093822299f31d0082efa98ec4e6c89").unwrap();
    let sig = sign_schnorr(&k, &msg, &aux).unwrap();
    assert_eq!(hex(&sig), "6896bd60eeae296db48a229ff71dfe071bde413e6d43f917dc8dcf8c78de33418906d11ac976abccb20b091292bff4ea897efcb639ea871cfa95f6de339e4b0a");
}

#[test]
fn bip86_test_vector() {
    // BIP-86: "abandon ... about", m/86'/0'/0'/0/0
    let mnemonic = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
    let mut seed = [0u8; 64];
    pbkdf2::pbkdf2_hmac::<sha2::Sha512>(mnemonic.as_bytes(), b"mnemonic", 2048, &mut seed);
    let d = bip32_derive(&seed, "m/86'/0'/0'/0/0").unwrap();
    let (internal, output, tweaked) = taproot_tweak(&d.secret).unwrap();
    assert_eq!(hex(&internal), "cc8a4bc64d897bddc5fbc2f670f7a8ba0b386779106cf1223c6fc5d7cd6fc115");
    assert_eq!(hex(&output), "a60869f0dbcf1dc659c9cecbaf8050135ea9e8cdc487053f1dc6880949dc684c");
    // a key-path signature verifies against the output key
    let msg = [7u8; 32];
    let sig = sign_schnorr(&tweaked, &msg, &[0u8; 32]).unwrap();
    let vk = k256::schnorr::VerifyingKey::from_bytes(&output).unwrap();
    vk.verify_raw(&msg, &k256::schnorr::Signature::try_from(&sig[..]).unwrap()).unwrap();
}

#[test]
fn bip327_nonce_gen_vectors() {
    // BIP-327's own vectors (tests/vectors/bip327), the cases with a secret key
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../tests/vectors/bip327/nonce_gen_vectors.json");
    let data: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let mut checked = 0;
    for case in data["test_cases"].as_array().unwrap() {
        let Some(sk) = case["sk"].as_str() else { continue };
        let bytes = |k: &str| case[k].as_str().map(|v| unhex(v).unwrap().to_vec());
        let rand = secret(case["rand_"].as_str().unwrap());
        let (sec, pubn) = musig_nonce_gen(
            &secret(sk),
            &bytes("pk").unwrap(),
            bytes("aggpk").as_deref(),
            bytes("msg").as_deref(),
            bytes("extra_in").as_deref(),
            &rand,
        )
        .unwrap();
        assert_eq!(hex(&sec[..]), case["expected_secnonce"].as_str().unwrap().to_lowercase());
        assert_eq!(hex(&pubn), case["expected_pubnonce"].as_str().unwrap().to_lowercase());
        checked += 1;
    }
    assert!(checked >= 5, "only {} cases had a secret key", checked);
}

#[test]
fn musig_sign_refuses_a_nonce_for_another_key() {
    let sk = secret("7fb9e0e687ada1eebf7ecfe2f21e73ebdb51a7d450948dfe8d76d7f2d1007671");
    let other = secret("0101010101010101010101010101010101010101010101010101010101010101");
    let pk = public_key(&other, Curve::Secp256k1).unwrap();
    let (sec, _) = musig_nonce_gen(&other, &pk, None, None, None, &[9u8; 32]).unwrap();
    let one = k256::Scalar::ONE;
    assert!(musig_sign(&sk, &sec[..], one, one, one, one, false).is_err());
}

#[test]
#[allow(deprecated)]
fn ml_dsa_65_nist_acvp_vectors() {
    // NIST ACVP's own vectors for FIPS 204, ML-DSA-65 (tests/vectors/ml-dsa)
    use sha2::{Digest, Sha256};
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../tests/vectors/ml-dsa/ml-dsa-65.json");
    let data: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let h = |k: &serde_json::Value| unhex(k.as_str().unwrap()).unwrap().to_vec();
    for case in data["keygen"].as_array().unwrap() {
        let xi = secret(case["seed"].as_str().unwrap());
        let pk = mldsa_public_key(&xi);
        assert_eq!(hex(&Sha256::digest(&pk)), case["pk_sha256"].as_str().unwrap().to_lowercase());
        let sk = ml_dsa::ExpandedSigningKey::<ml_dsa::MlDsa65>::from_seed(&ml_dsa::B32::from(xi)).to_expanded();
        assert_eq!(hex(&Sha256::digest(&sk)), case["sk_sha256"].as_str().unwrap().to_lowercase());
    }
    for case in data["siggen"].as_array().unwrap() {
        let sk_bytes = h(&case["sk"]);
        let enc = ml_dsa::ExpandedSigningKeyBytes::<ml_dsa::MlDsa65>::try_from(&sk_bytes[..]).unwrap();
        let sk = ml_dsa::ExpandedSigningKey::<ml_dsa::MlDsa65>::from_expanded(&enc);
        let sig = sk.sign_deterministic(&h(&case["message"]), &h(&case["context"])).unwrap();
        assert_eq!(hex(&sig.encode()), case["signature"].as_str().unwrap().to_lowercase());
    }
    let mut checked = 0;
    for case in data["sigver"].as_array().unwrap() {
        let ok = mldsa_verify(&h(&case["pk"]), &h(&case["message"]), &h(&case["context"]), &h(&case["signature"]));
        assert_eq!(ok, case["valid"].as_bool().unwrap(), "{:?}", case["reason"]);
        checked += 1;
    }
    assert!(checked >= 5);
}

#[test]
fn ml_dsa_package_keys_are_their_own() {
    let seed = [7u8; 32];
    let xi = mldsa_seed(&seed);
    assert_ne!(&xi[..], &seed[..]);
    let sig = mldsa_sign(&xi, b"manifest", b"uolpkg").unwrap();
    let pk = mldsa_public_key(&xi);
    assert_eq!((pk.len(), sig.len()), (1952, 3309));
    assert!(mldsa_verify(&pk, b"manifest", b"uolpkg", &sig));
    assert!(!mldsa_verify(&pk, b"manifest", b"other", &sig));
    assert!(!mldsa_verify(&pk, b"manifest!", b"uolpkg", &sig));
    assert!(!mldsa_verify(&pk[..100], b"manifest", b"uolpkg", &sig));
}

#[test]
fn slip39_reference_vectors() {
    // trezor/python-shamir-mnemonic's vectors.json (tests/vectors/slip39), passphrase TREZOR
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../tests/vectors/slip39/vectors.json");
    let data: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let (mut valid, mut invalid) = (0, 0);
    for case in data.as_array().unwrap() {
        let name = case[0].as_str().unwrap();
        let mnemonics: Vec<&str> = case[1].as_array().unwrap().iter().map(|m| m.as_str().unwrap()).collect();
        let expected = case[2].as_str().unwrap();
        let got = uol_signer::slip39::combine(&mnemonics, b"TREZOR");
        if expected.is_empty() {
            assert!(got.is_err(), "{} should be refused", name);
            invalid += 1;
        } else {
            assert_eq!(hex(&got.unwrap_or_else(|e| panic!("{}: {}", name, e))), expected, "{}", name);
            valid += 1;
        }
    }
    assert_eq!((valid, invalid), (15, 30));
}

#[test]
fn slip39_split_then_combine_any_two_of_three() {
    let secret = [0x5au8; 16];
    let mut n = 0u8;
    let mut random = |len: usize| -> Result<uol_signer::slip39::Secret, String> {
        n = n.wrapping_add(1);
        Ok(zeroize::Zeroizing::new((0..len).map(|i| (i as u8) ^ n).collect()))
    };
    let groups = uol_signer::slip39::split(1, &[(2, 3)], &secret, b"", 0, true, &mut random).unwrap();
    let shares: Vec<&str> = groups[0].iter().map(|s| s.as_str()).collect();
    assert_eq!(shares.len(), 3);
    for pair in [[0, 1], [0, 2], [1, 2]] {
        let got = uol_signer::slip39::combine(&[shares[pair[0]], shares[pair[1]]], b"").unwrap();
        assert_eq!(&got[..], &secret[..]);
    }
    assert!(uol_signer::slip39::combine(&[shares[0]], b"").is_err());
}

const ABANDON: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

#[test]
fn bip39_seed_first_trezor_vector() {
    let seed = bip39_seed(ABANDON, "TREZOR");
    assert_eq!(
        hex(&seed[..]),
        "c55257c360c07c72029aebc1b53c05ed0362ada38ead3e3e9efa3708e53495531f09a6987599d18264c1e1c92f2cf141630c7a3c4ab7c81b2f001698e7463b04"
    );
}

fn req(v: serde_json::Value) -> serde_json::Value {
    let out = handle(&v);
    assert!(out.get("error").is_none(), "{}", out);
    out
}

#[test]
fn a_seed_handle_derives_and_signs_without_giving_the_key_back() {
    let h = req(serde_json::json!({"op": "open", "mnemonic": ABANDON, "passphrase": ""}))["handle"]
        .as_str()
        .unwrap()
        .to_string();
    let seed = bip39_seed(ABANDON, "");
    let path = "m/84'/0'/0'/0/0";
    let by_seed = req(serde_json::json!({"op": "derive", "seed": hex(&seed[..]), "path": path, "curve": "secp256k1"}));
    let by_handle = req(serde_json::json!({"op": "derive", "handle": h, "path": path, "curve": "secp256k1"}));
    assert!(by_handle.get("private_key").is_none(), "a handle's derivation never returns the key");
    assert_eq!(by_seed["public_key"], by_handle["public_key"]);
    assert_eq!(by_seed["public_key_uncompressed"], by_handle["public_key_uncompressed"]);

    // every signing operation gives the same bytes from the handle as from the key
    let k = by_seed["private_key"].as_str().unwrap();
    let digest = "11".repeat(32);
    let a = req(serde_json::json!({"op": "sign_ecdsa", "private_key": k, "digest": digest}));
    let b = req(serde_json::json!({"op": "sign_ecdsa", "handle": h, "path": path, "digest": digest}));
    assert_eq!(a, b);
    let aux = "22".repeat(32);
    let a = req(serde_json::json!({"op": "sign_schnorr", "private_key": k, "digest": digest, "aux": aux, "tweak": "taproot"}));
    let b = req(serde_json::json!({"op": "sign_schnorr", "handle": h, "path": path, "digest": digest, "aux": aux, "tweak": "taproot"}));
    assert_eq!(a, b);
    let a = req(serde_json::json!({"op": "taproot_key", "private_key": k}));
    let b = req(serde_json::json!({"op": "taproot_key", "handle": h, "path": path}));
    assert_eq!(a, b);

    let ed = "m/44'/501'/0'/0'";
    let by_seed = req(serde_json::json!({"op": "derive", "seed": hex(&seed[..]), "path": ed, "curve": "ed25519"}));
    let k = by_seed["private_key"].as_str().unwrap();
    let a = req(serde_json::json!({"op": "sign_ed25519", "private_key": k, "message": "abcd"}));
    let b = req(serde_json::json!({"op": "sign_ed25519", "handle": h, "path": ed, "curve": "ed25519", "message": "abcd"}));
    assert_eq!(a, b);

    // a handle named for one curve is refused on the other
    let wrong = handle(&serde_json::json!({"op": "sign_ecdsa", "handle": h, "path": path, "curve": "ed25519", "digest": digest}));
    assert!(wrong.get("error").is_some());

    // closed, it is gone; closing again is harmless
    assert_eq!(req(serde_json::json!({"op": "close", "handle": h}))["closed"], true);
    assert_eq!(req(serde_json::json!({"op": "close", "handle": h}))["closed"], false);
    let gone = handle(&serde_json::json!({"op": "derive", "handle": h, "path": path, "curve": "secp256k1"}));
    assert!(gone["error"].as_str().unwrap().contains("not open"));
}

#[test]
fn no_keyed_mac_is_left_to_open_a_sealed_nonce_with() {
    let k = "01".repeat(32);
    let out = handle(&serde_json::json!({"op": "keyed_mac", "private_key": k, "data": hex(b"uol/musig/secnonce")}));
    assert!(out.get("error").is_some());
}

#[test]
fn a_musig_nonce_leaves_sealed_and_signs_once() {
    let u = |s: &str| unhex(s).unwrap().to_vec();
    let k = "07".repeat(32);
    let pk = req(serde_json::json!({"op": "public_key", "private_key": k, "curve": "secp256k1"}))["public_key"].as_str().unwrap().to_string();
    let gen = req(serde_json::json!({"op": "musig_nonce_gen", "private_key": k, "public_key": pk, "rand": "42".repeat(32)}));
    assert!(gen.get("secnonce").is_none());
    let sealed = gen["sealed"].as_str().unwrap().to_string();
    let pubnonce = gen["pubnonce"].as_str().unwrap().to_string();
    // opening it by hand gives the nonce the BIP's NonceGen makes
    let kb = u(&k);
    let mut key = [0u8; 32];
    key.copy_from_slice(&kb);
    assert_eq!(u(&sealed).len(), 12 + 97 + 16, "sealed with ChaCha20-Poly1305: a fresh nonce, the secret nonce, the tag");
    let clear = uol_signer::aead_open(&key, b"uol/musig/secnonce", &u(&pubnonce), &u(&sealed)).unwrap();
    let (sec, pubn) = uol_signer::musig_nonce_gen(&key, &u(&pk), None, None, None, &[0x42u8; 32]).unwrap();
    assert_eq!(&clear[..], &sec[..]);
    assert_eq!(hex(&pubn), pubnonce);
    let one = "00".repeat(31) + "01";
    let sign = |sealed: &str, pubnonce: &str| {
        handle(&serde_json::json!({"op": "musig_sign", "private_key": k, "sealed": sealed, "pubnonce": pubnonce,
                                   "b": one, "e": one, "a": one, "g": one}))
    };
    // without its public nonce, or with another one, it does not open
    let bare = handle(&serde_json::json!({"op": "musig_sign", "private_key": k, "sealed": sealed,
                                          "b": one, "e": one, "a": one, "g": one}));
    assert!(bare.get("error").is_some());
    let mut other = u(&pubnonce);
    other[5] ^= 1;
    assert!(sign(&sealed, &hex(&other)).get("error").is_some());
    let mut bent = u(&sealed);
    bent[3] ^= 1;
    assert!(sign(&hex(&bent), &pubnonce).get("error").is_some());
    // it signs once; the second time is refused, whatever the caller kept
    assert!(sign(&sealed, &pubnonce).get("psig").is_some());
    assert!(sign(&sealed, &pubnonce)["error"].as_str().unwrap().contains("signs once"));
}

#[test]
fn errors_never_echo_the_mnemonic() {
    let out = handle(&serde_json::json!({"op": "open", "mnemonic": ABANDON}));
    let text = out.to_string();
    assert!(out.get("error").is_some());
    assert!(!text.contains("abandon"));
}

#[test]
fn a_frost_share_file_is_kept_here_and_its_nonces_leave_sealed() {
    let dir = std::env::temp_dir().join(format!("uol-share-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("share-1.json");
    let share = "05".repeat(32);
    std::fs::write(&path, format!(r#"{{"format": "uol-frost-share/1", "identifier": 1, "signing_share": "{}"}}"#, share)).unwrap();
    let out = req(serde_json::json!({"op": "frost_share_load", "path": path.to_str().unwrap()}));
    let public = out["public"].as_str().unwrap();
    assert!(!public.contains(&share) && !public.contains("signing_share"));
    let h = out["handle"].as_str().unwrap().to_string();
    let by_hex = req(serde_json::json!({"op": "frost_commit", "share": share, "hiding_rand": "11".repeat(32),
                                        "binding_rand": "22".repeat(32), "context": "FROST-secp256k1-SHA256-TR-v1"}));
    let by_handle = req(serde_json::json!({"op": "frost_commit", "share_handle": h, "hiding_rand": "11".repeat(32),
                                           "binding_rand": "22".repeat(32), "context": "FROST-secp256k1-SHA256-TR-v1"}));
    // the commitments are the same; each seal has a fresh nonce of its own
    assert_eq!(by_hex["hiding_commitment"], by_handle["hiding_commitment"]);
    assert_eq!(by_hex["binding_commitment"], by_handle["binding_commitment"]);
    assert_ne!(by_hex["sealed"], by_handle["sealed"]);
    assert!(by_hex.get("hiding").is_none() && by_hex.get("sealed").is_some());
    assert_eq!(req(serde_json::json!({"op": "frost_share_close", "share_handle": h}))["closed"], true);
    let gone = handle(&serde_json::json!({"op": "frost_commit", "share_handle": h, "hiding_rand": "11".repeat(32),
                                          "binding_rand": "22".repeat(32), "context": "x"}));
    assert!(gone.get("error").is_some());
    // the public file has no share, and no handle
    std::fs::write(&path, r#"{"format": "uol-frost-group/1"}"#).unwrap();
    assert!(req(serde_json::json!({"op": "frost_share_load", "path": path.to_str().unwrap()}))["handle"].is_null());
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn a_nonce_sealed_by_an_earlier_build_still_opens_once() {
    let k = "0b".repeat(32);
    let pk = req(serde_json::json!({"op": "public_key", "private_key": k, "curve": "secp256k1"}))["public_key"]
        .as_str()
        .unwrap()
        .to_string();
    let mut key = [0u8; 32];
    key.copy_from_slice(&unhex(&k).unwrap());
    let (sec, pubn) = uol_signer::musig_nonce_gen(&key, &unhex(&pk).unwrap(), None, None, None, &[0x33u8; 32]).unwrap();
    let legacy = uol_signer::nonce_seal(&key, &pubn, &sec[..]);
    assert_eq!(legacy.len(), 97);
    let one = "00".repeat(31) + "01";
    let sign = || {
        handle(&serde_json::json!({"op": "musig_sign", "private_key": k, "sealed": hex(&legacy[..]),
                                   "pubnonce": hex(&pubn), "b": one, "e": one, "a": one, "g": one}))
    };
    assert!(sign().get("psig").is_some());
    assert!(sign()["error"].as_str().unwrap().contains("signs once"));
    // a length that is neither form is refused
    let odd = handle(&serde_json::json!({"op": "musig_sign", "private_key": k, "sealed": hex(&legacy[..50]),
                                         "pubnonce": hex(&pubn), "b": one, "e": one, "a": one, "g": one}));
    assert!(odd["error"].as_str().unwrap().contains("125 bytes"));
}

#[test]
#[allow(deprecated)]
fn ml_kem_768_nist_acvp_vectors() {
    // NIST ACVP's own vectors for FIPS 203, ML-KEM-768 (tests/vectors/ml-kem)
    use ml_kem::{Decapsulate, ExpandedKeyEncoding, KeyExport};
    use sha2::{Digest, Sha256};
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../tests/vectors/ml-kem/ml-kem-768.json");
    let data: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let h = |k: &serde_json::Value| unhex(k.as_str().unwrap()).unwrap().to_vec();
    type Ek = ml_kem::ml_kem_768::EncapsulationKey;
    type Dk = ml_kem::ml_kem_768::DecapsulationKey;
    for case in data["keygen"].as_array().unwrap() {
        let mut seed = ml_kem::Seed::default();
        seed[..32].copy_from_slice(&h(&case["d"]));
        seed[32..].copy_from_slice(&h(&case["z"]));
        let dk = Dk::from_seed(seed);
        assert_eq!(hex(&Sha256::digest(dk.encapsulation_key().to_bytes())), case["ek_sha256"].as_str().unwrap().to_lowercase());
        assert_eq!(hex(&Sha256::digest(dk.to_expanded_bytes())), case["dk_sha256"].as_str().unwrap().to_lowercase());
    }
    for case in data["encap"].as_array().unwrap() {
        let mut ek_bytes = ml_kem::array::Array::default();
        ek_bytes.copy_from_slice(&h(&case["ek"]));
        let ek = Ek::new(&ek_bytes).unwrap();
        let mut m = ml_kem::B32::default();
        m.copy_from_slice(&h(&case["m"]));
        let (c, k) = ek.encapsulate_deterministic(&m);
        assert_eq!(hex(&c[..]), case["c"].as_str().unwrap().to_lowercase());
        assert_eq!(hex(&k[..]), case["k"].as_str().unwrap().to_lowercase());
    }
    for case in data["decap"].as_array().unwrap() {
        let mut dk_bytes = ml_kem::array::Array::default();
        dk_bytes.copy_from_slice(&h(&case["dk"]));
        let dk = Dk::from_expanded_bytes(&dk_bytes).unwrap();
        let mut c = ml_kem::ml_kem_768::Ciphertext::default();
        c.copy_from_slice(&h(&case["c"]));
        // a modified ciphertext gives the implicit-rejection key, which the vector names
        assert_eq!(hex(&dk.decapsulate(&c)[..]), case["k"].as_str().unwrap().to_lowercase(), "{:?}", case["reason"]);
    }
    let mut checked = 0;
    for case in data["ek_check"].as_array().unwrap() {
        let mut ek_bytes = ml_kem::array::Array::default();
        ek_bytes.copy_from_slice(&h(&case["ek"]));
        assert_eq!(Ek::new(&ek_bytes).is_ok(), case["passed"].as_bool().unwrap(), "{:?}", case["reason"]);
        checked += 1;
    }
    assert!(checked >= 5);
}

#[test]
fn a_post_quantum_box_opens_with_its_vault_only() {
    use uol_signer::pqbox;
    let vault = ABANDON;
    let other = "zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo wrong";
    let not_a_phrase = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon";
    let key = pqbox::key(vault, "").unwrap();
    let public = key["public"].as_str().unwrap().to_string();
    assert!(public.starts_with("uol-pqkey1:"));
    assert_eq!(unhex(&public[11..]).unwrap().len(), 1184 + 33);
    // the same phrase gives the same key; a passphrase gives another
    assert_eq!(pqbox::key(vault, "").unwrap()["public"], key["public"]);
    assert_ne!(pqbox::key(vault, "TREZOR").unwrap()["public"], key["public"]);
    let secret = "legal winner thank year wave sausage worth useful legal winner thank yellow";
    let sealed = pqbox::seal(&public, secret).unwrap();
    let b = sealed["box"].as_str().unwrap().to_string();
    assert!(!b.contains("legal") && b.starts_with("uol-pqbox1:"));
    // two seals of one text differ
    assert_ne!(pqbox::seal(&public, secret).unwrap()["box"], sealed["box"]);
    assert_eq!(pqbox::open(vault, "", &b).unwrap()["text"], secret);
    assert!(pqbox::open(not_a_phrase, "", &b).unwrap_err().starts_with("UOL-PQ-001"));
    assert!(pqbox::open(other, "", &b).unwrap_err().contains("another vault"));
    assert!(pqbox::open(vault, "TREZOR", &b).unwrap_err().contains("another vault"));
    // every byte is covered: a change anywhere fails to open
    let raw = unhex(&b[11..]).unwrap().to_vec();
    for at in [0usize, 1, 500, 1088, 1089, 1122, 1130, raw.len() - 1] {
        let mut bent = raw.clone();
        bent[at] ^= 1;
        assert!(pqbox::open(vault, "", &format!("uol-pqbox1:{}", hex(&bent))).is_err(), "byte {}", at);
    }
    assert!(pqbox::seal(&public, "").unwrap_err().starts_with("UOL-PQ-003"));
    assert!(pqbox::seal(&public, &"x".repeat(4097)).unwrap_err().starts_with("UOL-PQ-003"));
    assert!(pqbox::seal(&public[..100], secret).unwrap_err().starts_with("UOL-PQ-002"));
    assert!(pqbox::seal("uol-pqkey1:zz", secret).unwrap_err().starts_with("UOL-PQ-002"));
    let mut bad_ek = unhex(&public[11..]).unwrap().to_vec();
    bad_ek[0] = 0xff;
    bad_ek[1] = 0xff;
    assert!(pqbox::seal(&format!("uol-pqkey1:{}", hex(&bad_ek)), secret).unwrap_err().contains("ML-KEM"));
    assert!(pqbox::open(vault, "", "uol-pqbox1:00").unwrap_err().starts_with("UOL-PQ-004"));
    // a box cut short anywhere is refused, never read past its end
    for len in [1usize, 1089, 1122, 1134, raw.len() - 1] {
        let cut = format!("uol-pqbox1:{}", hex(&raw[..len]));
        assert!(pqbox::open(vault, "", &cut).unwrap_err().starts_with("UOL-PQ-004"), "length {}", len);
    }
}
