//! Ethereum's light client against the specification's own tests: the BLS
//! ciphersuite's (ethereum/bls12-381-tests) and the consensus specification's
//! light client sync cases, for every fork from Altair to Fulu.

use serde_json::Value as J;
use uol_signer::beacon::{self, Config, Store, Update};

fn vectors(path: &str) -> J {
    let full = format!("{}/../../tests/vectors/{}", env!("CARGO_MANIFEST_DIR"), path);
    serde_json::from_str(&std::fs::read_to_string(&full).unwrap()).unwrap()
}

fn bytes(v: &J) -> Vec<u8> {
    let s = v.as_str().unwrap();
    uol_signer::unhex(s.strip_prefix("0x").unwrap_or(s)).map(|b| b.to_vec()).unwrap_or_default()
}

#[test]
fn bls_fast_aggregate_verify_and_verify_agree_with_ethereum_tests() {
    let v = vectors("bls/bls12-381-tests.json");
    let mut n = 0;
    for (name, case) in v["fast_aggregate_verify"].as_object().unwrap() {
        let keys: Vec<Vec<u8>> = case["input"]["pubkeys"].as_array().unwrap().iter().map(bytes).collect();
        let refs: Vec<&[u8]> = keys.iter().map(|k| &k[..]).collect();
        let got = beacon::fast_aggregate_verify(&refs, &bytes(&case["input"]["message"]), &bytes(&case["input"]["signature"]));
        assert_eq!(J::Bool(got), case["output"], "{}", name);
        n += 1;
    }
    for (name, case) in v["verify"].as_object().unwrap() {
        let key = bytes(&case["input"]["pubkey"]);
        let got = beacon::fast_aggregate_verify(&[&key[..]], &bytes(&case["input"]["message"]), &bytes(&case["input"]["signature"]));
        assert_eq!(J::Bool(got), case["output"], "{}", name);
        n += 1;
    }
    assert_eq!(n, 41);
}

#[test]
fn bls_hash_to_g2_and_deserialization_agree_with_ethereum_tests() {
    let v = vectors("bls/bls12-381-tests.json");
    for (name, case) in v["hash_to_G2"].as_object().unwrap() {
        // these cases are RFC 9380's suite BLS12381G2_XMD:SHA-256_SSWU_RO_, with its test tag
        let dst = b"QUUX-V01-CS02-with-BLS12381G2_XMD:SHA-256_SSWU_RO_";
        let p = beacon::hash_to_g2_with(case["input"]["msg"].as_str().unwrap().as_bytes(), dst).to_uncompressed();
        let coord = |s: &J| -> Vec<u8> {
            let parts: Vec<&str> = s.as_str().unwrap().split(',').collect();
            // zkcrypto writes c1 before c0
            [parts[1], parts[0]].iter().flat_map(|h| uol_signer::unhex(&h[2..]).unwrap().to_vec()).collect()
        };
        let mut want = coord(&case["output"]["x"]);
        want.extend(coord(&case["output"]["y"]));
        assert_eq!(p.to_vec(), want, "{}", name);
    }
    for (name, case) in v["deserialization_G1"].as_object().unwrap() {
        let b = bytes(&case["input"]["pubkey"]);
        let ok = <[u8; 48]>::try_from(&b[..]).ok().map(|a| bool::from(bls12_381::G1Affine::from_compressed(&a).is_some())).unwrap_or(false);
        assert_eq!(J::Bool(ok), case["output"], "{}", name);
        // a key is never the point at infinity, which deserializes
        if name.contains("infinity") {
            assert!(beacon::pubkey(&b).is_none(), "{}", name);
        }
    }
    for (name, case) in v["deserialization_G2"].as_object().unwrap() {
        let b = bytes(&case["input"]["signature"]);
        assert_eq!(J::Bool(beacon::signature(&b).is_some()), case["output"], "{}", name);
    }
}

fn check(store: &Store, checks: &J, what: &str) {
    for (key, header) in [("finalized_header", &store.finalized), ("optimistic_header", &store.optimistic)] {
        let want = &checks[key];
        if want.is_null() {
            continue;
        }
        assert_eq!(want["slot"].as_u64().unwrap(), header.slot, "{} {} slot", what, key);
        assert_eq!(bytes(&want["beacon_root"]), header.root().to_vec(), "{} {} root", what, key);
        if !want["execution_root"].is_null() {
            assert_eq!(bytes(&want["execution_root"]), store.execution_root_of(header).unwrap().to_vec(), "{} {} execution", what, key);
        }
    }
}

fn store_of(case: &J) -> Store {
    let mut cfg = case["config"].clone();
    cfg["genesis_validators_root"] = case["genesis_validators_root"].clone();
    let config = Config::from_json(&cfg).unwrap();
    let root: [u8; 32] = bytes(&case["trusted_block_root"]).try_into().unwrap();
    Store::bootstrap(config, &root, &case["bootstrap"]).unwrap()
}

#[test]
fn the_consensus_specs_light_client_sync_cases_from_altair_to_fulu() {
    let dir = format!("{}/../../tests/vectors/light-client", env!("CARGO_MANIFEST_DIR"));
    let mut names: Vec<_> = std::fs::read_dir(&dir).unwrap().map(|e| e.unwrap().file_name().into_string().unwrap()).collect();
    names.retain(|n| n.ends_with(".json"));
    names.sort();
    assert_eq!(names.len(), 39);
    let mut updates = 0;
    for name in names {
        let case = vectors(&format!("light-client/{}", name));
        let mut store = store_of(&case);
        for (i, step) in case["steps"].as_array().unwrap().iter().enumerate() {
            let what = format!("{} step {}", name, i);
            let slot = step["current_slot"].as_str().map(|s| s.parse::<u64>().unwrap());
            match step["kind"].as_str().unwrap() {
                "process_update" => {
                    let u = Update::from_json(&step["update"], &store.config).unwrap();
                    store.process(u, slot.unwrap()).unwrap_or_else(|e| panic!("{}: {}", what, e));
                    updates += 1;
                }
                "force_update" => store.force(slot.unwrap()),
                "upgrade_store" => {}
                other => panic!("{}: unknown step {}", what, other),
            }
            check(&store, &step["checks"], &what);
        }
    }
    assert_eq!(updates, 129);
}

#[test]
fn a_light_client_refuses_a_wrong_bootstrap_or_a_forged_update() {
    let case = vectors("light-client/electra-light_client_sync.json");
    let mut cfg = case["config"].clone();
    cfg["genesis_validators_root"] = case["genesis_validators_root"].clone();
    let config = Config::from_json(&cfg).unwrap();
    // another trusted root
    let mut root: [u8; 32] = bytes(&case["trusted_block_root"]).try_into().unwrap();
    root[0] ^= 1;
    assert!(Store::bootstrap(config.clone(), &root, &case["bootstrap"]).unwrap_err().starts_with("UOL-LC-003"));
    // a committee that is not the one in the state
    let mut boot = case["bootstrap"].clone();
    boot["current_sync_committee"]["pubkeys"][0] = boot["current_sync_committee"]["pubkeys"][1].clone();
    let root: [u8; 32] = bytes(&case["trusted_block_root"]).try_into().unwrap();
    assert!(Store::bootstrap(config.clone(), &root, &boot).unwrap_err().starts_with("UOL-LC-003"));

    let store = store_of(&case);
    let step = &case["steps"][0];
    let slot: u64 = step["current_slot"].as_str().unwrap().parse().unwrap();
    let good = step["update"].clone();
    assert!(store.validate(&Update::from_json(&good, &store.config).unwrap(), slot).is_ok());
    let refuse = |u: &J, code: &str| {
        let e = store.validate(&Update::from_json(u, &store.config).unwrap(), slot).unwrap_err();
        assert!(e.starts_with(code), "{} wanted, got {}", code, e);
    };
    // the attested header's state root changed: the finality proof no longer holds
    let mut u = good.clone();
    let mut state = bytes(&u["attested_header"]["beacon"]["state_root"]);
    state[31] ^= 1;
    u["attested_header"]["beacon"]["state_root"] = J::String(format!("0x{}", uol_signer::hex(&state)));
    refuse(&u, "UOL-LC-005");
    // the attested header's slot changed: the body proof holds, the signature does not
    let mut u = good.clone();
    let mut proposer: u64 = u["attested_header"]["beacon"]["proposer_index"].as_str().unwrap().parse().unwrap();
    proposer += 1;
    u["attested_header"]["beacon"]["proposer_index"] = J::String(proposer.to_string());
    refuse(&u, "UOL-LC-006");
    // one participant fewer than signed
    let mut u = good.clone();
    let mut bits = bytes(&u["sync_aggregate"]["sync_committee_bits"]);
    let first = bits.iter().position(|b| *b != 0).unwrap();
    bits[first] &= bits[first] - 1;
    u["sync_aggregate"]["sync_committee_bits"] = J::String(format!("0x{}", uol_signer::hex(&bits)));
    refuse(&u, "UOL-LC-006");
    // nobody signed
    let mut u = good.clone();
    u["sync_aggregate"]["sync_committee_bits"] = J::String(format!("0x{}", "00".repeat(4)));
    refuse(&u, "UOL-LC-004");
    // signed in the future
    let mut u = good.clone();
    u["signature_slot"] = J::String((slot + 1).to_string());
    refuse(&u, "UOL-LC-004");
    // an execution payload that is not the block's
    let mut u = good.clone();
    u["attested_header"]["execution"]["block_number"] = J::String("999999".into());
    refuse(&u, "UOL-LC-002");
}
