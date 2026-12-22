//! Ethereum's consensus light client: a beacon block header is believed because
//! the chain's sync committee signed it, not because a node said so.
//!
//! This follows the light client sync protocol of the consensus specification
//! (Altair, with the Capella, Deneb and Electra changes), function by function:
//! a store starts from a bootstrap whose block root the program trusts, and each
//! update is accepted only if 2/3 of the 512 committee members' BLS signatures
//! (`FastAggregateVerify`, on BLS12-381 with zkcrypto's `bls12_381`) and the
//! Merkle branches into the signed state check out. Nothing here holds a secret.
//!
//! Every object is read in the beacon node REST API's JSON.

use bls12_381::hash_to_curve::{ExpandMsgXmd, HashToCurve};
use bls12_381::{multi_miller_loop, G1Affine, G1Projective, G2Affine, G2Prepared, G2Projective, Gt};
use serde_json::{json, Value as J};
use sha2::{Digest, Sha256};

/// Ethereum's BLS ciphersuite: signatures in G2, proof of possession.
pub const DST: &[u8] = b"BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_POP_";
const DOMAIN_SYNC_COMMITTEE: [u8; 4] = [7, 0, 0, 0];
/// Forks after Fulu are refused until their light client changes are read.
const KNOWN_FORKS: &[&str] = &["genesis", "altair", "bellatrix", "capella", "deneb", "electra", "fulu"];

type B32 = [u8; 32];

fn hex0x(b: &[u8]) -> String {
    format!("0x{}", crate::hex(b))
}

fn err(code: &str, msg: impl Into<String>) -> String {
    format!("{}: {}", code, msg.into())
}

// ---------------------------------------------------------------- BLS

/// A public key: 48 bytes, compressed, on the curve, in the subgroup, not the identity.
pub fn pubkey(bytes: &[u8]) -> Option<G1Affine> {
    let b: [u8; 48] = bytes.try_into().ok()?;
    let p = Option::<G1Affine>::from(G1Affine::from_compressed(&b))?;
    if bool::from(p.is_identity()) {
        return None;
    }
    Some(p)
}

/// A signature: 96 bytes, compressed, on the curve and in the subgroup.
pub fn signature(bytes: &[u8]) -> Option<G2Affine> {
    let b: [u8; 96] = bytes.try_into().ok()?;
    Option::<G2Affine>::from(G2Affine::from_compressed(&b))
}

pub fn hash_to_g2(msg: &[u8]) -> G2Affine {
    hash_to_g2_with(msg, DST)
}

/// Hash to G2 under any domain separation tag (RFC 9380's tests use their own).
pub fn hash_to_g2_with(msg: &[u8], dst: &[u8]) -> G2Affine {
    G2Affine::from(<G2Projective as HashToCurve<ExpandMsgXmd<Sha256>>>::hash_to_curve([msg], dst))
}

/// `FastAggregateVerify`: every key signed the same message. Any malformed key
/// or signature, or no key at all, is a false answer, never a panic.
pub fn fast_aggregate_verify(pubkeys: &[&[u8]], msg: &[u8], sig: &[u8]) -> bool {
    if pubkeys.is_empty() {
        return false;
    }
    let mut agg = G1Projective::identity();
    for pk in pubkeys {
        match pubkey(pk) {
            Some(p) => agg += p,
            None => return false,
        }
    }
    let Some(sig) = signature(sig) else { return false };
    let agg = G1Affine::from(agg);
    let h = G2Prepared::from(hash_to_g2(msg));
    let s = G2Prepared::from(sig);
    multi_miller_loop(&[(&agg, &h), (&-G1Affine::generator(), &s)]).final_exponentiation() == Gt::identity()
}

// ---------------------------------------------------------------- SSZ

fn h2(a: &[u8], b: &[u8]) -> B32 {
    let mut h = Sha256::new();
    h.update(a);
    h.update(b);
    h.finalize().into()
}

/// The root of `chunks`, padded with zero chunks to the next power of two of `limit`.
fn merkleize(mut layer: Vec<B32>, limit: usize) -> B32 {
    let width = limit.max(1).next_power_of_two();
    assert!(layer.len() <= width);
    let mut zero = [0u8; 32];
    let mut size = width;
    while size > 1 {
        if layer.len() % 2 == 1 {
            layer.push(zero);
        }
        layer = layer.chunks(2).map(|p| h2(&p[0], &p[1])).collect();
        zero = h2(&zero, &zero);
        size /= 2;
    }
    layer.first().copied().unwrap_or(zero)
}

fn chunk(bytes: &[u8]) -> B32 {
    let mut c = [0u8; 32];
    c[..bytes.len()].copy_from_slice(bytes);
    c
}

fn bytes_root(bytes: &[u8]) -> B32 {
    if bytes.len() <= 32 {
        return chunk(bytes);
    }
    merkleize(bytes.chunks(32).map(chunk).collect(), (bytes.len() + 31) / 32)
}

fn u64_root(v: u64) -> B32 {
    chunk(&v.to_le_bytes())
}

// ---------------------------------------------------------------- reading JSON

fn hex_of(v: &J, what: &str) -> Result<Vec<u8>, String> {
    let s = v.as_str().ok_or_else(|| err("UOL-LC-001", format!("{} is not a hex string", what)))?;
    let body = s.strip_prefix("0x").unwrap_or(s);
    crate::unhex(body).map(|b| b.to_vec()).map_err(|_| err("UOL-LC-001", format!("{} is not hex", what)))
}

fn fixed<const N: usize>(v: &J, what: &str) -> Result<[u8; N], String> {
    hex_of(v, what)?
        .try_into()
        .map_err(|_| err("UOL-LC-001", format!("{} is not {} bytes", what, N)))
}

fn num(v: &J, what: &str) -> Result<u64, String> {
    match v {
        J::String(s) => s.parse().map_err(|_| err("UOL-LC-001", format!("{} is not a number", what))),
        J::Number(n) => n.as_u64().ok_or_else(|| err("UOL-LC-001", format!("{} is not a number", what))),
        _ => Err(err("UOL-LC-001", format!("{} is missing", what))),
    }
}

fn u256_root(v: &J, what: &str) -> Result<B32, String> {
    let s = v.as_str().ok_or_else(|| err("UOL-LC-001", format!("{} is missing", what)))?;
    // a decimal number below 2^256, little-endian
    let mut out = [0u8; 32];
    for d in s.bytes() {
        if !d.is_ascii_digit() {
            return Err(err("UOL-LC-001", format!("{} is not a number", what)));
        }
        let mut carry = (d - b'0') as u32;
        for byte in out.iter_mut() {
            let x = *byte as u32 * 10 + carry;
            *byte = x as u8;
            carry = x >> 8;
        }
        if carry != 0 {
            return Err(err("UOL-LC-001", format!("{} is too large", what)));
        }
    }
    Ok(out)
}

fn branch(v: &J, what: &str) -> Result<Vec<B32>, String> {
    v.as_array()
        .ok_or_else(|| err("UOL-LC-001", format!("{} is not a list", what)))?
        .iter()
        .map(|x| fixed::<32>(x, what))
        .collect()
}

// ---------------------------------------------------------------- the chain's configuration

#[derive(Clone, Debug)]
pub struct Config {
    pub slots_per_epoch: u64,
    pub epochs_per_period: u64,
    pub committee_size: usize,
    pub genesis_validators_root: B32,
    /// (name, epoch, version), in activation order
    pub forks: Vec<(String, u64, [u8; 4])>,
    /// to tell the current slot from the clock: an update signed later is refused
    pub genesis_time: u64,
    pub seconds_per_slot: u64,
}

impl Config {
    pub fn mainnet() -> Config {
        let forks = [
            ("genesis", 0, 0x00000000u32),
            ("altair", 74240, 0x01000000),
            ("bellatrix", 144896, 0x02000000),
            ("capella", 194048, 0x03000000),
            ("deneb", 269568, 0x04000000),
            ("electra", 364032, 0x05000000),
            ("fulu", 411392, 0x06000000),
        ];
        Config {
            slots_per_epoch: 32,
            epochs_per_period: 256,
            committee_size: 512,
            genesis_validators_root: crate::unhex("4b363db94e286120d76eb905340fdd4e54bfe9f06bf33ff6cf5ad27f511bfe95")
                .unwrap()
                .as_slice()
                .try_into()
                .unwrap(),
            forks: forks.iter().map(|(n, e, v)| (n.to_string(), *e, v.to_be_bytes())).collect(),
            genesis_time: 1606824023,
            seconds_per_slot: 12,
        }
    }

    /// A configuration in JSON: the minimal preset of the specification's tests,
    /// or a test network.
    pub fn from_json(v: &J) -> Result<Config, String> {
        let mut forks = Vec::new();
        for f in v["forks"].as_array().ok_or_else(|| err("UOL-LC-001", "a configuration lists its forks"))? {
            let name = f["name"].as_str().unwrap_or("").to_string();
            if !KNOWN_FORKS.contains(&name.as_str()) {
                return Err(err("UOL-LC-001", format!("fork {:?} is not one this light client knows", name)));
            }
            forks.push((name, num(&f["epoch"], "a fork's epoch")?, fixed::<4>(&f["version"], "a fork version")?));
        }
        Ok(Config {
            slots_per_epoch: num(&v["slots_per_epoch"], "slots_per_epoch")?,
            epochs_per_period: num(&v["epochs_per_sync_committee_period"], "epochs_per_sync_committee_period")?,
            committee_size: num(&v["sync_committee_size"], "sync_committee_size")? as usize,
            genesis_validators_root: fixed::<32>(&v["genesis_validators_root"], "genesis_validators_root")?,
            forks,
            genesis_time: if v.get("genesis_time").is_some() { num(&v["genesis_time"], "genesis_time")? } else { 0 },
            seconds_per_slot: if v.get("seconds_per_slot").is_some() { num(&v["seconds_per_slot"], "seconds_per_slot")?.max(1) } else { 12 },
        })
    }

    fn epoch(&self, slot: u64) -> u64 {
        slot / self.slots_per_epoch
    }

    /// The slot the clock is in, counted from genesis.
    pub fn current_slot(&self, now: u64) -> u64 {
        now.saturating_sub(self.genesis_time) / self.seconds_per_slot
    }

    pub fn slots_per_period(&self) -> u64 {
        self.slots_per_epoch * self.epochs_per_period
    }

    fn period(&self, slot: u64) -> u64 {
        self.epoch(slot) / self.epochs_per_period
    }

    fn fork_epoch(&self, name: &str) -> u64 {
        self.forks.iter().find(|f| f.0 == name).map(|f| f.1).unwrap_or(u64::MAX)
    }

    fn at_least(&self, slot: u64, name: &str) -> bool {
        self.epoch(slot) >= self.fork_epoch(name)
    }

    fn fork_version(&self, epoch: u64) -> [u8; 4] {
        let mut version = self.forks[0].2;
        for (_, e, v) in &self.forks {
            if epoch >= *e {
                version = *v;
            }
        }
        version
    }

    fn update_timeout(&self) -> u64 {
        self.slots_per_epoch * self.epochs_per_period
    }

    // Generalized indices into the beacon state, which Electra changed.
    fn finalized_root_gindex(&self, slot: u64) -> u64 {
        if self.at_least(slot, "electra") { 169 } else { 105 }
    }
    fn current_committee_gindex(&self, slot: u64) -> u64 {
        if self.at_least(slot, "electra") { 86 } else { 54 }
    }
    fn next_committee_gindex(&self, slot: u64) -> u64 {
        if self.at_least(slot, "electra") { 87 } else { 55 }
    }
}

// ---------------------------------------------------------------- the light client's objects

#[derive(Clone, Debug, PartialEq)]
pub struct Header {
    pub slot: u64,
    pub proposer_index: u64,
    pub parent_root: B32,
    pub state_root: B32,
    pub body_root: B32,
    pub execution: Option<J>,
    pub execution_branch: Vec<B32>,
}

impl Header {
    pub fn from_json(v: &J) -> Result<Header, String> {
        let b = &v["beacon"];
        Ok(Header {
            slot: num(&b["slot"], "a header's slot")?,
            proposer_index: num(&b["proposer_index"], "a header's proposer_index")?,
            parent_root: fixed::<32>(&b["parent_root"], "a header's parent_root")?,
            state_root: fixed::<32>(&b["state_root"], "a header's state_root")?,
            body_root: fixed::<32>(&b["body_root"], "a header's body_root")?,
            execution: v.get("execution").cloned(),
            execution_branch: match v.get("execution_branch") {
                Some(x) => branch(x, "an execution branch")?,
                None => Vec::new(),
            },
        })
    }

    /// `hash_tree_root` of the beacon block header: the block root.
    pub fn root(&self) -> B32 {
        merkleize(
            vec![
                u64_root(self.slot),
                u64_root(self.proposer_index),
                self.parent_root,
                self.state_root,
                self.body_root,
            ],
            5,
        )
    }

    fn execution_is_default(&self) -> bool {
        let zero_value = |v: &J| match v {
            J::String(s) => s == "0" || s.strip_prefix("0x").map(|h| h.bytes().all(|c| c == b'0')).unwrap_or(false),
            J::Number(n) => n.as_u64() == Some(0),
            _ => false,
        };
        let exec_zero = match &self.execution {
            None => true,
            Some(J::Object(m)) => m.values().all(zero_value),
            Some(_) => false,
        };
        exec_zero && self.execution_branch.iter().all(|c| *c == [0u8; 32])
    }

    fn is_default(&self) -> bool {
        self.slot == 0
            && self.proposer_index == 0
            && self.parent_root == [0u8; 32]
            && self.state_root == [0u8; 32]
            && self.body_root == [0u8; 32]
            && self.execution_is_default()
    }

    /// `get_lc_execution_root`: the execution payload header's root in the layout
    /// of the header's own fork, or zero before Capella.
    fn execution_root(&self, config: &Config) -> Result<B32, String> {
        if !config.at_least(self.slot, "capella") {
            return Ok([0u8; 32]);
        }
        let e = self.execution.as_ref().ok_or_else(|| err("UOL-LC-002", "a header after Capella carries its execution payload header"))?;
        let mut leaves = vec![
            fixed::<32>(&e["parent_hash"], "parent_hash")?,
            chunk(&fixed::<20>(&e["fee_recipient"], "fee_recipient")?),
            fixed::<32>(&e["state_root"], "state_root")?,
            fixed::<32>(&e["receipts_root"], "receipts_root")?,
            bytes_root(&fixed::<256>(&e["logs_bloom"], "logs_bloom")?),
            fixed::<32>(&e["prev_randao"], "prev_randao")?,
            u64_root(num(&e["block_number"], "block_number")?),
            u64_root(num(&e["gas_limit"], "gas_limit")?),
            u64_root(num(&e["gas_used"], "gas_used")?),
            u64_root(num(&e["timestamp"], "timestamp")?),
        ];
        let extra = hex_of(&e["extra_data"], "extra_data")?;
        if extra.len() > 32 {
            return Err(err("UOL-LC-002", "extra_data is at most 32 bytes"));
        }
        leaves.push(h2(&merkleize(if extra.is_empty() { vec![] } else { vec![chunk(&extra)] }, 1), &u64_root(extra.len() as u64)));
        leaves.push(u256_root(&e["base_fee_per_gas"], "base_fee_per_gas")?);
        leaves.push(fixed::<32>(&e["block_hash"], "block_hash")?);
        leaves.push(fixed::<32>(&e["transactions_root"], "transactions_root")?);
        leaves.push(fixed::<32>(&e["withdrawals_root"], "withdrawals_root")?);
        if config.at_least(self.slot, "deneb") {
            leaves.push(u64_root(num(&e["blob_gas_used"], "blob_gas_used")?));
            leaves.push(u64_root(num(&e["excess_blob_gas"], "excess_blob_gas")?));
        } else {
            for k in ["blob_gas_used", "excess_blob_gas"] {
                if e.get(k).is_some() && num(&e[k], k)? != 0 {
                    return Err(err("UOL-LC-002", format!("a header before Deneb has no {}", k)));
                }
            }
        }
        let n = leaves.len();
        Ok(merkleize(leaves, n))
    }

    /// `is_valid_light_client_header`
    fn check(&self, config: &Config) -> Result<(), String> {
        if !config.at_least(self.slot, "capella") {
            if !self.execution_is_default() {
                return Err(err("UOL-LC-002", "a header before Capella carries no execution payload"));
            }
            return Ok(());
        }
        let leaf = self.execution_root(config)?;
        if !valid_branch(&leaf, &self.execution_branch, 25, &self.body_root) {
            return Err(err("UOL-LC-002", "the execution payload is not in the block body"));
        }
        Ok(())
    }

    /// The header in the beacon API's own JSON, as it was read.
    pub fn to_api(&self) -> J {
        let mut out = json!({"beacon": {
            "slot": self.slot.to_string(),
            "proposer_index": self.proposer_index.to_string(),
            "parent_root": hex0x(&self.parent_root),
            "state_root": hex0x(&self.state_root),
            "body_root": hex0x(&self.body_root),
        }});
        if let Some(e) = &self.execution {
            out["execution"] = e.clone();
            out["execution_branch"] = J::Array(self.execution_branch.iter().map(|c| json!(hex0x(c))).collect());
        }
        out
    }

    pub fn to_json(&self, config: &Config) -> J {
        let mut out = json!({
            "slot": self.slot.to_string(),
            "block_root": hex0x(&self.root()),
            "state_root": hex0x(&self.state_root),
            "proposer_index": self.proposer_index.to_string(),
        });
        if config.at_least(self.slot, "capella") {
            if let Some(e) = &self.execution {
                out["execution"] = json!({
                    "block_number": e["block_number"], "block_hash": e["block_hash"],
                    "state_root": e["state_root"], "timestamp": e["timestamp"],
                });
            }
        }
        out
    }
}

/// `is_valid_normalized_merkle_branch`: a branch for `gindex`, perhaps padded
/// at the front with zero chunks after a fork made the tree deeper.
fn valid_branch(leaf: &B32, branch: &[B32], gindex: u64, root: &B32) -> bool {
    let depth = 63 - gindex.leading_zeros() as usize;
    let index = gindex - (1 << depth);
    if branch.len() < depth {
        return false;
    }
    let extra = branch.len() - depth;
    if branch[..extra].iter().any(|c| *c != [0u8; 32]) {
        return false;
    }
    let mut value = *leaf;
    for (i, sibling) in branch[extra..].iter().enumerate() {
        value = if (index >> i) & 1 == 1 { h2(sibling, &value) } else { h2(&value, sibling) };
    }
    value == *root
}

#[derive(Clone, Debug, PartialEq)]
pub struct Committee {
    pub pubkeys: Vec<[u8; 48]>,
    pub aggregate: [u8; 48],
}

impl Committee {
    fn from_json(v: &J, size: usize) -> Result<Committee, String> {
        let keys = v["pubkeys"].as_array().ok_or_else(|| err("UOL-LC-001", "a sync committee lists its keys"))?;
        if keys.len() != size {
            return Err(err("UOL-LC-001", format!("a sync committee has {} keys", size)));
        }
        Ok(Committee {
            pubkeys: keys.iter().map(|k| fixed::<48>(k, "a committee key")).collect::<Result<_, _>>()?,
            aggregate: fixed::<48>(&v["aggregate_pubkey"], "aggregate_pubkey")?,
        })
    }

    fn to_api(&self) -> J {
        json!({"pubkeys": self.pubkeys.iter().map(|k| hex0x(k)).collect::<Vec<_>>(), "aggregate_pubkey": hex0x(&self.aggregate)})
    }

    fn is_default(&self) -> bool {
        self.aggregate == [0u8; 48] && self.pubkeys.iter().all(|k| *k == [0u8; 48])
    }

    fn root(&self) -> B32 {
        let leaves = self.pubkeys.iter().map(|k| bytes_root(k)).collect::<Vec<_>>();
        let n = leaves.len();
        h2(&merkleize(leaves, n), &bytes_root(&self.aggregate))
    }
}

#[derive(Clone, Debug)]
pub struct Update {
    pub attested: Header,
    pub next_committee: Committee,
    pub next_branch: Vec<B32>,
    pub finalized: Header,
    pub finality_branch: Vec<B32>,
    pub bits: Vec<bool>,
    pub signature: Vec<u8>,
    pub signature_slot: u64,
}

impl Update {
    pub fn from_json(v: &J, config: &Config) -> Result<Update, String> {
        let raw = hex_of(&v["sync_aggregate"]["sync_committee_bits"], "sync_committee_bits")?;
        if raw.len() * 8 != config.committee_size {
            return Err(err("UOL-LC-001", format!("sync_committee_bits is {} bits", config.committee_size)));
        }
        // Finality and optimistic updates leave out the fields they do not carry
        let default_committee = Committee { pubkeys: vec![[0u8; 48]; config.committee_size], aggregate: [0u8; 48] };
        Ok(Update {
            attested: Header::from_json(&v["attested_header"])?,
            next_committee: match v.get("next_sync_committee") {
                Some(c) => Committee::from_json(c, config.committee_size)?,
                None => default_committee,
            },
            next_branch: match v.get("next_sync_committee_branch") {
                Some(b) => branch(b, "next_sync_committee_branch")?,
                None => Vec::new(),
            },
            finalized: match v.get("finalized_header") {
                Some(h) => Header::from_json(h)?,
                None => Header {
                    slot: 0,
                    proposer_index: 0,
                    parent_root: [0u8; 32],
                    state_root: [0u8; 32],
                    body_root: [0u8; 32],
                    execution: None,
                    execution_branch: Vec::new(),
                },
            },
            finality_branch: match v.get("finality_branch") {
                Some(b) => branch(b, "finality_branch")?,
                None => Vec::new(),
            },
            bits: (0..config.committee_size).map(|i| raw[i / 8] >> (i % 8) & 1 == 1).collect(),
            signature: hex_of(&v["sync_aggregate"]["sync_committee_signature"], "sync_committee_signature")?,
            signature_slot: num(&v["signature_slot"], "signature_slot")?,
        })
    }

    fn participants(&self) -> usize {
        self.bits.iter().filter(|b| **b).count()
    }

    fn is_sync_committee_update(&self) -> bool {
        self.next_branch.iter().any(|c| *c != [0u8; 32])
    }

    fn is_finality_update(&self) -> bool {
        self.finality_branch.iter().any(|c| *c != [0u8; 32])
    }
}

/// A committee the store knows, or none for the empty one an update without a
/// sync committee carries.
fn known(c: &Committee) -> Option<Committee> {
    if c.is_default() { None } else { Some(c.clone()) }
}

/// `is_better_update`: which of two updates to keep while waiting for finality.
fn is_better(config: &Config, new: &Update, old: &Update) -> bool {
    let max = new.bits.len();
    let (n, o) = (new.participants(), old.participants());
    let (ns, os) = (n * 3 >= max * 2, o * 3 >= max * 2);
    if ns != os {
        return ns;
    }
    if !ns && n != o {
        return n > o;
    }
    let relevant = |u: &Update| u.is_sync_committee_update() && config.period(u.attested.slot) == config.period(u.signature_slot);
    if relevant(new) != relevant(old) {
        return relevant(new);
    }
    if new.is_finality_update() != old.is_finality_update() {
        return new.is_finality_update();
    }
    if new.is_finality_update() {
        let same = |u: &Update| config.period(u.finalized.slot) == config.period(u.attested.slot);
        if same(new) != same(old) {
            return same(new);
        }
    }
    if n != o {
        return n > o;
    }
    if new.attested.slot != old.attested.slot {
        return new.attested.slot < old.attested.slot;
    }
    new.signature_slot < old.signature_slot
}

// ---------------------------------------------------------------- the store

#[derive(Clone, Debug)]
pub struct Store {
    pub config: Config,
    pub finalized: Header,
    pub current: Committee,
    pub next: Option<Committee>,
    pub best: Option<Update>,
    pub optimistic: Header,
    pub previous_max: usize,
    pub current_max: usize,
}

impl Store {
    /// `initialize_light_client_store`: the bootstrap must be the block the
    /// program trusts, with its current sync committee proven in its state.
    pub fn bootstrap(config: Config, trusted_root: &B32, bootstrap: &J) -> Result<Store, String> {
        let header = Header::from_json(&bootstrap["header"])?;
        header.check(&config)?;
        if header.root() != *trusted_root {
            return Err(err("UOL-LC-003", "the bootstrap is not the block that was trusted"));
        }
        let committee = Committee::from_json(&bootstrap["current_sync_committee"], config.committee_size)?;
        let proof = branch(&bootstrap["current_sync_committee_branch"], "current_sync_committee_branch")?;
        let gindex = config.current_committee_gindex(header.slot);
        if !valid_branch(&committee.root(), &proof, gindex, &header.state_root) {
            return Err(err("UOL-LC-003", "the bootstrap's sync committee is not in its state"));
        }
        Ok(Store {
            config,
            finalized: header.clone(),
            current: committee,
            next: None,
            best: None,
            optimistic: header,
            previous_max: 0,
            current_max: 0,
        })
    }

    fn safety_threshold(&self) -> usize {
        self.previous_max.max(self.current_max) / 2
    }

    /// `validate_light_client_update`
    pub fn validate(&self, u: &Update, current_slot: u64) -> Result<(), String> {
        let c = &self.config;
        if u.participants() < 1 {
            return Err(err("UOL-LC-004", "no member of the sync committee signed the update"));
        }
        u.attested.check(c)?;
        if !(current_slot >= u.signature_slot && u.signature_slot > u.attested.slot && u.attested.slot >= u.finalized.slot) {
            return Err(err("UOL-LC-004", "the update's slots are out of order, or in the future"));
        }
        let store_period = c.period(self.finalized.slot);
        let signature_period = c.period(u.signature_slot);
        if self.next.is_some() {
            if signature_period != store_period && signature_period != store_period + 1 {
                return Err(err("UOL-LC-004", "the update was signed in a period the store has no committee for"));
            }
        } else if signature_period != store_period {
            return Err(err("UOL-LC-004", "the update was signed in a period the store has no committee for"));
        }
        let attested_period = c.period(u.attested.slot);
        let has_next = self.next.is_none() && u.is_sync_committee_update() && attested_period == store_period;
        if !(u.attested.slot > self.finalized.slot || has_next) {
            return Err(err("UOL-LC-007", "the update tells the store nothing new"));
        }
        if !u.is_finality_update() {
            if !u.finalized.is_default() {
                return Err(err("UOL-LC-005", "a finalized header came without its proof"));
            }
        } else {
            let finalized_root = if u.finalized.slot == 0 {
                if !u.finalized.is_default() {
                    return Err(err("UOL-LC-005", "a finalized header at slot 0 is the empty header"));
                }
                [0u8; 32]
            } else {
                u.finalized.check(c)?;
                u.finalized.root()
            };
            if !valid_branch(&finalized_root, &u.finality_branch, c.finalized_root_gindex(u.attested.slot), &u.attested.state_root) {
                return Err(err("UOL-LC-005", "the finalized header is not the one in the attested state"));
            }
        }
        if !u.is_sync_committee_update() {
            if !u.next_committee.is_default() {
                return Err(err("UOL-LC-005", "a next sync committee came without its proof"));
            }
        } else {
            if attested_period == store_period {
                if let Some(next) = &self.next {
                    if *next != u.next_committee {
                        return Err(err("UOL-LC-005", "the update's next sync committee is not the one the store knows"));
                    }
                }
            }
            if !valid_branch(&u.next_committee.root(), &u.next_branch, c.next_committee_gindex(u.attested.slot), &u.attested.state_root) {
                return Err(err("UOL-LC-005", "the next sync committee is not the one in the attested state"));
            }
        }
        let committee = if signature_period == store_period { &self.current } else { self.next.as_ref().unwrap() };
        let keys: Vec<&[u8]> = committee.pubkeys.iter().zip(&u.bits).filter(|(_, b)| **b).map(|(k, _)| &k[..]).collect();
        let version = c.fork_version(c.epoch(u.signature_slot.max(1) - 1));
        let fork_data_root = h2(&chunk(&version), &c.genesis_validators_root);
        let mut domain = [0u8; 32];
        domain[..4].copy_from_slice(&DOMAIN_SYNC_COMMITTEE);
        domain[4..].copy_from_slice(&fork_data_root[..28]);
        let signing_root = h2(&u.attested.root(), &domain);
        if !fast_aggregate_verify(&keys, &signing_root, &u.signature) {
            return Err(err("UOL-LC-006", "the sync committee's signature does not verify"));
        }
        Ok(())
    }

    /// `apply_light_client_update`
    fn apply(&mut self, u: &Update) {
        let c = &self.config;
        let store_period = c.period(self.finalized.slot);
        let finalized_period = c.period(u.finalized.slot);
        if self.next.is_none() {
            if finalized_period != store_period {
                return;
            }
            self.next = known(&u.next_committee);
        } else if finalized_period == store_period + 1 {
            self.current = self.next.take().unwrap();
            self.next = known(&u.next_committee);
            self.previous_max = self.current_max;
            self.current_max = 0;
        }
        if u.finalized.slot > self.finalized.slot {
            self.finalized = u.finalized.clone();
            if self.finalized.slot > self.optimistic.slot {
                self.optimistic = self.finalized.clone();
            }
        }
    }

    /// `process_light_client_update`
    pub fn process(&mut self, u: Update, current_slot: u64) -> Result<(), String> {
        self.validate(&u, current_slot)?;
        let c = self.config.clone();
        let participants = u.participants();
        if self.best.as_ref().map(|b| is_better(&c, &u, b)).unwrap_or(true) {
            self.best = Some(u.clone());
        }
        self.current_max = self.current_max.max(participants);
        if participants > self.safety_threshold() && u.attested.slot > self.optimistic.slot {
            self.optimistic = u.attested.clone();
        }
        let finalized_next = self.next.is_none()
            && u.is_sync_committee_update()
            && u.is_finality_update()
            && c.period(u.finalized.slot) == c.period(u.attested.slot);
        if participants * 3 >= u.bits.len() * 2 && (u.finalized.slot > self.finalized.slot || finalized_next) {
            self.apply(&u);
            self.best = None;
        }
        Ok(())
    }

    /// `process_light_client_store_force_update`: after a whole period without a
    /// finalized update, the best update seen is taken.
    pub fn force(&mut self, current_slot: u64) {
        if current_slot > self.finalized.slot + self.config.update_timeout() {
            if let Some(mut best) = self.best.take() {
                if best.finalized.slot <= self.finalized.slot {
                    best.finalized = best.attested.clone();
                }
                self.apply(&best);
            }
        }
    }

    /// What a later run needs to carry on from here: the finalized and
    /// optimistic headers, the committees and the participation counts. It is
    /// the state this run verified, kept for the next one.
    pub fn to_saved(&self) -> J {
        json!({
            "version": 1,
            "genesis_validators_root": hex0x(&self.config.genesis_validators_root),
            "finalized": self.finalized.to_api(),
            "optimistic": self.optimistic.to_api(),
            "current_sync_committee": self.current.to_api(),
            "next_sync_committee": self.next.as_ref().map(|c| c.to_api()),
            "previous_max_active_participants": self.previous_max,
            "current_max_active_participants": self.current_max,
        })
    }

    /// A store saved by an earlier run, for the same chain. Its headers are
    /// checked again; it is trusted as this machine's own record.
    pub fn from_saved(config: Config, saved: &J) -> Result<Store, String> {
        if saved["version"] != json!(1) {
            return Err(err("UOL-LC-010", "a saved light client state of another version"));
        }
        if fixed::<32>(&saved["genesis_validators_root"], "genesis_validators_root")? != config.genesis_validators_root {
            return Err(err("UOL-LC-010", "the saved light client state is for another chain"));
        }
        let finalized = Header::from_json(&saved["finalized"])?;
        let optimistic = Header::from_json(&saved["optimistic"])?;
        finalized.check(&config)?;
        optimistic.check(&config)?;
        let current = Committee::from_json(&saved["current_sync_committee"], config.committee_size)?;
        let next = match &saved["next_sync_committee"] {
            J::Null => None,
            c => Some(Committee::from_json(c, config.committee_size)?),
        };
        let count = |k: &str| saved[k].as_u64().map(|v| v as usize).ok_or_else(|| err("UOL-LC-010", format!("{} is missing", k)));
        Ok(Store {
            previous_max: count("previous_max_active_participants")?,
            current_max: count("current_max_active_participants")?,
            config,
            finalized,
            current,
            next,
            best: None,
            optimistic,
        })
    }

    pub fn summary(&self) -> J {
        json!({
            "finalized": self.finalized.to_json(&self.config),
            "optimistic": self.optimistic.to_json(&self.config),
            "period": self.config.period(self.finalized.slot).to_string(),
            "next_committee_known": self.next.is_some(),
        })
    }

    pub fn execution_root_of(&self, h: &Header) -> Result<B32, String> {
        h.execution_root(&self.config)
    }
}

/// A light client run from a node's answers: the bootstrap for the trusted root,
/// then each update in turn, then the latest finality update. An update that
/// tells the store nothing new is passed over; any other fault refuses the run.
pub fn run(config: Config, trusted_root: &B32, data: &J, current_slot: u64) -> Result<J, String> {
    run_from(config, trusted_root, data, current_slot, None).map(|(out, _)| out)
}

/// `run`, from a store saved by an earlier run when there is one, giving the
/// summary and the store to save for the next.
pub fn run_from(config: Config, trusted_root: &B32, data: &J, current_slot: u64, saved: Option<&J>) -> Result<(J, J), String> {
    let resumed = saved.is_some();
    let mut store = match saved {
        Some(s) => Store::from_saved(config, s)?,
        None => Store::bootstrap(config, trusted_root, &data["bootstrap"])?,
    };
    let mut taken = 0;
    let mut updates: Vec<&J> = data["updates"].as_array().map(|a| a.iter().collect()).unwrap_or_default();
    if !data["finality_update"].is_null() {
        updates.push(&data["finality_update"]);
    }
    for raw in updates {
        let u = Update::from_json(raw, &store.config)?;
        match store.process(u, current_slot) {
            Ok(()) => taken += 1,
            Err(e) if e.starts_with("UOL-LC-007") => {}
            Err(e) => return Err(e),
        }
    }
    let mut out = store.summary();
    out["updates"] = json!(taken);
    out["resumed"] = json!(resumed);
    out["verified"] = json!(["bootstrap", "sync_committee_branch", "sync_committee_signature", "finality_branch", "execution_branch"]);
    Ok((out, store.to_saved()))
}
