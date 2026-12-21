#!/usr/bin/env python3
"""Turn the consensus-spec-tests light client sync cases into JSON for UOL's tests.

The Ethereum consensus specification's tests (CC0) ship each light client update
as snappy-compressed SSZ. UOL's light client reads the beacon node REST API's
JSON, so this writes each case in that JSON, once, from an unpacked copy of a
release's minimal.tar.gz:

    curl -sSL https://github.com/ethereum/consensus-specs/releases/download/v1.6.0/minimal.tar.gz \\
      | tar -xz -C /tmp/cst --wildcards '*/light_client/*'
    python3 tools/lc_vectors.py /tmp/cst/tests/minimal tests/vectors/light-client

Nothing here is used at run time; the JSON files are what the tests read.
"""

from __future__ import annotations

import hashlib
import json
import os
import sys

import yaml

SYNC_COMMITTEE_SIZE = 32  # the minimal preset
FORKS = ("altair", "bellatrix", "capella", "deneb", "electra", "fulu")


def unsnappy(data: bytes) -> bytes:
    """Snappy's raw block format: a length, then literals and back-references."""
    pos, length, shift = 0, 0, 0
    while True:
        b = data[pos]
        pos += 1
        length |= (b & 0x7F) << shift
        shift += 7
        if b < 0x80:
            break
    out = bytearray()
    while pos < len(data):
        tag = data[pos]
        pos += 1
        kind = tag & 3
        if kind == 0:
            n = tag >> 2
            if n >= 60:
                extra = n - 59
                n = int.from_bytes(data[pos:pos + extra], "little")
                pos += extra
            n += 1
            out += data[pos:pos + n]
            pos += n
            continue
        if kind == 1:
            n = ((tag >> 2) & 7) + 4
            off = ((tag >> 5) << 8) | data[pos]
            pos += 1
        elif kind == 2:
            n = (tag >> 2) + 1
            off = int.from_bytes(data[pos:pos + 2], "little")
            pos += 2
        else:
            n = (tag >> 2) + 1
            off = int.from_bytes(data[pos:pos + 4], "little")
            pos += 4
        for _ in range(n):
            out.append(out[-off])
    assert len(out) == length, (len(out), length)
    return bytes(out)


def hx(b: bytes) -> str:
    return "0x" + b.hex()


def u64(b: bytes) -> str:
    return str(int.from_bytes(b, "little"))


def beacon(b: bytes) -> dict:
    assert len(b) == 112
    return {"slot": u64(b[0:8]), "proposer_index": u64(b[8:16]), "parent_root": hx(b[16:48]),
            "state_root": hx(b[48:80]), "body_root": hx(b[80:112])}


def execution(b: bytes, deneb: bool) -> dict:
    out = {"parent_hash": hx(b[0:32]), "fee_recipient": hx(b[32:52]), "state_root": hx(b[52:84]),
           "receipts_root": hx(b[84:116]), "logs_bloom": hx(b[116:372]), "prev_randao": hx(b[372:404]),
           "block_number": u64(b[404:412]), "gas_limit": u64(b[412:420]), "gas_used": u64(b[420:428]),
           "timestamp": u64(b[428:436])}
    extra_at = int.from_bytes(b[436:440], "little")
    out["base_fee_per_gas"] = str(int.from_bytes(b[440:472], "little"))
    out["block_hash"] = hx(b[472:504])
    out["transactions_root"] = hx(b[504:536])
    out["withdrawals_root"] = hx(b[536:568])
    fixed = 568
    if deneb:
        out["blob_gas_used"] = u64(b[568:576])
        out["excess_blob_gas"] = u64(b[576:584])
        fixed = 584
    assert extra_at == fixed, (extra_at, fixed)
    out["extra_data"] = hx(b[fixed:])
    return out


def chunks(b: bytes) -> list:
    return [hx(b[i:i + 32]) for i in range(0, len(b), 32)]


def header(b: bytes, fork: str) -> dict:
    if fork in ("altair", "bellatrix"):
        return {"beacon": beacon(b)}
    exec_at = int.from_bytes(b[112:116], "little")
    assert exec_at == 244
    return {"beacon": beacon(b[0:112]), "execution": execution(b[244:], fork != "capella"),
            "execution_branch": chunks(b[116:244])}


def committee(b: bytes) -> dict:
    n = SYNC_COMMITTEE_SIZE * 48
    return {"pubkeys": [hx(b[i:i + 48]) for i in range(0, n, 48)], "aggregate_pubkey": hx(b[n:n + 48])}


def depths(fork: str) -> tuple:
    """(current or next sync committee branch, finality branch) lengths."""
    return (6, 7) if fork in ("electra", "fulu") else (5, 6)


def split_header(b: bytes, at: int, fork: str):
    """A header inside a container: fixed when there is no execution, else by offset."""
    return b[at:at + 4]


def bootstrap(b: bytes, fork: str) -> dict:
    sc_depth, _ = depths(fork)
    cs_len = SYNC_COMMITTEE_SIZE * 48 + 48
    if fork in ("altair", "bellatrix"):
        h, rest = b[:112], b[112:]
    else:
        off = int.from_bytes(b[0:4], "little")
        h, rest = b[off:], b[4:off]
    return {"header": header(h, fork), "current_sync_committee": committee(rest[:cs_len]),
            "current_sync_committee_branch": chunks(rest[cs_len:cs_len + 32 * sc_depth])}


def update(b: bytes, fork: str) -> dict:
    sc_depth, fin_depth = depths(fork)
    cs_len = SYNC_COMMITTEE_SIZE * 48 + 48
    pre = fork in ("altair", "bellatrix")
    pos = 0
    if pre:
        attested = b[0:112]
        pos = 112
    else:
        att_off = int.from_bytes(b[0:4], "little")
        pos = 4
    nsc = b[pos:pos + cs_len]
    pos += cs_len
    nsc_branch = b[pos:pos + 32 * sc_depth]
    pos += 32 * sc_depth
    if pre:
        finalized = b[pos:pos + 112]
        pos += 112
    else:
        fin_off = int.from_bytes(b[pos:pos + 4], "little")
        pos += 4
    fin_branch = b[pos:pos + 32 * fin_depth]
    pos += 32 * fin_depth
    bits = b[pos:pos + SYNC_COMMITTEE_SIZE // 8]
    pos += SYNC_COMMITTEE_SIZE // 8
    sig = b[pos:pos + 96]
    pos += 96
    signature_slot = u64(b[pos:pos + 8])
    pos += 8
    if not pre:
        assert att_off == pos, (att_off, pos)
        attested, finalized = b[att_off:fin_off], b[fin_off:]
    else:
        assert pos == len(b)
    return {"attested_header": header(attested, fork), "next_sync_committee": committee(nsc),
            "next_sync_committee_branch": chunks(nsc_branch), "finalized_header": header(finalized, fork),
            "finality_branch": chunks(fin_branch),
            "sync_aggregate": {"sync_committee_bits": hx(bits), "sync_committee_signature": hx(sig)},
            "signature_slot": signature_slot}


def fork_digests(config: dict, gvr: bytes) -> dict:
    """Pre-Fulu fork digests, from each fork's version; anything else is Fulu's."""
    out = {}
    for name in ("GENESIS",) + tuple(f.upper() for f in FORKS):
        version = config.get(name + "_FORK_VERSION")
        if version is None:
            continue
        v = bytes.fromhex(str(version)[2:]) if isinstance(version, str) else version.to_bytes(4, "big")
        root = hashlib.sha256(v.ljust(32, b"\0") + gvr).digest()
        out[hx(root[:4])] = name.lower()
    return out


def config_of(config: dict) -> dict:
    keep = {"SLOTS_PER_EPOCH": 8, "EPOCHS_PER_SYNC_COMMITTEE_PERIOD": 8}
    forks = []
    for name in ("GENESIS",) + tuple(f.upper() for f in FORKS):
        version = config.get(name + "_FORK_VERSION")
        epoch = 0 if name == "GENESIS" else config.get(name + "_FORK_EPOCH")
        if version is None or epoch is None:
            continue
        v = "0x%08x" % version if isinstance(version, int) else str(version)
        forks.append({"name": name.lower(), "epoch": str(epoch), "version": v})
    return {"slots_per_epoch": keep["SLOTS_PER_EPOCH"],
            "epochs_per_sync_committee_period": keep["EPOCHS_PER_SYNC_COMMITTEE_PERIOD"],
            "sync_committee_size": SYNC_COMMITTEE_SIZE, "forks": forks}


def case(path: str, test_fork: str) -> dict:
    meta = yaml.safe_load(open(os.path.join(path, "meta.yaml")))
    config = yaml.safe_load(open(os.path.join(path, "config.yaml")))
    steps = yaml.safe_load(open(os.path.join(path, "steps.yaml")))
    gvr = bytes.fromhex(meta["genesis_validators_root"][2:])
    digests = fork_digests(config, gvr)

    def fork_of(digest: str) -> str:
        return digests.get(digest, "fulu")

    raw = unsnappy(open(os.path.join(path, "bootstrap.ssz_snappy"), "rb").read())
    out = {"source": "consensus-spec-tests v1.6.0, minimal, %s/light_client/sync/pyspec_tests/%s"
                     % (test_fork, os.path.basename(path)),
           "genesis_validators_root": meta["genesis_validators_root"], "trusted_block_root": meta["trusted_block_root"],
           "config": config_of(config), "bootstrap": bootstrap(raw, fork_of(meta["bootstrap_fork_digest"])),
           "steps": []}
    for step in steps:
        (kind, body), = step.items()
        item = {"kind": kind, "checks": body.get("checks", {})}
        if kind == "process_update":
            name = body["update"].strip()
            raw = unsnappy(open(os.path.join(path, name + ".ssz_snappy"), "rb").read())
            item["update"] = update(raw, fork_of(body["update_fork_digest"]))
        if "current_slot" in body:
            item["current_slot"] = str(body["current_slot"])
        out["steps"].append(item)
    return out


def main(src: str, dst: str) -> None:
    os.makedirs(dst, exist_ok=True)
    count = 0
    for fork in FORKS:
        base = os.path.join(src, fork, "light_client", "sync", "pyspec_tests")
        if not os.path.isdir(base):
            continue
        for name in sorted(os.listdir(base)):
            data = case(os.path.join(base, name), fork)
            with open(os.path.join(dst, "%s-%s.json" % (fork, name)), "w") as f:
                json.dump(data, f, indent=1)
                f.write("\n")
            count += 1
    print("wrote %d cases to %s" % (count, dst))


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
