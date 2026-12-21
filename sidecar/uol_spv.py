"""SPV for Bitcoin: a transaction's inclusion proven, not taken on the node's word.

`inclusion` asks the node for two things and believes neither:

1. `gettxoutproof`: a merkle block (BIP-37), the block's 80-byte header and a
   partial merkle tree. The tree is walked here, the root it gives is compared
   with the header's merkle root, and the transaction must be one of the leaves
   the tree marks as matched.
2. The headers from that block to the tip. Each header's proof of work is
   checked against its own `bits`, `bits` must not ask for less work than the
   network allows, and each header must name the previous one. The
   confirmations are the headers that pass, not a number the node reports.

What a node can still do is withhold: it cannot make a transaction that is not
in a block look included, nor invent confirmations without doing the work.
"""

from __future__ import annotations

import hashlib

import uol_rpc

#: the easiest target each network allows (powLimit), as compact bits
POW_LIMIT_BITS = {"mainnet": 0x1D00FFFF, "testnet": 0x1D00FFFF, "regtest": 0x207FFFFF, "signet": 0x1E0377AE}


class SPVError(ValueError):
    pass


def _err(code: str, message: str) -> SPVError:
    return SPVError("%s: %s" % (code, message))


def dsha(b: bytes) -> bytes:
    return hashlib.sha256(hashlib.sha256(b).digest()).digest()


def target_of(bits: int) -> int:
    exponent, mantissa = bits >> 24, bits & 0x7FFFFF
    if bits & 0x800000:
        raise _err("UOL-SPV-002", "a negative target in bits %08x" % bits)
    return mantissa << (8 * (exponent - 3)) if exponent >= 3 else mantissa >> (8 * (3 - exponent))


def parse_header(h: bytes) -> dict:
    if len(h) != 80:
        raise _err("UOL-SPV-001", "a block header is 80 bytes, not %d" % len(h))
    return {
        "version": int.from_bytes(h[0:4], "little"),
        "prev": h[4:36][::-1].hex(),
        "merkle_root": h[36:68],
        "time": int.from_bytes(h[68:72], "little"),
        "bits": int.from_bytes(h[72:76], "little"),
        "hash": dsha(h)[::-1].hex(),
    }


def check_work(header: bytes, network: str) -> dict:
    """The header's own proof of work, and a target no easier than the network's."""
    hd = parse_header(header)
    limit = target_of(POW_LIMIT_BITS.get(network, POW_LIMIT_BITS["mainnet"]))
    target = target_of(hd["bits"])
    if target <= 0 or target > limit:
        raise _err("UOL-SPV-002", "block %s claims a target easier than %s allows" % (hd["hash"], network))
    if int.from_bytes(dsha(header), "little") > target:
        raise _err("UOL-SPV-002", "block %s does not meet its own proof of work" % hd["hash"])
    return hd


def parse_merkle_block(raw: bytes) -> dict:
    """BIP-37 merkle block: header, transaction count, hashes, flag bits."""
    if len(raw) < 84:
        raise _err("UOL-SPV-001", "a merkle block is at least 84 bytes")
    header = raw[:80]
    total = int.from_bytes(raw[80:84], "little")
    pos = 84

    def varint():
        nonlocal pos
        if pos >= len(raw):
            raise _err("UOL-SPV-001", "the merkle block ends early")
        first = raw[pos]
        pos += 1
        if first < 0xFD:
            return first
        size = {0xFD: 2, 0xFE: 4, 0xFF: 8}[first]
        if pos + size > len(raw):
            raise _err("UOL-SPV-001", "the merkle block ends early")
        v = int.from_bytes(raw[pos:pos + size], "little")
        pos += size
        return v

    n_hashes = varint()
    if pos + 32 * n_hashes > len(raw):
        raise _err("UOL-SPV-001", "the merkle block ends early")
    hashes = [raw[pos + 32 * i:pos + 32 * (i + 1)] for i in range(n_hashes)]
    pos += 32 * n_hashes
    n_flag_bytes = varint()
    flags = raw[pos:pos + n_flag_bytes]
    if len(flags) != n_flag_bytes or pos + n_flag_bytes != len(raw):
        raise _err("UOL-SPV-001", "the merkle block's flag bytes do not match its length")
    bits = [(flags[i // 8] >> (i % 8)) & 1 for i in range(8 * n_flag_bytes)]
    return {"header": header, "total": total, "hashes": hashes, "bits": bits}


def merkle_matches(mb: dict):
    """Walk the partial merkle tree: (root, matched txids in internal order)."""
    total, hashes, bits = mb["total"], mb["hashes"], mb["bits"]
    if total == 0 or total > 1_000_000 or len(hashes) > total:
        raise _err("UOL-SPV-003", "a merkle block for %d transactions with %d hashes" % (total, len(hashes)))

    def width(h):
        return (total + (1 << h) - 1) >> h

    height = 0
    while width(height) > 1:
        height += 1
    state = {"bit": 0, "hash": 0}
    matched = []

    def walk(h, p):
        if state["bit"] >= len(bits):
            raise _err("UOL-SPV-003", "the merkle tree runs out of flag bits")
        flag = bits[state["bit"]]
        state["bit"] += 1
        if h == 0 or not flag:
            if state["hash"] >= len(hashes):
                raise _err("UOL-SPV-003", "the merkle tree runs out of hashes")
            node = hashes[state["hash"]]
            state["hash"] += 1
            if h == 0 and flag:
                matched.append(node)
            return node
        left = walk(h - 1, p * 2)
        if p * 2 + 1 < width(h - 1):
            right = walk(h - 1, p * 2 + 1)
            if right == left:
                # CVE-2012-2459: a duplicated subtree would let two trees share a root
                raise _err("UOL-SPV-003", "the merkle tree repeats a subtree")
        else:
            right = left
        return dsha(left + right)

    root = walk(height, 0)
    if state["hash"] != len(hashes):
        raise _err("UOL-SPV-003", "the merkle block carries hashes the tree does not use")
    if (state["bit"] + 7) // 8 != (len(bits) + 7) // 8:
        raise _err("UOL-SPV-003", "the merkle block carries flag bytes the tree does not use")
    return root, matched


def verify_merkle_block(raw: bytes, txid: str, network: str) -> dict:
    mb = parse_merkle_block(raw)
    header = check_work(mb["header"], network)
    root, matched = merkle_matches(mb)
    if root != header["merkle_root"]:
        raise _err("UOL-SPV-003", "the merkle tree's root is not the one in block %s" % header["hash"])
    want = bytes.fromhex(txid)[::-1]
    if want not in matched:
        raise _err("UOL-SPV-004", "transaction %s is not among the leaves the proof marks" % txid)
    return header


def inclusion(chain: str, urls: list, txid: str, timeout: float = 10.0, network: str | None = None,
              checkpoint=None) -> dict:
    """Prove that `txid` is in a block, and count the proven work above it. With a
    checkpoint, the block must be on the chain with the most work among the
    node's endpoints, every header above the checkpoint held to the consensus
    rules (uol_headers)."""
    if len(txid) != 64 or any(c not in "0123456789abcdefABCDEF" for c in txid):
        raise _err("UOL-SPV-001", "a txid is 64 hex characters")
    net = network or chain.partition("-")[2] or "mainnet"
    out = uol_rpc.call_with_fallback(chain, urls, "gettxoutproof", [[txid]], timeout=timeout, network=network)
    source = out.get("source")
    header = verify_merkle_block(bytes.fromhex(out["result"]), txid, net)
    if checkpoint is not None:
        import uol_headers
        best = uol_headers.best_chain(chain, urls, checkpoint, timeout, network)
        on = [h for h, block in best["hashes"].items() if block == header["hash"]]
        if not on:
            raise _err("UOL-SPV-009", "block %s is not on the chain with the most work from the checkpoint "
                                      "(%d to %d)" % (header["hash"], best["checkpoint"]["height"], best["height"]))
        height = on[0]
        if height == best["checkpoint"]["height"]:
            raise _err("UOL-SPV-009", "the block is the checkpoint itself; a checkpoint below it proves it")
        return {"txid": txid, "included": True, "block": header["hash"], "height": height,
                "confirmations": best["height"] - height + 1,
                "verified": ["proof_of_work", "merkle_root", "header_chain", "difficulty_rules", "median_time",
                             "checkpoint", "most_work"],
                "network": net, "source": source, "rules": best["rules"], "tip": best["tip"],
                "checkpoint": best["checkpoint"], "endpoints": best["endpoints"], "agree": best["agree"]}

    # the headers above it: linked, each with its own work
    info = uol_rpc.call_with_fallback(chain, urls, "getblockheader", [header["hash"], True], timeout=timeout,
                                      network=network)["result"]
    height = int(info["height"])
    tip = int(uol_rpc.call_with_fallback(chain, urls, "getblockcount", [], timeout=timeout, network=network)["result"])
    prev = header["hash"]
    proven = 1
    for h in range(height + 1, tip + 1):
        bh = uol_rpc.call_with_fallback(chain, urls, "getblockhash", [h], timeout=timeout, network=network)["result"]
        raw = uol_rpc.call_with_fallback(chain, urls, "getblockheader", [bh, False], timeout=timeout,
                                         network=network)["result"]
        nxt = check_work(bytes.fromhex(raw), net)
        if nxt["prev"] != prev:
            raise _err("UOL-SPV-005", "block %d does not build on block %d" % (h, h - 1))
        if nxt["hash"] != bh:
            raise _err("UOL-SPV-005", "the node's hash for block %d is not its header's hash" % h)
        prev = nxt["hash"]
        proven += 1
    return {"txid": txid, "included": True, "block": header["hash"], "height": height,
            "confirmations": proven, "verified": ["proof_of_work", "merkle_root", "header_chain"],
            "network": net, "source": source}
