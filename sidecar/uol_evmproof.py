"""An EVM transaction's inclusion and receipt, proven rather than reported.

`inclusion(node, txhash)` on an EVM chain asks the node for the transaction's
block, with every transaction in it and every receipt, then checks here:

- the block's fields hash to its hash;
- every transaction, encoded again from its fields (legacy and EIP-2718 types 1
  to 4), hashes to the hash the node gave it, and together they rebuild the
  block's transactions root, so the one asked about sits at its index;
- every receipt, encoded again, rebuilds the block's receipts root, so the
  status, gas and logs given for it are the block's own.

With an anchor (the finalized execution block a consensus light client
verified), each header from that block down to the transaction's is read and
linked by parent hash, so the block is on the chain the sync committee signed.
"""

from __future__ import annotations

import uol_rpc
from uol_mpt import _err, _hexbytes, header_hash, int_bytes, keccak, rlp_encode

#: an anchored proof walks at most this many headers back from the verified block
MAX_WALK = 8192


# ------------------------------------------------------------------ the trie

def _hp_encode(nibbles: list, leaf: bool) -> bytes:
    flag = 2 if leaf else 0
    if len(nibbles) % 2:
        nibbles = [flag + 1] + nibbles
    else:
        nibbles = [flag, 0] + nibbles
    return bytes(nibbles[i] * 16 + nibbles[i + 1] for i in range(0, len(nibbles), 2))


def _nibbles(key: bytes) -> list:
    out = []
    for b in key:
        out += [b >> 4, b & 15]
    return out


def _ref(node) -> object:
    """How a parent refers to a node: inline below 32 bytes, else by hash."""
    enc = rlp_encode(node)
    return node if len(enc) < 32 else keccak(enc)


def _build(items: list) -> object:
    """The node for `items`, a list of (nibbles, value) sharing nothing above."""
    if not items:
        return b""
    if len(items) == 1:
        path, value = items[0]
        return [_hp_encode(path, True), value]
    common = 0
    first = items[0][0]
    while all(len(p) > common and p[common] == first[common] for p, _ in items):
        common += 1
    if common:
        child = _build([(p[common:], v) for p, v in items])
        return [_hp_encode(first[:common], False), _ref(child)]
    branch = [b""] * 17
    for n in range(16):
        group = [(p[1:], v) for p, v in items if p and p[0] == n]
        if group:
            branch[n] = _ref(_build(group))
    here = [v for p, v in items if not p]
    if here:
        branch[16] = here[0]
    return branch


def trie_root(pairs: dict) -> bytes:
    """The Merkle Patricia trie root of key -> value (both bytes)."""
    items = sorted((_nibbles(k), v) for k, v in pairs.items())
    return keccak(rlp_encode(_build(items)))


def ordered_root(values: list) -> bytes:
    """The root Ethereum uses for a block's transactions and receipts: index -> value."""
    return trie_root({rlp_encode(int_bytes(i)): v for i, v in enumerate(values)})


# ------------------------------------------------------------------ encodings

def _int(v) -> bytes:
    if v is None:
        return b""
    return int_bytes(int(v, 16) if isinstance(v, str) else int(v))


def _bytes(v) -> bytes:
    return b"" if v in (None, "") else _hexbytes(v)


def _access_list(items) -> list:
    return [[_hexbytes(a["address"]), [_hexbytes(k) for k in a.get("storageKeys", [])]] for a in items or []]


def _parity(tx: dict) -> bytes:
    if tx.get("yParity") is not None:
        return _int(tx["yParity"])
    return _int(tx["v"])


def encode_tx(tx: dict) -> bytes:
    """A transaction's canonical bytes from the JSON a node gives, by its type."""
    kind = int(tx.get("type") or "0x0", 16)
    if kind > 4:
        raise _err("UOL-PROOF-107", "transaction type %d is not one UOL encodes (0 to 4)" % kind)
    to = _bytes(tx.get("to"))
    common = [_int(tx["nonce"])]
    if kind == 0:
        return rlp_encode([_int(tx["nonce"]), _int(tx["gasPrice"]), _int(tx["gas"]), to, _int(tx["value"]),
                           _bytes(tx["input"]), _int(tx["v"]), _int(tx["r"]), _int(tx["s"])])
    sig = [_parity(tx), _int(tx["r"]), _int(tx["s"])]
    chain = [_int(tx["chainId"])]
    if kind == 1:
        body = chain + common + [_int(tx["gasPrice"]), _int(tx["gas"]), to, _int(tx["value"]), _bytes(tx["input"]),
                                 _access_list(tx.get("accessList"))] + sig
    elif kind in (2, 3, 4):
        body = chain + common + [_int(tx["maxPriorityFeePerGas"]), _int(tx["maxFeePerGas"]), _int(tx["gas"]), to,
                                 _int(tx["value"]), _bytes(tx["input"]), _access_list(tx.get("accessList"))]
        if kind == 3:
            body += [_int(tx["maxFeePerBlobGas"]), [_hexbytes(h) for h in tx.get("blobVersionedHashes") or []]]
        if kind == 4:
            body += [[[_int(a["chainId"]), _hexbytes(a["address"]), _int(a["nonce"]),
                       _int(a.get("yParity") if a.get("yParity") is not None else a.get("v")),
                       _int(a["r"]), _int(a["s"])] for a in tx.get("authorizationList") or []]]
        body += sig
    else:
        raise _err("UOL-PROOF-107", "transaction type %d is not one UOL encodes (0 to 4)" % kind)
    return bytes([kind]) + rlp_encode(body)


def encode_receipt(r: dict) -> bytes:
    kind = int(r.get("type") or "0x0", 16)
    if r.get("root") and r.get("status") is None:
        raise _err("UOL-PROOF-107", "a pre-Byzantium receipt (a state root, no status) is not checked")
    logs = [[_hexbytes(l["address"]), [_hexbytes(t) for t in l["topics"]], _bytes(l["data"])] for l in r["logs"]]
    body = rlp_encode([_int(r["status"]), _int(r["cumulativeGasUsed"]), _hexbytes(r["logsBloom"]), logs])
    if kind == 0:
        return body
    if kind > 4:
        raise _err("UOL-PROOF-107", "receipt type %d is not one UOL encodes (0 to 4)" % kind)
    return bytes([kind]) + body


# ------------------------------------------------------------------ the proof

def _call(chain, urls, method, params, timeout, network):
    return uol_rpc.call_with_fallback(chain, urls, method, params, timeout=timeout, network=network)


def check_block(block: dict, receipts: list, txhash: str) -> dict:
    """Check a block, its transactions and its receipts; give the one asked about."""
    if header_hash(block) != _hexbytes(block["hash"]):
        raise _err("UOL-PROOF-103", "block %d: its fields do not hash to its hash" % int(block["number"], 16))
    txs = block.get("transactions") or []
    if any(isinstance(t, str) for t in txs):
        raise _err("UOL-PROOF-107", "the block came without its transactions' fields")
    encoded = []
    index = None
    for i, tx in enumerate(txs):
        try:
            raw = encode_tx(tx)
        except (KeyError, TypeError, ValueError) as exc:
            if str(exc).startswith("UOL-"):
                raise
            raise _err("UOL-PROOF-107", "transaction %d lacks a field its type needs (%s)" % (i, exc)) from None
        if keccak(raw) != _hexbytes(tx["hash"]):
            raise _err("UOL-PROOF-108", "transaction %d's fields do not hash to the hash the node gave" % i)
        if tx["hash"].lower() == txhash.lower():
            index = i
        encoded.append(raw)
    if ordered_root(encoded) != _hexbytes(block["transactionsRoot"]):
        raise _err("UOL-PROOF-108", "the block's transactions do not rebuild its transactions root")
    if index is None:
        raise _err("UOL-PROOF-108", "transaction %s is not in block %d" % (txhash, int(block["number"], 16)))
    if len(receipts) != len(txs):
        raise _err("UOL-PROOF-109", "the node gave %d receipts for %d transactions" % (len(receipts), len(txs)))
    by_index = sorted(receipts, key=lambda r: int(r["transactionIndex"], 16))
    try:
        encoded_receipts = [encode_receipt(r) for r in by_index]
    except (KeyError, TypeError) as exc:
        raise _err("UOL-PROOF-107", "a receipt lacks a field (%s)" % exc) from None
    if ordered_root(encoded_receipts) != _hexbytes(block["receiptsRoot"]):
        raise _err("UOL-PROOF-109", "the receipts do not rebuild the block's receipts root")
    receipt = by_index[index]
    if receipt.get("transactionHash", txhash).lower() != txhash.lower():
        raise _err("UOL-PROOF-109", "the receipt at index %d is for another transaction" % index)
    previous = int(by_index[index - 1]["cumulativeGasUsed"], 16) if index else 0
    return {
        "index": index,
        "status": "success" if int(receipt["status"], 16) == 1 else "reverted",
        "gas_used": str(int(receipt["cumulativeGasUsed"], 16) - previous),
        "logs": [{"address": l["address"], "topics": l["topics"], "data": l["data"]} for l in receipt["logs"]],
    }


def inclusion(chain: str, urls: list, txhash: str, timeout: float = 10.0, network: str | None = None,
              anchor: dict | None = None) -> dict:
    tx = _call(chain, urls, "eth_getTransactionByHash", [txhash], timeout, network)["result"]
    if not tx or tx.get("blockNumber") is None:
        raise _err("UOL-PROOF-108", "the node knows no mined transaction %s" % txhash)
    number = int(tx["blockNumber"], 16)
    answer = _call(chain, urls, "eth_getBlockByNumber", [hex(number), True], timeout, network)
    block, source = answer["result"], answer.get("source")
    try:
        receipts = _call(chain, urls, "eth_getBlockReceipts", [hex(number)], timeout, network)["result"]
    except (RuntimeError, OSError):
        receipts = None
    if receipts is None:
        receipts = [_call(chain, urls, "eth_getTransactionReceipt", [t["hash"]], timeout, network)["result"]
                    for t in block.get("transactions") or []]
    out = check_block(block, receipts, txhash)
    out.update({"txid": txhash, "included": True, "block": number, "block_hash": block["hash"], "source": source,
                "verified": ["header_hash", "transactions_root", "receipts_root"]})
    if anchor:
        top = int(anchor["block_number"])
        if number > top:
            raise _err("UOL-PROOF-110", "block %d is after the finalized block %d the light client verified"
                       % (number, top))
        if top - number > MAX_WALK:
            raise _err("UOL-PROOF-110", "block %d is more than %d blocks below the verified one; "
                                        "use a newer checkpoint" % (number, MAX_WALK))
        want = _hexbytes(anchor["block_hash"])
        for n in range(top, number, -1):
            head = _call(chain, urls, "eth_getBlockByNumber", [hex(n), False], timeout, network)["result"]
            if not head or header_hash(head) != want:
                raise _err("UOL-PROOF-110", "block %d on the node is not on the chain the light client verified" % n)
            want = _hexbytes(head["parentHash"])
        if _hexbytes(block["hash"]) != want:
            raise _err("UOL-PROOF-110", "block %d is not on the chain the light client verified" % number)
        out["finalized"] = True
        out["verified"] = ["light_client", "header_chain"] + out["verified"]
    return out
