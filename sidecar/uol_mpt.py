"""EIP-1186: an Ethereum account's balance and storage proven against a state root.

`account_proof` asks the node for `eth_getProof` and for the block it was made
at, and checks here:

1. The block header's fields hash (Keccak-256 of their RLP) to the block hash,
   so the state root is the one that block commits to.
2. The account proof is a path of Merkle-Patricia trie nodes from that state
   root to the leaf at keccak(address): each node is the hash its parent names,
   and the leaf holds RLP([nonce, balance, storageRoot, codeHash]), which must
   equal what the node claims. A proof that the account is absent is accepted
   only for an empty account.
3. Each storage proof is checked the same way against the account's storage
   root, at keccak(slot).

What is still trusted is the block hash itself: knowing that a block is the
chain's needs a consensus light client (Ethereum's sync committee), which this
module does not have.
"""

from __future__ import annotations

import uol_crypto
import uol_rpc

EMPTY_TRIE = bytes.fromhex("56e81f171bcc55a6ff8345e692c0f86e5b48e01b996cadc001622fb5e363b421")
EMPTY_CODE = bytes.fromhex("c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470")


class ProofError(ValueError):
    pass


def _err(code: str, message: str) -> ProofError:
    return ProofError("%s: %s" % (code, message))


def keccak(b: bytes) -> bytes:
    return uol_crypto.keccak256(b)


# ------------------------------------------------------------------ RLP

#: how deep RLP lists may nest. A trie node holds at most a node embedded in it, and a
#: header or an account is flat, so real proofs stay far below this; without a limit
#: a proof of a few kilobytes of nested lists overflows the decoder's stack.
MAX_DEPTH = 32


def rlp_decode(data: bytes):
    item, end = _rlp(data, 0)
    if end != len(data):
        raise _err("UOL-PROOF-101", "bytes left over after an RLP item")
    return item


def _long_length(data: bytes, pos: int, ll: int) -> int:
    raw = _take(data, pos, ll)
    if raw[0] == 0:
        raise _err("UOL-PROOF-101", "an RLP length with a leading zero (not canonical)")
    n = int.from_bytes(raw, "big")
    if n < 56:
        raise _err("UOL-PROOF-101", "a long RLP length for %d bytes, which fit the short form (not canonical)" % n)
    return n


def _rlp(data: bytes, pos: int, depth: int = 0):
    """Decode one item. Only the canonical encoding is read, as Ethereum clients do,
    so an item has one encoding and re-encodes to the same bytes."""
    if pos >= len(data):
        raise _err("UOL-PROOF-101", "RLP ends early")
    b = data[pos]
    if b < 0x80:
        return data[pos:pos + 1], pos + 1
    if b < 0xB8:
        n = b - 0x80
        item = _take(data, pos + 1, n)
        if n == 1 and item[0] < 0x80:
            raise _err("UOL-PROOF-101", "a single byte below 0x80 written as a string (not canonical)")
        return item, pos + 1 + n
    if b < 0xC0:
        ll = b - 0xB7
        n = _long_length(data, pos + 1, ll)
        return _take(data, pos + 1 + ll, n), pos + 1 + ll + n
    if depth >= MAX_DEPTH:
        raise _err("UOL-PROOF-101", "RLP lists nested more than %d deep" % MAX_DEPTH)
    if b < 0xF8:
        n = b - 0xC0
        start, end = pos + 1, pos + 1 + n
    else:
        ll = b - 0xF7
        n = _long_length(data, pos + 1, ll)
        start, end = pos + 1 + ll, pos + 1 + ll + n
    if end > len(data):
        raise _err("UOL-PROOF-101", "RLP list longer than its data")
    items, p = [], start
    while p < end:
        it, p = _rlp(data, p, depth + 1)
        items.append(it)
    if p != end:
        raise _err("UOL-PROOF-101", "RLP list items overrun the list")
    return items, end


def _take(data, pos, n):
    if pos + n > len(data):
        raise _err("UOL-PROOF-101", "RLP ends early")
    return data[pos:pos + n]


def rlp_encode(item) -> bytes:
    if isinstance(item, (bytes, bytearray)):
        b = bytes(item)
        if len(b) == 1 and b[0] < 0x80:
            return b
        return _len(len(b), 0x80) + b
    body = b"".join(rlp_encode(i) for i in item)
    return _len(len(body), 0xC0) + body


def _len(n, offset):
    if n < 56:
        return bytes([offset + n])
    nb = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([offset + 55 + len(nb)]) + nb


def int_bytes(v: int) -> bytes:
    return b"" if v == 0 else v.to_bytes((v.bit_length() + 7) // 8, "big")


# ------------------------------------------------------------------ trie

def _nibbles(b: bytes):
    out = []
    for x in b:
        out += [x >> 4, x & 15]
    return out


def _hp(path: bytes):
    """Hex-prefix decode: (nibbles, is_leaf)."""
    if not isinstance(path, bytes) or not path:
        raise _err("UOL-PROOF-102", "a trie node whose path is not a hex-prefix string")
    flag = path[0] >> 4
    if flag > 3 or (not flag & 1 and path[0] & 15):
        raise _err("UOL-PROOF-102", "a hex-prefix path with flag byte 0x%02x" % path[0])
    nib = _nibbles(path)
    nib = nib[1:] if flag & 1 else nib[2:]
    return nib, bool(flag & 2)


def _check_node(node) -> None:
    """A trie node is a branch (17 items) or a leaf or extension (2 items), every child
    a 32-byte hash, an empty string or an embedded node, and every value a string."""
    if not isinstance(node, list) or len(node) not in (2, 17):
        raise _err("UOL-PROOF-102", "a trie node that is neither a branch nor a leaf or extension")
    if len(node) == 2:
        _nib, leaf = _hp(node[0])
        if leaf:
            if not isinstance(node[1], bytes):
                raise _err("UOL-PROOF-102", "a leaf whose value is not a string")
            return
        children = [node[1]]
        if isinstance(node[1], bytes) and len(node[1]) != 32:
            raise _err("UOL-PROOF-102", "an extension whose child is %d bytes, not a hash" % len(node[1]))
    else:
        children = node[:16]
        if not isinstance(node[16], bytes):
            raise _err("UOL-PROOF-102", "a branch whose value is not a string")
    for child in children:
        if isinstance(child, bytes) and len(child) not in (0, 32):
            raise _err("UOL-PROOF-102", "a branch child of %d bytes, neither a hash nor empty" % len(child))
        if isinstance(child, list):
            _check_node(child)


def verify_path(root: bytes, key: bytes, proof: list):
    """Walk `proof` from `root` along keccak(key). Returns the value at the leaf,
    or None when the proof shows the key is absent."""
    if root == EMPTY_TRIE:
        # the empty trie holds nothing: its proof is nothing, or its one node,
        # the empty string, whose hash is the root (an account with no storage)
        if proof in ([], [b"\x80"]):
            return None
        raise _err("UOL-PROOF-102", "the trie is empty, and the proof goes on")
    path = _nibbles(keccak(key))
    want = root
    i = 0
    for n, raw in enumerate(proof):
        if want is None:
            raise _err("UOL-PROOF-102", "the proof goes on after the path ended")
        if isinstance(want, list):
            node = want
        else:
            if len(raw) >= 32 or n == 0:
                if keccak(raw) != want:
                    raise _err("UOL-PROOF-102", "trie node %d is not the hash its parent names" % n)
            elif raw != want:
                raise _err("UOL-PROOF-102", "trie node %d is not the node its parent embeds" % n)
            node = rlp_decode(raw)
        _check_node(node)
        while True:
            if len(node) == 17:
                if i == len(path):
                    return node[16] or None
                child = node[path[i]]
                i += 1
                if child in (b"", []):
                    want = None
                    break
                if isinstance(child, list):
                    node = child
                    continue
                want = child
                break
            if len(node) == 2:
                nib, leaf = _hp(node[0])
                if path[i:i + len(nib)] != nib:
                    want = None  # the path diverges: the key is absent
                    break
                i += len(nib)
                if leaf:
                    if i != len(path):
                        raise _err("UOL-PROOF-102", "a leaf before the end of the path")
                    if n != len(proof) - 1:
                        raise _err("UOL-PROOF-102", "nodes after the leaf")
                    if not isinstance(node[1], bytes):
                        raise _err("UOL-PROOF-102", "a leaf whose value is not a string")
                    return node[1]
                child = node[1]
                if isinstance(child, list):
                    node = child
                    continue
                if len(child) != 32:
                    raise _err("UOL-PROOF-102", "an extension whose child is %d bytes, not a hash" % len(child))
                want = child
                break
            raise _err("UOL-PROOF-102", "a trie node with %d items" % len(node))
        if want is None:
            if n != len(proof) - 1:
                raise _err("UOL-PROOF-102", "nodes after the path ended")
            return None
    raise _err("UOL-PROOF-102", "the proof ends before the path does")


# ------------------------------------------------------------------ header

#: header fields in RLP order, with their byte size (0: variable, None: an integer)
HEADER_FIELDS = [
    ("parentHash", 32), ("sha3Uncles", 32), ("miner", 20), ("stateRoot", 32), ("transactionsRoot", 32),
    ("receiptsRoot", 32), ("logsBloom", 256), ("difficulty", None), ("number", None), ("gasLimit", None),
    ("gasUsed", None), ("timestamp", None), ("extraData", 0), ("mixHash", 32), ("nonce", 8),
    # added by forks (London, Shanghai, Cancun, Prague), present only after them
    ("baseFeePerGas", None), ("withdrawalsRoot", 32), ("blobGasUsed", None), ("excessBlobGas", None),
    ("parentBeaconBlockRoot", 32), ("requestsHash", 32),
]
FIRST_FORK_FIELD = 15


def _field(v: str, size):
    if size is None:
        return int_bytes(int(v, 16))
    raw = _hexbytes(v)
    if size and len(raw) < size:
        raw = raw.rjust(size, b"\x00")
    if size and len(raw) != size:
        raise _err("UOL-PROOF-103", "a header field of %d bytes where %d are expected" % (len(raw), size))
    return raw


def header_hash(block: dict) -> bytes:
    fields = []
    for n, (name, size) in enumerate(HEADER_FIELDS):
        v = block.get(name)
        if v is None:
            if n >= FIRST_FORK_FIELD:
                break  # forks add fields at the end, in order
            raise _err("UOL-PROOF-103", "the block has no %s" % name)
        fields.append(_field(v, size))
    return keccak(rlp_encode(fields))


# ------------------------------------------------------------------ proof

def _hexbytes(v: str) -> bytes:
    v = v[2:] if v.startswith("0x") else v
    return bytes.fromhex(v if len(v) % 2 == 0 else "0" + v)


def check_account(state_root: bytes, address: str, answer: dict) -> dict:
    proof = [_hexbytes(p) for p in answer["accountProof"]]
    leaf = verify_path(state_root, _hexbytes(address), proof)
    nonce, balance = int(answer["nonce"], 16), int(answer["balance"], 16)
    storage_root, code_hash = _hexbytes(answer["storageHash"]), _hexbytes(answer["codeHash"])
    if leaf is None:
        if nonce or balance or storage_root not in (EMPTY_TRIE, b"\x00" * 32) or code_hash not in (EMPTY_CODE, b"\x00" * 32):
            raise _err("UOL-PROOF-104", "the proof says the account is absent, the node says it holds something")
        return {"exists": False, "balance": 0, "nonce": 0, "storage_root": EMPTY_TRIE}
    account = rlp_decode(leaf)
    if not isinstance(account, list) or len(account) != 4:
        raise _err("UOL-PROOF-102", "an account leaf is four items")
    got = (int.from_bytes(account[0], "big"), int.from_bytes(account[1], "big"), account[2], account[3])
    if got != (nonce, balance, storage_root, code_hash):
        raise _err("UOL-PROOF-104", "the proven account is not the account the node claims")
    return {"exists": True, "balance": balance, "nonce": nonce, "storage_root": storage_root}


def check_storage(storage_root: bytes, entry: dict) -> int:
    key = _hexbytes(entry["key"]).rjust(32, b"\x00")
    value = int(entry["value"], 16)
    leaf = verify_path(storage_root, key, [_hexbytes(p) for p in entry["proof"]])
    proven = 0 if leaf is None else int.from_bytes(rlp_decode(leaf), "big")
    if proven != value:
        raise _err("UOL-PROOF-104", "slot %s is %d in the proof and %d in the node's answer" % (entry["key"], proven, value))
    return value


def account_proof(chain: str, urls: list, address: str, slots: list | None = None, timeout: float = 10.0,
                  network: str | None = None, anchor: dict | None = None) -> dict:
    """With an `anchor` (a block a light client verified: its number, hash and
    state root), the proof is read at that block and the node's block must be it."""
    slots = slots or []
    which = hex(int(anchor["block_number"])) if anchor else "latest"
    block = uol_rpc.call_with_fallback(chain, urls, "eth_getBlockByNumber", [which, False], timeout=timeout,
                                       network=network)
    blk, source = block["result"], block.get("source")
    if not blk:
        raise _err("UOL-PROOF-106", "the node has no block %s" % which)
    tag = blk["number"]
    computed = header_hash(blk)
    if computed != _hexbytes(blk["hash"]):
        raise _err("UOL-PROOF-103", "block %s: its fields do not hash to its hash" % int(tag, 16))
    if anchor and (_hexbytes(blk["hash"]) != _hexbytes(anchor["block_hash"])
                   or _hexbytes(blk["stateRoot"]) != _hexbytes(anchor["state_root"])):
        raise _err("UOL-PROOF-106", "block %d on the node is not the block the light client verified"
                   % int(anchor["block_number"]))
    answer = uol_rpc.call_with_fallback(chain, urls, "eth_getProof", [address, slots, tag], timeout=timeout,
                                        network=network)["result"]
    state_root = _hexbytes(blk["stateRoot"])
    acct = check_account(state_root, address, answer)
    storage = {}
    for entry in answer.get("storageProof", []):
        storage[hex(int(entry["key"], 16))] = str(check_storage(acct["storage_root"], entry))
    return {"address": address, "exists": acct["exists"], "balance": str(acct["balance"]), "nonce": acct["nonce"],
            "storage": storage, "block": int(tag, 16), "block_hash": blk["hash"], "state_root": blk["stateRoot"],
            "verified": (["light_client"] if anchor else []) + ["header_hash", "account_proof"]
            + (["storage_proof"] if storage else []),
            "source": source}
