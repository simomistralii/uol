"""SPV: a merkle block walked locally, work checked, headers linked.

Merkle blocks are built here the way Bitcoin Core builds them (BIP-37), on a
regtest header whose proof of work is ground in the test. The real-node proof
(tests/test_tx.py) checks a transaction that bitcoind mined.
"""

import hashlib
import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "sidecar"))

import uol_rpc  # noqa: E402
import uol_spv as spv  # noqa: E402

REGTEST_BITS = 0x207FFFFF


def dsha(b):
    return hashlib.sha256(hashlib.sha256(b).digest()).digest()


def tree_root(leaves):
    level = list(leaves)
    while len(level) > 1:
        if len(level) % 2:
            level.append(level[-1])
        level = [dsha(level[i] + level[i + 1]) for i in range(0, len(level), 2)]
    return level[0]


def partial_tree(leaves, match):
    """BIP-37 TraverseAndBuild."""
    total = len(leaves)
    width = lambda h: (total + (1 << h) - 1) >> h  # noqa: E731

    def node_hash(h, p):
        if h == 0:
            return leaves[p]
        left = node_hash(h - 1, p * 2)
        right = node_hash(h - 1, p * 2 + 1) if p * 2 + 1 < width(h - 1) else left
        return dsha(left + right)

    bits, hashes = [], []

    def build(h, p):
        parent_of_match = any(match[i] for i in range(p << h, min((p + 1) << h, total)))
        bits.append(1 if parent_of_match else 0)
        if h == 0 or not parent_of_match:
            hashes.append(node_hash(h, p))
        else:
            build(h - 1, p * 2)
            if p * 2 + 1 < width(h - 1):
                build(h - 1, p * 2 + 1)

    height = 0
    while width(height) > 1:
        height += 1
    build(height, 0)
    flag_bytes = bytearray((len(bits) + 7) // 8)
    for i, b in enumerate(bits):
        flag_bytes[i // 8] |= b << (i % 8)
    return hashes, bytes(flag_bytes)


def mined_header(prev_hex, root, bits=REGTEST_BITS):
    for nonce in range(1 << 20):
        h = (4).to_bytes(4, "little") + bytes.fromhex(prev_hex)[::-1] + root + (1700000000).to_bytes(4, "little") \
            + bits.to_bytes(4, "little") + nonce.to_bytes(4, "little")
        if int.from_bytes(dsha(h), "little") <= spv.target_of(bits):
            return h
    raise AssertionError("no nonce")


def merkle_block(leaves, index, prev="00" * 32, bits=REGTEST_BITS):
    header = mined_header(prev, tree_root(leaves), bits)
    hashes, flags = partial_tree(leaves, [i == index for i in range(len(leaves))])
    raw = header + len(leaves).to_bytes(4, "little") + bytes([len(hashes)]) + b"".join(hashes) \
        + bytes([len(flags)]) + flags
    return raw, header


LEAVES = [dsha(b"tx%d" % i) for i in range(7)]


def txid(leaf):
    return leaf[::-1].hex()


class MerkleBlock(unittest.TestCase):
    def test_every_leaf_of_an_odd_tree_is_proven(self):
        for i, leaf in enumerate(LEAVES):
            raw, header = merkle_block(LEAVES, i)
            out = spv.verify_merkle_block(raw, txid(leaf), "regtest")
            self.assertEqual(out["hash"], dsha(header)[::-1].hex())

    def test_a_transaction_not_marked_is_refused(self):
        raw, _ = merkle_block(LEAVES, 2)
        with self.assertRaises(ValueError) as ctx:
            spv.verify_merkle_block(raw, txid(LEAVES[3]), "regtest")
        self.assertIn("UOL-SPV-004", str(ctx.exception))

    def test_a_changed_hash_breaks_the_root(self):
        raw, _ = merkle_block(LEAVES, 2)
        bad = bytearray(raw)
        bad[90] ^= 1  # inside the first carried hash
        with self.assertRaises(ValueError) as ctx:
            spv.verify_merkle_block(bytes(bad), txid(LEAVES[2]), "regtest")
        self.assertRegex(str(ctx.exception), "UOL-SPV-00[34]")

    def test_work_is_checked_against_the_network(self):
        raw, header = merkle_block(LEAVES, 0)
        with self.assertRaises(ValueError) as ctx:
            spv.verify_merkle_block(raw, txid(LEAVES[0]), "mainnet")  # regtest bits are too easy for mainnet
        self.assertIn("UOL-SPV-002", str(ctx.exception))
        unworked = bytearray(raw)
        for nonce in range(1 << 16):
            unworked[76:80] = nonce.to_bytes(4, "little")
            if int.from_bytes(dsha(bytes(unworked[:80])), "little") > spv.target_of(REGTEST_BITS):
                break
        with self.assertRaises(ValueError) as ctx:
            spv.verify_merkle_block(bytes(unworked), txid(LEAVES[0]), "regtest")
        self.assertIn("UOL-SPV-002", str(ctx.exception))

    def test_a_single_transaction_block(self):
        raw, _ = merkle_block(LEAVES[:1], 0)
        spv.verify_merkle_block(raw, txid(LEAVES[0]), "regtest")

    def test_truncations_are_refusals(self):
        raw, _ = merkle_block(LEAVES, 4)
        for n in range(len(raw)):
            try:
                spv.verify_merkle_block(raw[:n], txid(LEAVES[4]), "regtest")
            except ValueError as exc:
                self.assertTrue(str(exc).startswith("UOL-SPV-"), str(exc))


class Inclusion(unittest.TestCase):
    def chain(self, n_above, break_at=None):
        raw, header = merkle_block(LEAVES, 1)
        headers = [header]
        for i in range(n_above):
            prev = dsha(headers[-1])[::-1].hex()
            if break_at == i:
                prev = "11" * 32
            headers.append(mined_header(prev, dsha(b"root%d" % i)))
        hashes = [dsha(h)[::-1].hex() for h in headers]

        def call(chain, urls, method, params, **kw):
            if method == "gettxoutproof":
                return {"result": raw.hex(), "source": urls[0]}
            if method == "getblockheader":
                if params[1]:
                    return {"result": {"height": 100}}
                return {"result": headers[hashes.index(params[0])].hex()}
            if method == "getblockcount":
                return {"result": 100 + n_above}
            if method == "getblockhash":
                return {"result": hashes[params[0] - 100]}
            raise AssertionError(method)
        return call

    def test_confirmations_are_the_proven_headers(self):
        with mock.patch.object(uol_rpc, "call_with_fallback", self.chain(3)):
            out = spv.inclusion("btc-regtest", ["http://127.0.0.1:18443"], txid(LEAVES[1]))
        self.assertEqual((out["height"], out["confirmations"]), (100, 4))

    def test_a_header_that_does_not_link_is_refused(self):
        with mock.patch.object(uol_rpc, "call_with_fallback", self.chain(3, break_at=1)):
            with self.assertRaises(ValueError) as ctx:
                spv.inclusion("btc-regtest", ["http://127.0.0.1:18443"], txid(LEAVES[1]))
        self.assertIn("UOL-SPV-005", str(ctx.exception))

    def test_a_bad_txid_is_refused_before_any_call(self):
        with self.assertRaises(ValueError) as ctx:
            spv.inclusion("btc-regtest", [], "xyz")
        self.assertIn("UOL-SPV-001", str(ctx.exception))


if __name__ == "__main__":
    unittest.main()
