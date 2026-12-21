"""EIP-1186: Merkle-Patricia proofs checked locally.

A small trie is built here (the reference builder below follows the Yellow
Paper: leaves, extensions, branches, nodes under 32 bytes embedded in their
parent) and its proofs are checked by uol_mpt. The real-node proof
(tests/test_tx.py, Devnet) checks anvil's eth_getProof.
"""

import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "sidecar"))

import uol_mpt as m  # noqa: E402


def nibbles(b):
    out = []
    for x in b:
        out += [x >> 4, x & 15]
    return out


def hp(nib, leaf):
    flag = (2 if leaf else 0) + (len(nib) % 2)
    if len(nib) % 2:
        nib = [flag] + nib
    else:
        nib = [flag, 0] + nib
    return bytes(nib[i] * 16 + nib[i + 1] for i in range(0, len(nib), 2))


def build(items):
    if len(items) == 1:
        path, value = items[0]
        return [hp(path, True), value]
    prefix = 0
    while all(len(p) > prefix for p, _ in items) and len({p[prefix] for p, _ in items}) == 1:
        prefix += 1
    if prefix:
        return [hp(items[0][0][:prefix], False), ref(build([(p[prefix:], v) for p, v in items]))]
    branch = [b""] * 17
    for n in range(16):
        group = [(p[1:], v) for p, v in items if p and p[0] == n]
        if group:
            branch[n] = ref(build(group))
    for p, v in items:
        if not p:
            branch[16] = v
    return branch


def ref(node):
    enc = m.rlp_encode(node)
    return node if len(enc) < 32 else m.keccak(enc)


def trie(kv):
    root = build([(nibbles(m.keccak(k)), v) for k, v in kv.items()])
    return root, m.keccak(m.rlp_encode(root))


def proof(root, key):
    path, out, node = nibbles(m.keccak(key)), [], root
    out.append(m.rlp_encode(node))
    i = 0
    while True:
        if len(node) == 17:
            if i == len(path):
                return out
            child = node[path[i]]
            i += 1
        else:
            nib = m._hp(node[0])[0]
            if path[i:i + len(nib)] != nib or m._hp(node[0])[1]:
                return out
            i += len(nib)
            child = node[1]
        if child in (b"", []):
            return out
        if isinstance(child, list):
            node = child
            continue
        node = find(root, child)
        out.append(m.rlp_encode(node))


def find(node, h):
    if not isinstance(node, list):
        return None
    if m.keccak(m.rlp_encode(node)) == h:
        return node
    for c in node:
        if isinstance(c, list):
            r = find(c, h)
            if r is not None:
                return r
    return _ALL.get(h)


#: every node the builder made, by hash, so a proof can follow a hashed child
_ALL = {}


def account(nonce, balance):
    return m.rlp_encode([m.int_bytes(nonce), m.int_bytes(balance), m.EMPTY_TRIE, m.EMPTY_CODE])


ADDRS = [bytes([i]) * 20 for i in range(1, 40)]
KV = {a: account(i, 10 ** 18 * i) for i, a in enumerate(ADDRS, 1)}


class Trie(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.root, cls.state_root = trie(KV)

        def remember(items):
            node = build(items)
            _ALL[m.keccak(m.rlp_encode(node))] = node
            if len(items) > 1:
                prefix = 0
                while all(len(p) > prefix for p, _ in items) and len({p[prefix] for p, _ in items}) == 1:
                    prefix += 1
                if prefix:
                    remember([(p[prefix:], v) for p, v in items])
                else:
                    for n in range(16):
                        group = [(p[1:], v) for p, v in items if p and p[0] == n]
                        if group:
                            remember(group)

        remember([(nibbles(m.keccak(k)), v) for k, v in KV.items()])

    def answer(self, addr):
        i = ADDRS.index(addr) + 1 if addr in ADDRS else 0
        return {"accountProof": ["0x" + p.hex() for p in proof(self.root, addr)],
                "nonce": hex(i), "balance": hex(10 ** 18 * i),
                "storageHash": "0x" + m.EMPTY_TRIE.hex(), "codeHash": "0x" + m.EMPTY_CODE.hex(),
                "storageProof": []}

    def test_every_account_is_proven(self):
        for i, a in enumerate(ADDRS, 1):
            out = m.check_account(self.state_root, "0x" + a.hex(), self.answer(a))
            self.assertEqual((out["exists"], out["balance"], out["nonce"]), (True, 10 ** 18 * i, i))

    def test_a_wrong_balance_is_refused(self):
        ans = self.answer(ADDRS[3])
        ans["balance"] = hex(1)
        with self.assertRaises(ValueError) as ctx:
            m.check_account(self.state_root, "0x" + ADDRS[3].hex(), ans)
        self.assertIn("UOL-PROOF-104", str(ctx.exception))

    def test_a_tampered_node_is_refused(self):
        ans = self.answer(ADDRS[5])
        last = bytearray(bytes.fromhex(ans["accountProof"][-1][2:]))
        last[-1] ^= 1
        ans["accountProof"][-1] = "0x" + last.hex()
        with self.assertRaises(ValueError) as ctx:
            m.check_account(self.state_root, "0x" + ADDRS[5].hex(), ans)
        self.assertRegex(str(ctx.exception), "UOL-PROOF-10[124]")

    def test_another_state_root_is_refused(self):
        with self.assertRaises(ValueError) as ctx:
            m.check_account(b"\x11" * 32, "0x" + ADDRS[0].hex(), self.answer(ADDRS[0]))
        self.assertIn("UOL-PROOF-102", str(ctx.exception))

    def test_an_absent_account_is_proven_empty(self):
        ghost = b"\xee" * 20
        ans = self.answer(ghost)
        out = m.check_account(self.state_root, "0x" + ghost.hex(), ans)
        self.assertEqual((out["exists"], out["balance"]), (False, 0))
        ans["balance"] = hex(5)
        with self.assertRaises(ValueError) as ctx:
            m.check_account(self.state_root, "0x" + ghost.hex(), ans)
        self.assertIn("UOL-PROOF-104", str(ctx.exception))


class EmptyStorage(unittest.TestCase):
    def test_a_slot_of_an_account_with_no_storage_is_proven_zero(self):
        # nodes answer with no proof, or with the empty trie's one node (0x80)
        for proof in ([], ["0x80"]):
            self.assertEqual(m.check_storage(m.EMPTY_TRIE, {"key": "0x0", "value": "0x0", "proof": proof}), 0)
        with self.assertRaises(ValueError):
            m.check_storage(m.EMPTY_TRIE, {"key": "0x0", "value": "0x5", "proof": []})
        with self.assertRaises(ValueError):
            m.check_storage(m.EMPTY_TRIE, {"key": "0x0", "value": "0x0", "proof": ["0x80", "0x80"]})


class Header(unittest.TestCase):
    def test_ethereum_mainnet_block_1_hashes_to_its_hash(self):
        block = {
            "parentHash": "0xd4e56740f876aef8c010b86a40d5f56745a118d0906a34e69aec8c0db1cb8fa3",
            "sha3Uncles": "0x1dcc4de8dec75d7aab85b567b6ccd41ad312451b948a7413f0a142fd40d49347",
            "miner": "0x05a56e2d52c817161883f50c441c3228cfe54d9f",
            "stateRoot": "0xd67e4d450343046425ae4271474353857ab860dbc0a1dde64b41b5cd3a532bf3",
            "transactionsRoot": "0x" + m.EMPTY_TRIE.hex(), "receiptsRoot": "0x" + m.EMPTY_TRIE.hex(),
            "logsBloom": "0x" + "00" * 256, "difficulty": "0x3ff800000", "number": "0x1", "gasLimit": "0x1388",
            "gasUsed": "0x0", "timestamp": "0x55ba4224",
            "extraData": "0x476574682f76312e302e302f6c696e75782f676f312e342e32",
            "mixHash": "0x969b900de27b6ac6a67742365dd65f55a0526c41fd18e1b16f1a1215c2e66f59",
            "nonce": "0x539bd4979fef1ec4",
        }
        self.assertEqual(m.header_hash(block).hex(), "88e96d4537bea4d9c05d12549907b32561d3bf31f45aae734cdc119f13406cb6")
        block["gasUsed"] = "0x1"
        self.assertNotEqual(m.header_hash(block).hex(), "88e96d4537bea4d9c05d12549907b32561d3bf31f45aae734cdc119f13406cb6")


class Rlp(unittest.TestCase):
    def test_round_trip_and_refusals(self):
        for item in [b"", b"\x00", b"\x7f", b"\x80", b"a" * 55, b"a" * 56, [], [b"cat", [b"dog", b""]], [b"x" * 60] * 3]:
            self.assertEqual(m.rlp_decode(m.rlp_encode(item)), item)
        for bad in [b"\x83ab", b"\xc3\x01", b"\x01\x02", b"\xb9\x01"]:
            with self.assertRaises(ValueError):
                m.rlp_decode(bad)


if __name__ == "__main__":
    unittest.main()
