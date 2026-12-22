"""An EVM transaction's inclusion and receipt, rebuilt from the block's own roots.

The trie is checked against the Ethereum Foundation's trie vectors; the
transaction encoding against UOL's own EIP-1559 signer, which builds the bytes a
node receives by a separate path; and the whole proof on a block made here, with
one changed field at a time refused. Real blocks from anvil are in test_tx.
"""

from __future__ import annotations

import copy
import json
import os
import sys
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "sidecar"))

import uol_evmproof as ev  # noqa: E402
import uol_mpt  # noqa: E402

VECTORS = os.path.join(ROOT, "tests", "vectors", "trie")


def _b(x: str) -> bytes:
    return bytes.fromhex(x[2:]) if x.startswith("0x") else x.encode()


def h(b: bytes) -> str:
    return "0x" + b.hex()


class Trie(unittest.TestCase):
    def test_the_ethereum_foundations_trie_vectors(self):
        n = 0
        with open(os.path.join(VECTORS, "trieanyorder.json")) as f:
            for name, case in json.load(f).items():
                pairs = {_b(k): _b(v) for k, v in case["in"].items()}
                self.assertEqual(h(ev.trie_root(pairs)), case["root"], name)
                n += 1
        with open(os.path.join(VECTORS, "trietest.json")) as f:
            for name, case in json.load(f).items():
                pairs = {}
                for k, v in case["in"]:
                    if v is None:
                        pairs.pop(_b(k), None)
                    else:
                        pairs[_b(k)] = _b(v)
                self.assertEqual(h(ev.trie_root(pairs)), case["root"], name)
                n += 1
        self.assertEqual(n, 12)
        self.assertEqual(h(ev.trie_root({})), "0x56e81f171bcc55a6ff8345e692c0f86e5b48e01b996cadc001622fb5e363b421")


def eip1559_json(fields, recid, r, s, raw_hash):
    chain, nonce, tip, cap, gas, to, value, data, access = fields
    return {"type": "0x2", "chainId": hex(chain), "nonce": hex(nonce), "maxPriorityFeePerGas": hex(tip),
            "maxFeePerGas": hex(cap), "gas": hex(gas), "to": "0x" + to.hex() if to else None, "value": hex(value),
            "input": "0x" + data.hex(), "accessList": [], "yParity": hex(recid), "v": hex(recid),
            "r": hex(r), "s": hex(s), "hash": raw_hash}


class Encoding(unittest.TestCase):
    def test_an_eip1559_transaction_encodes_as_uols_own_signer_builds_it(self):
        import uol_crypto
        import uol_tx
        key = bytes.fromhex("4c0883a69102937d6231471b5dbb6204fe5129617082792ae468d01a3f362318")
        for to, data in ((bytes.fromhex("35" * 20), b""), (b"", bytes.fromhex("60006000a0")),
                         (bytes.fromhex("11" * 20), b"\x00" * 70)):
            fields = [31337, 7, 10 ** 9, 3 * 10 ** 9, 21000 + len(data) * 16, to, 10 ** 15, data, []]
            r, s, recid = uol_crypto.ecdsa_sign_recoverable(key, uol_tx.eip1559_digest(fields))
            signed = uol_tx.signed_eip1559(fields, recid, r, s)
            tx = eip1559_json(fields, recid, r, s, signed["hash"])
            self.assertEqual(h(ev.encode_tx(tx)), signed["raw_tx"])

    def test_an_unknown_transaction_type_is_refused(self):
        with self.assertRaises(ValueError) as ctx:
            ev.encode_tx({"type": "0x7e", "nonce": "0x0"})
        self.assertIn("UOL-PROOF-107", str(ctx.exception))


def txs():
    """One transaction of each type, with made-up signatures: the proof only
    needs their bytes to hash to their hashes."""
    base = {"nonce": "0x1", "gas": "0x5208", "to": "0x" + "35" * 20, "value": "0xde0b6b3a7640000", "input": "0x",
            "r": "0x" + "1f" * 32, "s": "0x" + "2e" * 32}
    out = [dict(base, type="0x0", gasPrice="0x3b9aca00", v="0x7a69"),
           dict(base, type="0x1", chainId="0x7a69", gasPrice="0x3b9aca00", v="0x1", yParity="0x1",
                accessList=[{"address": "0x" + "aa" * 20, "storageKeys": ["0x" + "00" * 31 + "01"]}]),
           dict(base, type="0x2", chainId="0x7a69", maxPriorityFeePerGas="0x1", maxFeePerGas="0x2", v="0x0",
                yParity="0x0", accessList=[], to=None, input="0x60006000a0"),
           dict(base, type="0x3", chainId="0x7a69", maxPriorityFeePerGas="0x1", maxFeePerGas="0x2", v="0x1",
                yParity="0x1", accessList=[], maxFeePerBlobGas="0x3", blobVersionedHashes=["0x01" + "ab" * 31]),
           dict(base, type="0x4", chainId="0x7a69", maxPriorityFeePerGas="0x1", maxFeePerGas="0x2", v="0x0",
                yParity="0x0", accessList=[], authorizationList=[
                    {"chainId": "0x7a69", "address": "0x" + "bb" * 20, "nonce": "0x2", "yParity": "0x1",
                     "r": "0x" + "3c" * 32, "s": "0x" + "4d" * 32}])]
    for t in out:
        t["hash"] = h(uol_mpt.keccak(ev.encode_tx(t)))
    return out


def receipts(transactions):
    out, used = [], 0
    for i, t in enumerate(transactions):
        used += 21000
        logs = [{"address": "0x" + "cc" * 20, "topics": ["0x" + "dd" * 32], "data": "0x0102"}] if i == 2 else []
        out.append({"type": t["type"], "status": "0x1" if i != 1 else "0x0", "cumulativeGasUsed": hex(used),
                    "logsBloom": "0x" + "00" * 256, "logs": logs, "transactionIndex": hex(i),
                    "transactionHash": t["hash"]})
    return out


def block(transactions, rcpts):
    b = {"parentHash": "0x" + "01" * 32, "sha3Uncles": "0x" + "02" * 32, "miner": "0x" + "03" * 20,
         "stateRoot": "0x" + "04" * 32,
         "transactionsRoot": h(ev.ordered_root([ev.encode_tx(t) for t in transactions])),
         "receiptsRoot": h(ev.ordered_root([ev.encode_receipt(r) for r in rcpts])),
         "logsBloom": "0x" + "00" * 256, "difficulty": "0x0", "number": "0x10", "gasLimit": "0x1c9c380",
         "gasUsed": "0x19a28", "timestamp": "0x6000", "extraData": "0x", "mixHash": "0x" + "05" * 32,
         "nonce": "0x0000000000000000", "baseFeePerGas": "0x7", "withdrawalsRoot": "0x" + "06" * 32,
         "blobGasUsed": "0x20000", "excessBlobGas": "0x0", "parentBeaconBlockRoot": "0x" + "07" * 32,
         "requestsHash": "0x" + "08" * 32, "transactions": transactions}
    b["hash"] = h(uol_mpt.header_hash(b))
    return b


class Proof(unittest.TestCase):
    def setUp(self):
        self.txs = txs()
        self.rcpts = receipts(self.txs)
        self.block = block(self.txs, self.rcpts)

    def test_each_transaction_and_its_receipt_are_proven_from_the_roots(self):
        for i, t in enumerate(self.txs):
            got = ev.check_block(self.block, self.rcpts, t["hash"])
            self.assertEqual(got["index"], i)
            self.assertEqual(got["status"], "reverted" if i == 1 else "success")
            self.assertEqual(got["gas_used"], "21000")
        self.assertEqual(ev.check_block(self.block, self.rcpts, self.txs[2]["hash"])["logs"][0]["data"], "0x0102")

    def refused(self, blk, rcpts, txhash, code):
        with self.assertRaises(ValueError) as ctx:
            ev.check_block(blk, rcpts, txhash)
        self.assertIn(code, str(ctx.exception))

    def test_one_changed_field_is_refused(self):
        t = self.txs[0]["hash"]
        b = copy.deepcopy(self.block)
        b["transactions"][3]["value"] = "0x1"
        self.refused(b, self.rcpts, t, "UOL-PROOF-108")  # its bytes no longer hash to its hash
        b = copy.deepcopy(self.block)
        b["transactions"].pop(4)
        self.refused(b, self.rcpts[:4], t, "UOL-PROOF-108")  # the root no longer rebuilds
        r = copy.deepcopy(self.rcpts)
        r[1]["status"] = "0x1"
        self.refused(self.block, r, t, "UOL-PROOF-109")  # a reverted transaction reported as a success
        r = copy.deepcopy(self.rcpts)
        r[2]["logs"][0]["data"] = "0x0103"
        self.refused(self.block, r, t, "UOL-PROOF-109")
        self.refused(self.block, self.rcpts[:4], t, "UOL-PROOF-109")
        b = copy.deepcopy(self.block)
        b["gasUsed"] = "0x1"
        self.refused(b, self.rcpts, t, "UOL-PROOF-103")
        self.refused(self.block, self.rcpts, "0x" + "99" * 32, "UOL-PROOF-108")

    def test_an_anchor_links_the_block_to_the_verified_one_by_parent_hashes(self):
        # three blocks above ours: the verified one is the top
        chain = [self.block]
        for n in range(3):
            above = copy.deepcopy(block([], []))
            above["number"] = hex(int(chain[-1]["number"], 16) + 1)
            above["parentHash"] = chain[-1]["hash"]
            above.pop("hash")
            above["hash"] = h(uol_mpt.header_hash(above))
            chain.append(above)
        by_number = {int(b["number"], 16): b for b in chain}

        def node(chain_key, urls, method, params, timeout=5.0, network=None):
            if method == "eth_getTransactionByHash":
                return {"result": {"blockNumber": self.block["number"]}}
            if method == "eth_getBlockByNumber":
                return {"result": by_number.get(int(params[0], 16)), "source": urls[0]}
            if method == "eth_getBlockReceipts":
                return {"result": self.rcpts}
            raise AssertionError(method)

        top = chain[-1]
        anchor = {"block_number": str(int(top["number"], 16)), "block_hash": top["hash"], "state_root": top["stateRoot"]}
        with mock.patch.object(ev.uol_rpc, "call_with_fallback", node):
            out = ev.inclusion("eth-devnet", ["http://127.0.0.1:8545"], self.txs[2]["hash"], anchor=anchor)
            self.assertTrue(out["finalized"])
            self.assertEqual(out["verified"][:2], ["light_client", "header_chain"])
            self.assertEqual(out["block"], 16)
            # a node whose chain above the block is not the verified one
            forged = dict(anchor, block_hash="0x" + "ee" * 32)
            with self.assertRaises(ValueError) as ctx:
                ev.inclusion("eth-devnet", ["http://127.0.0.1:8545"], self.txs[2]["hash"], anchor=forged)
            self.assertIn("UOL-PROOF-110", str(ctx.exception))
            # a block after the verified one
            early = dict(anchor, block_number="15")
            with self.assertRaises(ValueError) as ctx:
                ev.inclusion("eth-devnet", ["http://127.0.0.1:8545"], self.txs[2]["hash"], anchor=early)
            self.assertIn("UOL-PROOF-110", str(ctx.exception))


if __name__ == "__main__":
    unittest.main()
