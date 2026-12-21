"""Key rotation: the proof that two keys sign "old to new", and the sweep.

The proofs are made and checked offline here, on every family. The sweeps are
built against a script of node answers; bitcoind and anvil check the real thing
in tests/test_tx.py (bitcoind's own verifymessage and signmessagewithprivkey,
anvil's own eth_sign).
"""

import base64
import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "sidecar"))

import uol_btc  # noqa: E402
import uol_rotate as r  # noqa: E402
import uol_rpc  # noqa: E402
import uol_sol  # noqa: E402
import uol_tx  # noqa: E402

A = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
J = "test test test test test test test test test test test junk"
CASES = [
    ("btc-regtest", {}, "bip137", 39),
    ("btc-regtest", {"to_path": "m/86'/1'/0'/0/0"}, "bip137", 39),
    ("btc-regtest", {"from_path": "m/86'/1'/0'/0/0"}, "uol-bip340-taproot", None),
    ("ltc-testnet", {}, "bip137", 39),
    ("doge-testnet", {}, "bip137", 31),
    ("eth-devnet", {}, "eip191", None),
    ("polygon-mainnet", {}, "eip191", None),
    ("sol-devnet", {}, "ed25519", None),
]


def code(fn, *args, **kw):
    try:
        fn(*args, **kw)
    except ValueError as exc:
        return str(exc).split(":")[0]
    raise AssertionError("no refusal")


class Proof(unittest.TestCase):
    def test_every_family_signs_and_verifies(self):
        for chain, opts, scheme, header in CASES:
            with self.subTest(chain=chain, opts=opts):
                proof = r.prove(A, J, chain, opts)
                self.assertEqual(proof["scheme"], scheme)
                self.assertTrue(proof["statement"].startswith("UOL key rotation v1\nchain: %s\n" % chain))
                self.assertEqual(r.verify(proof)["valid"], True, r.verify(proof))
                if header is not None:
                    self.assertIn(base64.b64decode(proof["old_signature"])[0], range(header, header + 4))

    def test_the_new_key_signs_in_its_own_kind(self):
        proof = r.prove(A, J, "btc-regtest", {"to_path": "m/86'/1'/0'/0/0"})
        self.assertEqual((proof["scheme"], proof["new_scheme"]), ("bip137", "uol-bip340-taproot"))
        self.assertTrue(r.verify(proof)["valid"])

    def test_a_changed_proof_does_not_hold(self):
        for chain, opts, _scheme, _h in CASES:
            proof = r.prove(A, J, chain, opts)
            other = r.prove(J, A, chain, {})
            with self.subTest(chain=chain):
                # swapped addresses: the statement no longer matches
                self.assertFalse(r.verify(dict(proof, to=proof["from"]))["valid"])
                # a statement rewritten to match another destination: no signature over it
                forged = dict(proof, to=other["to"], statement=r.statement(proof["chain"], proof["from"], other["to"]))
                self.assertFalse(r.verify(forged)["valid"])
                # the two signatures swapped
                swapped = dict(proof, old_signature=proof["new_signature"], new_signature=proof["old_signature"])
                if proof["scheme"] == proof.get("new_scheme"):
                    self.assertFalse(r.verify(swapped)["valid"])
                # another chain of the same family
                if chain == "eth-devnet":
                    self.assertFalse(r.verify(dict(proof, chain="bnb-mainnet"))["valid"])

    def test_a_proof_that_is_not_one_is_refused(self):
        self.assertEqual(code(r.verify, "text"), "UOL-ROTATE-002")
        self.assertEqual(code(r.verify, {"statement": "x"}), "UOL-ROTATE-002")
        proof = r.prove(A, J, "eth-devnet")
        self.assertEqual(code(r.verify, dict(proof, chain="nowhere-mainnet")), "UOL-ROTATE-002")
        self.assertEqual(code(r.verify, dict(proof, old_signature="0x" + "00" * 5000)), "UOL-ROTATE-002")
        # garbage in a signature field is an invalid proof, not a crash
        self.assertFalse(r.verify(dict(proof, old_signature="zz"))["valid"])
        btc = r.prove(A, J, "btc-regtest")
        self.assertFalse(r.verify(dict(btc, old_signature="!!"))["valid"])
        self.assertFalse(r.verify(dict(btc, old_signature=base64.b64encode(b"\x50" + bytes(64)).decode()))["valid"])

    def test_the_same_key_is_not_a_rotation(self):
        self.assertEqual(code(r.prove, A, A, "eth-devnet"), "UOL-ROTATE-004")

    def test_the_proof_holds_no_secret(self):
        import uol_crypto
        proof = r.prove(A, J, "btc-regtest")
        priv, _ = uol_crypto.bip32_derive(uol_crypto.mnemonic_to_seed(A), proof["from_path"])
        text = repr(proof)
        self.assertNotIn(priv.hex(), text)
        self.assertNotIn("abandon", text)


class Node:
    """Answers by method, and records what was asked."""

    def __init__(self, answers):
        self.answers, self.calls = answers, []

    def __call__(self, chain, urls, method, params, timeout=5.0, network=None, verify_identity=True):
        self.calls.append((method, params))
        value = self.answers[method]
        return {"result": value(params) if callable(value) else value}


class Sweep(unittest.TestCase):
    def setUp(self):
        self.original = uol_rpc.call_with_fallback

    def tearDown(self):
        uol_rpc.call_with_fallback = self.original

    def evm(self, balance, code="0x"):
        node = Node({
            "eth_chainId": "0x7a69", "eth_getTransactionCount": "0x0", "eth_estimateGas": "0x5208",
            "eth_getBlockByNumber": {"baseFeePerGas": hex(10 ** 9)}, "eth_getCode": code,
            "eth_getBalance": hex(balance),
        })
        uol_rpc.call_with_fallback = node
        return node

    def test_an_evm_sweep_sends_the_balance_less_the_most_the_fee_can_be(self):
        self.evm(10 ** 18)
        to = r.prove(A, J, "eth-devnet")["to"]
        out = uol_tx.build("eth-devnet", A, {"to": to, "value": "all"}, ["http://127.0.0.1:8545"])
        max_fee = 2 * 10 ** 9 + 10 ** 9
        self.assertEqual((out["gas"], out["sweep"]), (21000, True))
        self.assertEqual(int(out["value"]), 10 ** 18 - 21000 * max_fee)
        self.assertEqual(int(out["left_behind_at_most"]), 21000 * (max_fee - 10 ** 9))

    def test_an_evm_sweep_is_a_plain_transfer_to_an_account(self):
        self.evm(10 ** 18, code="0x6000")
        to = r.prove(A, J, "eth-devnet")["to"]
        self.assertEqual(code(uol_tx.build, "eth-devnet", A, {"to": to, "value": "all"}, ["http://x"]),
                         "UOL-ROTATE-003")
        self.evm(10 ** 18)
        self.assertEqual(code(uol_tx.build, "eth-devnet", A, {"to": to, "value": "all", "data": "0x01"}, ["http://x"]),
                         "UOL-ROTATE-003")
        self.evm(1000)
        self.assertEqual(code(uol_tx.build, "eth-devnet", A, {"to": to, "value": "all"}, ["http://x"]),
                         "UOL-ROTATE-001")

    def test_a_bitcoin_sweep_spends_every_output_with_no_change(self):
        proof = r.prove(A, J, "btc-regtest")
        utxos = [{"txid": "%064x" % (i + 1), "vout": i, "amount": a} for i, a in enumerate((0.1, 0.25, 0.0001))]
        node = Node({"getblockchaininfo": {"chain": "regtest"}, "scantxoutset": {"unspents": utxos}})
        uol_rpc.call_with_fallback = node
        out = uol_btc.build(A, "btc-regtest", {"to": proof["to"], "amount": "all", "fee": 3000}, ["http://x"])
        self.assertEqual((out["inputs"], out["outputs"], out["sweep"]), (3, 1, True))
        self.assertEqual(int(out["value"]), 10_000_000 + 25_000_000 + 10_000 - 3000)
        node.answers["scantxoutset"] = {"unspents": [{"txid": "%064x" % 9, "vout": 0, "amount": 0.00002}]}
        self.assertEqual(code(uol_btc.build, A, "btc-regtest", {"to": proof["to"], "amount": "all", "fee": 1500},
                              ["http://x"]), "UOL-ROTATE-001")

    def test_a_solana_sweep_closes_the_account(self):
        import uol_crypto
        proof = r.prove(A, J, "sol-devnet")
        node = Node({"getGenesisHash": "local", "getLatestBlockhash": {"value": {"blockhash": uol_crypto.b58encode(bytes(range(32)))}},
                     "getFeeForMessage": {"value": 5000}, "getBalance": {"value": 2_000_000}})
        uol_rpc.call_with_fallback = node
        out = uol_sol.build(A, "sol-devnet", {"to": proof["to"], "amount": "all"}, ["http://x"])
        self.assertEqual((int(out["value"]), out["sweep"]), (2_000_000 - 5000, True))
        node.answers["getBalance"] = {"value": 4000}
        self.assertEqual(code(uol_sol.build, A, "sol-devnet", {"to": proof["to"], "amount": "all"}, ["http://x"]),
                         "UOL-ROTATE-001")

    def test_rotate_signs_the_sweep_from_the_old_key_to_the_new(self):
        self.evm(10 ** 18)
        out = r.rotate(J, J, "eth-devnet", {"from_path": "m/44'/60'/0'/0/8", "to_path": "m/44'/60'/0'/0/9"},
                       ["http://x"])
        self.assertEqual(out["tx"]["from"], out["proof"]["from"])
        self.assertEqual(out["tx"]["to"], out["proof"]["to"])
        self.assertTrue(r.verify(out["proof"])["valid"])


if __name__ == "__main__":
    unittest.main()
