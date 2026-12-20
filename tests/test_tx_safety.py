"""Transaction safety: fee bounds, and a simulation before anything is sent.

The node calls are replaced by a fake that answers the methods these paths use,
so each refusal is shown to happen before the call that would send or sign.
The real-node proofs (tests/test_tx.py, tests/test_sol.py) run the same paths
against bitcoind, anvil and solana-test-validator.
"""

import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "sidecar"))

import uol_btc
import uol_rpc
import uol_sol
import uol_tx

HARDHAT = "test " * 11 + "junk"
ANVIL_1 = "0x70997970C51812dc3A010C7d01b50e0d17dc79C8"


class FakeNode:
    def __init__(self, answers):
        self.answers = answers
        self.calls = []

    def call(self, chain, urls, method, params, **kwargs):
        self.calls.append(method)
        answer = self.answers[method]
        if isinstance(answer, Exception):
            raise answer
        return {"result": answer(params) if callable(answer) else answer, "source": urls[0], "provenance": []}

    def send(self, chain, urls, method, params, **kwargs):
        self.calls.append(method)
        return {"result": "sent", "source": urls[0], "provenance": []}


def code(fn, *args, **kwargs):
    try:
        fn(*args, **kwargs)
    except ValueError as exc:
        return str(exc).split(":", 1)[0]
    raise AssertionError("expected a refusal")


class BitcoinFees(unittest.TestCase):
    def test_vsize_is_weight_over_four(self):
        # 1 input P2WPKH, 2 outputs: about 110 base bytes and 220 total
        self.assertEqual(uol_btc.vsize_of(110, 220), (3 * 110 + 220 + 3) // 4)

    def test_floor_ceiling_and_amount(self):
        self.assertEqual(code(uol_btc.check_fee, 50, 100000, 141, {}), "UOL-FEE-001")
        self.assertEqual(code(uol_btc.check_fee, 200000, 10 ** 8, 141, {}), "UOL-FEE-002")
        uol_btc.check_fee(200000, 10 ** 8, 141, {"max_fee_rate": 2000})
        self.assertEqual(code(uol_btc.check_fee, 5000, 4000, 141, {}), "UOL-FEE-003")
        uol_btc.check_fee(5000, 4000, 141, {"allow_fee_above_amount": True})
        uol_btc.check_fee(2000, 100000, 141, {})


class BitcoinSimulation(unittest.TestCase):
    def test_a_rejected_transaction_is_never_sent(self):
        node = FakeNode({
            "getblockchaininfo": {"chain": "regtest"},
            "testmempoolaccept": [{"txid": "00", "allowed": False, "reject-reason": "bad-txns-inputs-missingorspent"}],
        })
        with mock.patch.object(uol_rpc, "call_with_fallback", node.call), \
                mock.patch.object(uol_rpc, "send_with_mesh", node.send):
            self.assertEqual(code(uol_btc.send_raw, ["http://127.0.0.1:18443"], "00", "btc-regtest"), "UOL-SIM-001")
        self.assertNotIn("sendrawtransaction", node.calls)

    def test_an_accepted_transaction_is_sent_and_says_it_was_simulated(self):
        node = FakeNode({
            "getblockchaininfo": {"chain": "regtest"},
            "testmempoolaccept": [{"txid": "ab", "allowed": True}],
            "getmempoolentry": {"vsize": 141},
            "getrawtransaction": {},
        })
        with mock.patch.object(uol_rpc, "call_with_fallback", node.call), \
                mock.patch.object(uol_rpc, "send_with_mesh", node.send):
            out = uol_btc.send_raw(["http://127.0.0.1:18443"], "00", "btc-regtest")
        self.assertTrue(out["simulated"])
        self.assertLess(node.calls.index("testmempoolaccept"), node.calls.index("sendrawtransaction"))


class SolanaSimulation(unittest.TestCase):
    def test_a_failing_simulation_is_never_sent(self):
        node = FakeNode({"simulateTransaction": {"value": {"err": {"InstructionError": [0, "Custom"]},
                                                           "logs": ["Program 1111 failed"]}}})
        with mock.patch.object(uol_rpc, "call_with_fallback", node.call), \
                mock.patch.object(uol_rpc, "send_with_mesh", node.send), \
                mock.patch.object(uol_sol, "cluster_of", lambda *a, **k: "devnet"):
            self.assertEqual(code(uol_sol.send_raw, ["http://127.0.0.1:8899"], "AA==", "sol-devnet"), "UOL-SIM-002")
        self.assertNotIn("sendTransaction", node.calls)


class EvmFeesAndSimulation(unittest.TestCase):
    def node(self, **extra):
        answers = {
            "eth_chainId": "0x7a69",
            "eth_getTransactionCount": "0x0",
            "eth_estimateGas": "0x5208",
            "eth_getBlockByNumber": {"baseFeePerGas": hex(10 ** 9), "number": "0x1"},
            "eth_call": "0x",
        }
        answers.update(extra)
        return FakeNode(answers)

    def sign(self, node, tx):
        with mock.patch.object(uol_rpc, "call_with_fallback", node.call):
            return uol_tx.sign_evm_eip1559(HARDHAT, "eth-devnet", tx, ["http://127.0.0.1:8545"])

    def test_an_ordinary_transfer_signs(self):
        out = self.sign(self.node(), {"to": ANVIL_1, "value": 1})
        self.assertTrue(out["raw_tx"].startswith("0x02"))

    def test_a_fee_typed_in_ether_is_refused(self):
        tx = {"to": ANVIL_1, "value": 1, "max_fee": 10 ** 18}
        self.assertEqual(code(self.sign, self.node(), tx), "UOL-FEE-004")
        tx["max_fee_total"] = 10 ** 23
        self.sign(self.node(), tx)

    def test_a_revert_is_refused_before_signing(self):
        reverting = RuntimeError("node error: execution reverted")
        self.assertEqual(code(self.sign, self.node(eth_estimateGas=reverting), {"to": ANVIL_1, "value": 1}),
                         "UOL-SIM-003")
        self.assertEqual(code(self.sign, self.node(eth_call=reverting), {"to": ANVIL_1, "value": 1, "gas": 21000}),
                         "UOL-SIM-003")


if __name__ == "__main__":
    unittest.main()
