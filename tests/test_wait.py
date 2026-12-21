"""wait_tx: the waiting loop, its bounds, and what each family's node answers.

The node is replaced here by a script of answers; the real nodes are asked in
tests/test_tx.py (bitcoind and anvil) and the mock node in tests/test_e2e.py.
"""

import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "sidecar"))
import uol_wait as w  # noqa: E402

EVM = "0x" + "ab" * 32
BTC = "cd" * 32
SOL = "5" * 88


class RpcError(Exception):
    def __init__(self, code):
        self.code = code
        super().__init__("rpc error %d" % code)


class Script:
    """Answers by method; each answer is a list consumed one call at a time."""

    def __init__(self, answers):
        self.answers = {k: list(v) for k, v in answers.items()}
        self.calls = []

    def __call__(self, chain, urls, method, params, timeout, network):
        self.calls.append(method)
        queue = self.answers[method]
        value = queue.pop(0) if len(queue) > 1 else queue[0]
        if isinstance(value, Exception):
            raise value
        return value


class Clock:
    def __init__(self):
        self.now = 0.0
        self.pauses = []

    def __call__(self):
        return self.now

    def sleep(self, s):
        self.pauses.append(s)
        self.now += s


def code(fn, *args, **kw):
    try:
        fn(*args, **kw)
    except ValueError as exc:
        return str(exc).split(":")[0]
    raise AssertionError("no refusal")


class Families(unittest.TestCase):
    def setUp(self):
        self.real = w._call
        self.addCleanup(setattr, w, "_call", self.real)

    def use(self, answers):
        w._call = Script(answers)
        return w._call

    def test_evm_mined_failed_pending_unknown(self):
        self.use({"eth_getTransactionReceipt": [{"blockNumber": "0x64", "status": "0x1"}],
                  "eth_blockNumber": ["0x69"]})
        self.assertEqual(w.status("eth-devnet", [], EVM), {"state": "mined", "confirmations": 6, "block": 100})
        self.use({"eth_getTransactionReceipt": [{"blockNumber": "0x64", "status": "0x0"}], "eth_blockNumber": ["0x64"]})
        self.assertEqual(w.status("eth-devnet", [], EVM)["state"], "failed")
        self.use({"eth_getTransactionReceipt": [None], "eth_getTransactionByHash": [{"hash": EVM}]})
        self.assertEqual(w.status("eth-devnet", [], EVM)["state"], "pending")
        self.use({"eth_getTransactionReceipt": [None], "eth_getTransactionByHash": [None]})
        self.assertEqual(w.status("eth-devnet", [], EVM)["state"], "unknown")

    def test_bitcoin_mined_pending_and_not_found(self):
        self.use({"getrawtransaction": [{"confirmations": 3, "blockhash": "00" * 32}],
                  "getblockheader": [{"height": 207}]})
        self.assertEqual(w.status("btc-regtest", [], BTC), {"state": "mined", "confirmations": 3, "block": 207})
        self.use({"getrawtransaction": [{"txid": BTC}]})
        self.assertEqual(w.status("btc-regtest", [], BTC)["state"], "pending")
        self.use({"getrawtransaction": [RpcError(-5)]})
        self.assertEqual(w.status("btc-regtest", [], BTC)["state"], "unknown")

    def test_solana_commitments(self):
        self.use({"getSignatureStatuses": [{"value": [{"slot": 9, "confirmations": 4,
                                                        "confirmationStatus": "confirmed"}]}]})
        self.assertEqual(w.status("sol-devnet", [], SOL)["confirmations"], 4)
        self.use({"getSignatureStatuses": [{"value": [{"slot": 9, "confirmations": None,
                                                        "confirmationStatus": "finalized"}]}]})
        self.assertEqual(w.status("sol-devnet", [], SOL)["confirmations"], w.MAX_CONFIRMATIONS)
        self.use({"getSignatureStatuses": [{"value": [{"slot": 9, "err": {"InstructionError": [0, "x"]},
                                                        "confirmationStatus": "confirmed"}]}]})
        self.assertEqual(w.status("sol-devnet", [], SOL)["state"], "failed")
        self.use({"getSignatureStatuses": [{"value": [None]}]})
        self.assertEqual(w.status("sol-devnet", [], SOL)["state"], "unknown")

    def test_an_unreadable_answer_is_refused_by_code(self):
        self.use({"eth_getTransactionReceipt": [{"blockNumber": "zz"}], "eth_blockNumber": ["0x1"]})
        self.assertEqual(code(w.status, "eth-devnet", [], EVM), "UOL-WAIT-002")

    def test_hashes_are_checked_before_any_node_is_asked(self):
        calls = self.use({})
        self.assertEqual(code(w.status, "eth-devnet", [], "0x1234"), "UOL-WAIT-001")
        self.assertEqual(code(w.status, "btc-regtest", [], EVM), "UOL-WAIT-001")
        self.assertEqual(code(w.status, "sol-devnet", [], "0OIl" * 20), "UOL-WAIT-001")
        self.assertEqual(calls.calls, [])


class Waiting(unittest.TestCase):
    def setUp(self):
        self.real = w._call
        self.addCleanup(setattr, w, "_call", self.real)
        self.clock = Clock()

    def run_wait(self, answers, **kw):
        w._call = Script(answers)
        return w.wait("eth-devnet", [], EVM, sleep=self.clock.sleep, clock=self.clock, **kw)

    def test_it_waits_until_deep_enough_with_growing_pauses(self):
        out = self.run_wait({"eth_getTransactionReceipt": [None, None, {"blockNumber": "0x64", "status": "0x1"}],
                             "eth_getTransactionByHash": [{"hash": EVM}],
                             "eth_blockNumber": ["0x64", "0x65", "0x66"]}, confirmations=3, seconds=600)
        self.assertTrue(out["confirmed"])
        self.assertEqual((out["confirmations"], out["polls"], out["timed_out"]), (3, 5, False))
        self.assertEqual(self.clock.pauses, [1.0, 2.0, 4.0, 8.0])

    def test_a_timeout_is_an_answer_and_never_waits_past_the_bound(self):
        out = self.run_wait({"eth_getTransactionReceipt": [None], "eth_getTransactionByHash": [None]},
                            confirmations=1, seconds=40)
        self.assertFalse(out["confirmed"])
        self.assertTrue(out["timed_out"])
        self.assertEqual(out["state"], "unknown")
        self.assertLessEqual(self.clock.now, 40)
        self.assertEqual(max(self.clock.pauses), w.LAST_PAUSE)
        self.assertEqual(self.clock.pauses[-1], 40 - sum(self.clock.pauses[:-1]))

    def test_a_failed_transaction_ends_the_wait_at_once(self):
        out = self.run_wait({"eth_getTransactionReceipt": [{"blockNumber": "0x64", "status": "0x0"}],
                             "eth_blockNumber": ["0x64"]}, confirmations=6, seconds=600)
        self.assertEqual((out["state"], out["confirmed"], out["polls"]), ("failed", False, 1))
        self.assertEqual(self.clock.pauses, [])

    def test_zero_seconds_is_one_look(self):
        out = self.run_wait({"eth_getTransactionReceipt": [None], "eth_getTransactionByHash": [None]}, seconds=0)
        self.assertEqual((out["polls"], self.clock.pauses), (1, []))

    def test_bounds(self):
        self.assertEqual(code(w.wait, "eth-devnet", [], EVM, 0), "UOL-WAIT-001")
        self.assertEqual(code(w.wait, "eth-devnet", [], EVM, 1001), "UOL-WAIT-001")
        self.assertEqual(code(w.wait, "eth-devnet", [], EVM, True), "UOL-WAIT-001")
        self.assertEqual(code(w.wait, "eth-devnet", [], EVM, 1, 3601), "UOL-WAIT-001")
        self.assertEqual(code(w.wait, "eth-devnet", [], EVM, 1, -1), "UOL-WAIT-001")


if __name__ == "__main__":
    unittest.main()
