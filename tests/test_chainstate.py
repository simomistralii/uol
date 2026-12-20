"""tip, reorg and health against fake chains, one per endpoint.

Each fake endpoint holds a list of block hashes (its chain). The real-node proof
(tests/test_tx.py) reorganises a regtest chain with invalidateblock and has
reorg() measure the depth.
"""

import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "sidecar"))

import uol_chainstate as cs  # noqa: E402
import uol_rpc  # noqa: E402

A = "http://127.0.0.1:18443"
B = "http://127.0.0.1:18444"
C = "http://127.0.0.1:18445"


def chain(prefix, n, start=0):
    return ["%s%062d" % (prefix, h) for h in range(start, start + n)]


class Fake:
    def __init__(self, chains, evm=False, syncing=()):
        self.chains = chains  # url -> list of hashes, or an Exception
        self.evm = evm
        self.syncing = set(syncing)

    def __call__(self, url, method, params, timeout=5.0, rpc_id=1):
        c = self.chains[url]
        if isinstance(c, Exception):
            raise c
        if method == "getblockcount":
            return len(c) - 1
        if method == "getblockhash":
            h = int(params[0])
            if h >= len(c):
                raise RuntimeError("Block height out of range")
            return c[h]
        if method == "getblockchaininfo":
            return {"initialblockdownload": url in self.syncing}
        if method == "eth_blockNumber":
            return hex(len(c) - 1)
        if method == "eth_getBlockByNumber":
            h = int(params[0], 16)
            return {"hash": "0x" + c[h]} if h < len(c) else None
        if method == "eth_syncing":
            return {"currentBlock": "0x1"} if url in self.syncing else False
        raise AssertionError(method)


def run(fake, fn, *args):
    with mock.patch.object(uol_rpc, "rpc_call", fake):
        return fn(*args)


class Reorg(unittest.TestCase):
    def test_no_reorg_is_depth_zero_even_after_new_blocks(self):
        base = chain("aa", 100)
        rec = run(Fake({A: base}), cs.tip, "btc-regtest", [A])
        self.assertEqual(rec["height"], 99)
        self.assertEqual(len(rec["hashes"]), cs.WINDOW)
        out = run(Fake({A: base + chain("bb", 5, 100)}), cs.reorg, "btc-regtest", [A], rec)
        self.assertEqual((out["reorged"], out["depth"], out["common_height"]), (False, 0, 99))

    def test_a_three_block_reorg_is_measured(self):
        base = chain("aa", 100)
        rec = run(Fake({A: base}), cs.tip, "btc-regtest", [A])
        fork = base[:97] + chain("cc", 5, 97)  # blocks 97, 98, 99 replaced, then two more
        out = run(Fake({A: fork}), cs.reorg, "btc-regtest", [A], rec)
        self.assertEqual((out["reorged"], out["depth"], out["common_height"]), (True, 3, 96))
        self.assertEqual(out["height"], 101)

    def test_a_shorter_new_chain_still_counts(self):
        base = chain("aa", 100)
        rec = run(Fake({A: base}), cs.tip, "btc-regtest", [A])
        out = run(Fake({A: base[:95]}), cs.reorg, "btc-regtest", [A], rec)
        self.assertEqual((out["reorged"], out["depth"]), (True, 5))

    def test_deeper_than_the_window(self):
        base = chain("aa", 100)
        rec = run(Fake({A: base}), cs.tip, "btc-regtest", [A])
        out = run(Fake({A: base[:50] + chain("dd", 60, 50)}), cs.reorg, "btc-regtest", [A], rec)
        self.assertTrue(out["reorged"] and out["beyond_window"])
        self.assertGreaterEqual(out["depth"], cs.WINDOW)

    def test_evm_reads_the_same_way(self):
        base = chain("aa", 40)
        rec = run(Fake({A: base}, evm=True), cs.tip, "eth-devnet", [A])
        out = run(Fake({A: base[:38] + chain("ee", 3, 38)}, evm=True), cs.reorg, "eth-devnet", [A], rec)
        self.assertEqual((out["reorged"], out["depth"]), (True, 2))

    def test_solana_and_a_bad_record_are_refused(self):
        with self.assertRaises(ValueError) as ctx:
            cs.reorg("sol-devnet", [A], {"height": 1, "hashes": {}})
        self.assertIn("UOL-REORG-001", str(ctx.exception))
        for bad in ({}, {"height": 5, "hashes": {"4": "x"}}, {"height": "x", "hashes": {}}):
            with self.assertRaises(ValueError) as ctx:
                run(Fake({A: chain("aa", 10)}), cs.reorg, "btc-regtest", [A], bad)
            self.assertIn("UOL-REORG-002", str(ctx.exception))

    def test_the_first_endpoint_that_answers_is_used(self):
        base = chain("aa", 20)
        rec = run(Fake({A: RuntimeError("down"), B: base}), cs.tip, "btc-regtest", [A, B])
        self.assertEqual(rec["source"], B)


class Health(unittest.TestCase):
    def states(self, fake, chain_key="btc-regtest", urls=(A, B, C)):
        out = run(fake, cs.health, chain_key, list(urls))
        return [n["state"] for n in out["nodes"]], out

    def test_all_healthy(self):
        base = chain("aa", 50)
        states, out = self.states(Fake({A: base, B: base, C: base[:49]}))
        self.assertEqual(states, ["healthy"] * 3)
        self.assertEqual(out["healthy"], 3)

    def test_lagging_forked_and_unreachable(self):
        base = chain("aa", 50)
        forked = base[:40] + chain("ff", 10, 40)
        states, _ = self.states(Fake({A: base, B: forked, C: RuntimeError("connection refused")}))
        self.assertEqual(states, ["forked", "forked", "unreachable"])  # one against one: a tie
        states, _ = self.states(Fake({A: base, B: base, C: forked}))
        self.assertEqual(states, ["healthy", "healthy", "forked"])
        states, _ = self.states(Fake({A: base, B: base, C: base[:45]}))
        self.assertEqual(states, ["healthy", "healthy", "lagging"])

    def test_a_syncing_node_is_lagging(self):
        base = chain("aa", 50)
        states, _ = self.states(Fake({A: base, B: base}, syncing={B}), urls=(A, B))
        self.assertEqual(states, ["healthy", "lagging"])
        states, _ = self.states(Fake({A: base, B: base}, evm=True, syncing={A}), "eth-devnet", (A, B))
        self.assertEqual(states, ["lagging", "healthy"])


if __name__ == "__main__":
    unittest.main()
