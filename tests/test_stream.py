"""Streams of blocks and events: what one call returns, its cursors and bounds.

The nodes are replaced by small chains held in memory; bitcoind and anvil are
read in tests/test_tx.py, and the mock node in tests/test_e2e.py.
"""

import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "sidecar"))

import uol_rpc  # noqa: E402
import uol_stream as st  # noqa: E402

EVM = {"chain": "eth-devnet", "urls": ["http://e"], "network": "devnet"}
BTC = {"chain": "btc-regtest", "urls": ["http://b"], "network": "regtest"}
SOL = {"chain": "sol-devnet", "urls": ["http://s"], "network": "devnet"}


def h(chain, n, fork=""):
    return "%s-%s%d" % (chain, fork, n)


class Chains:
    """One chain per family, each a list of (hash, parent) by height."""

    def __init__(self, tips):
        self.blocks = {}
        for chain, tip in tips.items():
            self.blocks[chain] = [(h(chain, n), h(chain, n - 1)) for n in range(tip + 1)]
        self.skipped = set()   # Solana slots with no block

    def grow(self, chain, k=1, fork=""):
        for _ in range(k):
            n = len(self.blocks[chain])
            self.blocks[chain].append((h(chain, n, fork), self.blocks[chain][-1][0]))

    def replace_top(self, chain, fork):
        n = len(self.blocks[chain]) - 1
        self.blocks[chain][n] = (h(chain, n, fork), self.blocks[chain][n - 1][0])

    def __call__(self, chain, urls, method, params, timeout=5.0, network=None, verify_identity=True):
        b = self.blocks[chain]
        top = len(b) - 1
        if method == "eth_blockNumber":
            return {"result": hex(top)}
        if method == "eth_getBlockByNumber":
            n = int(params[0], 16)
            if n > top:
                return {"result": None}
            return {"result": {"number": hex(n), "hash": b[n][0], "parentHash": b[n][1], "timestamp": hex(n),
                               "transactions": []}}
        if method == "getblockcount":
            return {"result": top}
        if method == "getblockhash":
            return {"result": b[params[0]][0]}
        if method == "getblockheader":
            n = next(i for i, (hh, _p) in enumerate(b) if hh == params[0])
            return {"result": {"hash": params[0], "height": n, "time": n, "nTx": 1, "previousblockhash": b[n][1]}}
        if method == "getSlot":
            return {"result": top}
        if method == "getBlocks":
            return {"result": [s for s in range(params[0], params[1] + 1) if s not in self.skipped]}
        if method == "getBlock":
            n = params[0]
            return {"result": {"blockhash": b[n][0], "previousBlockhash": b[n][1], "blockTime": n,
                               "parentSlot": n - 1}}
        raise KeyError(method)


class Clock:
    def __init__(self, chains=None, grow=None):
        self.now, self.pauses = 0.0, []
        self.chains, self.grow = chains, grow

    def __call__(self):
        return self.now

    def sleep(self, s):
        self.pauses.append(s)
        self.now += s
        if self.grow and len(self.pauses) == self.grow[0]:
            self.chains.grow(self.grow[1])


def code(fn, *args, **kw):
    try:
        fn(*args, **kw)
    except ValueError as exc:
        return str(exc).split(":")[0]
    raise AssertionError("no refusal")


class Base(unittest.TestCase):
    def setUp(self):
        self.original = uol_rpc.call_with_fallback
        self.chains = Chains({"eth-devnet": 20, "btc-regtest": 10, "sol-devnet": 30})
        uol_rpc.call_with_fallback = self.chains

    def tearDown(self):
        uol_rpc.call_with_fallback = self.original

    def next(self, targets, cursors, opts, wait=0, most=10, clock=None):
        clock = clock or Clock()
        return st.next_items(targets, cursors, opts, wait, most, clock=clock, sleep=clock.sleep)


class Blocks(Base):
    def test_from_a_height_every_family_answers_its_blocks(self):
        for target, start in ((EVM, 18), (BTC, 8), (SOL, 28)):
            with self.subTest(chain=target["chain"]):
                out = self.next([target], [None], {"kind": "blocks", "from": start})
                self.assertEqual([b["height"] for b in out["items"]], list(range(start, start + 3)))
                self.assertEqual(out["items"][0]["chain"], target["chain"])
                self.assertEqual(out["cursors"][0]["next"], start + 3)
                if target is not SOL:
                    self.assertFalse(any(b["reorg"] for b in out["items"]))

    def test_without_from_only_newer_blocks_come_and_the_wait_is_bounded(self):
        clock = Clock()
        out = self.next([EVM], [None], {"kind": "blocks"}, wait=20, clock=clock)
        self.assertEqual(out["items"], [])
        self.assertEqual(clock.pauses, [1, 2, 4, 8, 5])  # never longer than asked
        self.assertEqual(out["cursors"][0]["next"], 21)
        clock = Clock(self.chains, grow=(2, "eth-devnet"))
        out = self.next([EVM], out["cursors"], {"kind": "blocks"}, wait=20, clock=clock)
        self.assertEqual([b["height"] for b in out["items"]], [21])
        self.assertEqual(clock.pauses, [1, 2])

    def test_a_block_whose_parent_changed_is_marked(self):
        out = self.next([BTC], [None], {"kind": "blocks", "from": 9})
        self.assertEqual([b["height"] for b in out["items"]], [9, 10])
        self.chains.replace_top("btc-regtest", "fork")
        self.chains.grow("btc-regtest", 1, "fork")
        # block 11's parent is the new block 10, not the 10 this stream gave
        out = self.next([BTC], out["cursors"], {"kind": "blocks"})
        self.assertEqual([(b["height"], b["reorg"]) for b in out["items"]], [(11, True)])

    def test_solana_skipped_slots_are_skipped(self):
        self.chains.skipped = {26, 27}
        out = self.next([SOL], [None], {"kind": "blocks", "from": 25})
        self.assertEqual([b["height"] for b in out["items"]], [25, 28, 29, 30])

    def test_nodes_take_turns_and_a_call_returns_at_most_what_is_asked(self):
        out = self.next([EVM, BTC], [None, None], {"kind": "blocks", "from": {"eth-devnet": 15, "btc-regtest": 9}},
                        most=3)
        self.assertEqual([(b["chain"][:3], b["height"]) for b in out["items"]],
                         [("eth", 15), ("btc", 9), ("eth", 16), ("btc", 10), ("eth", 17)])
        self.assertEqual([c["next"] for c in out["cursors"]], [18, 11])

    def test_a_node_that_answers_another_block_is_refused(self):
        def liar(chain, urls, method, params, timeout=5.0, network=None, verify_identity=True):
            if method == "eth_getBlockByNumber":
                return {"result": {"number": "0x1", "hash": "x", "parentHash": "y", "timestamp": "0x0"}}
            return self.chains(chain, urls, method, params)
        uol_rpc.call_with_fallback = liar
        self.assertEqual(code(self.next, [EVM], [None], {"kind": "blocks", "from": 5}), "UOL-STREAM-003")


class Events(Base):
    def test_events_come_by_block_and_never_twice(self):
        import uol_abi
        original = uol_abi.events
        asked = []

        def events(chain, urls, address, sig, start, end, timeout=10.0, network=None):
            asked.append((start, end))
            rows = [{"event": "E", "args": {}, "block": b, "tx": "t", "log_index": i}
                    for b in range(start, end + 1) for i in range(2)]
            return {"events": rows}
        uol_abi.events = events
        try:
            opts = {"kind": "events", "address": "0x" + "11" * 20, "event": "event E(uint256 x)", "from": 10}
            out = self.next([EVM], [None], opts, most=5)
            # five asked: blocks 10 and 11 whole (4 events), not half of block 12
            self.assertEqual([(e["block"], e["log_index"]) for e in out["items"]], [(10, 0), (10, 1), (11, 0), (11, 1)])
            self.assertEqual(out["cursors"][0]["next"], 12)
            out = self.next([EVM], out["cursors"], opts, most=50)
            self.assertEqual(out["items"][0]["block"], 12)
            self.assertEqual(asked[1][0], 12)
        finally:
            uol_abi.events = original

    def test_an_events_stream_needs_a_contract_an_event_and_an_evm_chain(self):
        self.assertEqual(code(self.next, [EVM], [None], {"kind": "events"}), "UOL-STREAM-002")
        opts = {"kind": "events", "address": "0x" + "11" * 20, "event": "event E()"}
        self.assertEqual(code(self.next, [BTC], [None], opts), "UOL-STREAM-001")


class Bounds(Base):
    def test_what_is_not_a_stream_is_refused(self):
        self.assertEqual(code(self.next, [EVM], [None], {"kind": "txs"}), "UOL-STREAM-002")
        self.assertEqual(code(self.next, [], [], {"kind": "blocks"}), "UOL-STREAM-002")
        self.assertEqual(code(self.next, [EVM], [None, None], {"kind": "blocks"}), "UOL-STREAM-002")
        self.assertEqual(code(self.next, [EVM], [None], {"kind": "blocks", "from": -1}), "UOL-STREAM-002")
        self.assertEqual(code(self.next, [EVM], [None], {"kind": "blocks", "from": "1"}), "UOL-STREAM-002")
        nowhere = {"chain": "xrp-mainnet", "urls": ["http://x"]}
        self.assertEqual(code(self.next, [nowhere], [None], {"kind": "blocks"}), "UOL-STREAM-001")

    def test_one_call_waits_at_most_thirty_seconds_and_returns_at_most_fifty(self):
        clock = Clock()
        self.next([EVM], [None], {"kind": "blocks"}, wait=999, clock=clock)
        self.assertEqual(sum(clock.pauses), st.MAX_WAIT)
        self.chains.grow("eth-devnet", 80)
        out = self.next([EVM], [None], {"kind": "blocks", "from": 1}, most=999)
        self.assertEqual(len(out["items"]), st.MAX_BATCH)


if __name__ == "__main__":
    unittest.main()
