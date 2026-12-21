"""Bitcoin headers from a checkpoint (sidecar/uol_headers.py).

The difficulty rules are checked against Bitcoin Core's own unit tests
(src/test/pow_tests.cpp: get_next_work and its limits, PermittedDifficultyTransition).
Header chains are ground here on regtest's target and served by fake endpoints,
one of which lies in each of the ways a node can; the real-node proof
(tests/test_tx.py) runs on bitcoind.
"""

import hashlib
import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "sidecar"))

import uol_headers as hd  # noqa: E402
import uol_rpc  # noqa: E402
import uol_spv  # noqa: E402

MAIN = hd.NETWORKS["mainnet"]
REG = hd.NETWORKS["regtest"]
T3 = hd.NETWORKS["testnet3"]
LIMIT_BITS = 0x207FFFFF


def dsha(b):
    return hashlib.sha256(hashlib.sha256(b).digest()).digest()


class CoreVectors(unittest.TestCase):
    """src/test/pow_tests.cpp, case by case."""

    def test_get_next_work(self):
        self.assertEqual(hd.retarget(0x1D00FFFF, 1262152739, 1261130161, MAIN), 0x1D00D86A)
        self.assertTrue(hd.permitted(32256, 0x1D00FFFF, 0x1D00D86A, MAIN))

    def test_get_next_work_pow_limit(self):
        self.assertEqual(hd.retarget(0x1D00FFFF, 1233061996, 1231006505, MAIN), 0x1D00FFFF)
        self.assertTrue(hd.permitted(2016, 0x1D00FFFF, 0x1D00FFFF, MAIN))

    def test_get_next_work_lower_limit_actual(self):
        self.assertEqual(hd.retarget(0x1C05A3F4, 1279297671, 1279008237, MAIN), 0x1C0168FD)
        self.assertTrue(hd.permitted(68544, 0x1C05A3F4, 0x1C0168FD, MAIN))
        self.assertFalse(hd.permitted(68544, 0x1C05A3F4, 0x1C0168FD - 1, MAIN))

    def test_get_next_work_lower_limit_rounding(self):
        self.assertEqual(hd.retarget(0x1C05A3F5, 1279297671, 1279297671 - hd.TIMESPAN // 4, MAIN), 0x1C0168FD)
        self.assertTrue(hd.permitted(68544, 0x1C05A3F5, 0x1C0168FD, MAIN))

    def test_get_next_work_negative_actual(self):
        self.assertEqual(hd.retarget(0x1C05A3F4, 1279008237, 1279297671, MAIN), 0x1C0168FD)

    def test_get_next_work_upper_limit_actual(self):
        self.assertEqual(hd.retarget(0x1C387F6F, 1269211443, 1263163443, MAIN), 0x1D00E1FD)
        self.assertTrue(hd.permitted(46368, 0x1C387F6F, 0x1D00E1FD, MAIN))
        self.assertFalse(hd.permitted(46368, 0x1C387F6F, 0x1D00E1FD + 1, MAIN))

    def test_get_next_work_first_block_time(self):
        # two periods of evenly spaced blocks: the window starts at the first
        # block's own time, not its median time past
        chain = {i: {"time": 1269211443 + i * hd.SPACING, "bits": 0x1C05A3F4} for i in range(2 * hd.INTERVAL)}
        self.assertEqual(hd.next_bits(chain, 2 * hd.INTERVAL, 0, MAIN), 0x1C05A33C)

    def test_no_retarget_inside_a_period(self):
        self.assertTrue(hd.permitted(100, 0x1C05A3F4, 0x1C05A3F4, MAIN))
        self.assertFalse(hd.permitted(100, 0x1C05A3F4, 0x1C05A3F5, MAIN))

    def test_compact_round_trips(self):
        for bits in (0x1D00FFFF, 0x1C0168FD, 0x1D00E1FD, 0x207FFFFF, 0x1E0377AE, 0x1C05A3F4):
            self.assertEqual(hd.compact(uol_spv.target_of(bits)), bits)


class TestnetRules(unittest.TestCase):
    def test_twenty_minutes_late_is_minimum_difficulty(self):
        hard, easy = 0x1C05A3F4, hd.compact(T3["limit"])
        chain = {i: {"time": 1000 + i * 600, "bits": hard} for i in range(2016, 2030)}
        self.assertEqual(hd.next_bits(chain, 2030, chain[2029]["time"] + 1201, T3), easy)
        self.assertEqual(hd.next_bits(chain, 2030, chain[2029]["time"] + 1200, T3), hard)
        # after a minimum-difficulty block, the next on time goes back to the real bits
        chain[2030] = {"time": chain[2029]["time"] + 1201, "bits": easy}
        self.assertEqual(hd.next_bits(chain, 2031, chain[2030]["time"] + 60, T3), hard)

    def test_testnet4_retargets_from_the_first_block_of_the_period(self):
        t4 = hd.NETWORKS["testnet4"]
        easy = hd.compact(t4["limit"])
        # the period's last block was mined at minimum difficulty; testnet4 keeps the real one
        self.assertEqual(hd.retarget(easy, 1279297671, 1279008237, t4, first_bits=0x1C05A3F4), 0x1C0168FD)
        self.assertEqual(hd.retarget(easy, 1279297671, 1279008237, T3, first_bits=0x1C05A3F4),
                         hd.retarget(easy, 1279297671, 1279008237, T3))


# ---------------------------------------------------------------- fake nodes

def header(prev: str, n: int, t: int, bits: int = LIMIT_BITS, salt: bytes = b"") -> bytes:
    """A regtest header ground until it meets its target."""
    root = dsha(b"root" + n.to_bytes(4, "big") + salt)
    base = (0x20000000).to_bytes(4, "little") + bytes.fromhex(prev)[::-1] + root + t.to_bytes(4, "little") + \
        bits.to_bytes(4, "little")
    target = uol_spv.target_of(bits)
    for nonce in range(1 << 20):
        raw = base + nonce.to_bytes(4, "little")
        if int.from_bytes(dsha(raw), "little") <= target:
            return raw
    raise AssertionError("no nonce")


def build(n: int, start_time: int = 1_700_000_000, fork_at: int | None = None, salt: bytes = b"",
          base: list | None = None, edit=None) -> list:
    """Headers 0..n-1; with `base` and `fork_at`, the same up to fork_at - 1."""
    out = list(base[:fork_at]) if base and fork_at else []
    while len(out) < n:
        i = len(out)
        prev = dsha(out[-1])[::-1].hex() if out else "00" * 32
        t, bits = start_time + i * 600, LIMIT_BITS
        if edit:
            t, bits = edit(i, t, bits)
        out.append(header(prev, i, t, bits, salt if fork_at is None or i >= fork_at else b""))
    return out


def node(headers: list):
    hashes = [dsha(h)[::-1].hex() for h in headers]

    def rpc(method, params):
        if method == "getbestblockhash":
            return hashes[-1]
        if method == "getblockheader":
            at = hashes.index(params[0])
            return {"height": at} if params[1] else headers[at].hex()
        if method == "getblockhash":
            return hashes[params[0]]
        raise AssertionError(method)
    return rpc, hashes


def serve(nodes: dict):
    def call(chain, urls, method, params, **kw):
        return {"result": nodes[urls[0]](method, params), "source": urls[0]}
    return call


NOW = 1_700_000_000 + 600 * 400


class BestChain(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.honest = build(40)
        rpc, cls.hashes = node(cls.honest)
        cls.rpc = staticmethod(rpc)
        cls.cp = {"height": 10, "hash": cls.hashes[10]}

    def best(self, nodes, cp=None):
        with mock.patch.object(uol_rpc, "call_with_fallback", serve(nodes)):
            return hd.best_chain("btc-regtest", list(nodes), cp or self.cp, now=NOW)

    def test_an_honest_chain_from_the_checkpoint(self):
        out = self.best({"http://a:1": self.rpc})
        self.assertEqual((out["height"], out["tip"], out["rules"]), (39, self.hashes[39], "regtest"))
        self.assertTrue(out["agree"])
        self.assertEqual(int(out["work"], 16), 29 * hd.work(LIMIT_BITS))

    def test_the_most_work_wins_over_a_shorter_honest_node(self):
        behind, _ = node(self.honest[:30])
        out = self.best({"http://behind:1": behind, "http://a:1": self.rpc})
        self.assertEqual(out["tip"], self.hashes[39])
        self.assertFalse(out["agree"])
        self.assertEqual([e["ok"] for e in out["endpoints"]], [True, True])

    def test_a_longer_chain_off_the_checkpoint_is_set_aside(self):
        other, _ = node(build(60, fork_at=5, base=self.honest, salt=b"x"))
        out = self.best({"http://liar:1": other, "http://a:1": self.rpc})
        self.assertEqual(out["tip"], self.hashes[39])
        liar = out["endpoints"][0]
        self.assertFalse(liar["ok"])
        self.assertIn("not the checkpoint", liar["reason"])
        self.assertEqual(liar["endpoint"], "liar:1")

    def test_a_fork_above_the_checkpoint_with_more_work_wins(self):
        longer, lhashes = node(build(45, fork_at=30, base=self.honest, salt=b"y"))
        out = self.best({"http://a:1": self.rpc, "http://b:1": longer})
        self.assertEqual(out["tip"], lhashes[44])

    def test_wrong_bits_are_refused(self):
        bad = build(40, edit=lambda i, t, b: (t, 0x207FFFFE if i == 20 else b))
        rpc, _ = node(bad)
        with self.assertRaises(ValueError) as ctx:
            self.best({"http://bad:1": rpc}, {"height": 10, "hash": dsha(bad[10])[::-1].hex()})
        self.assertIn("UOL-SPV-008", str(ctx.exception))
        self.assertIn("block 20 asks for bits", str(ctx.exception))

    def test_a_time_before_the_median_is_refused(self):
        bad = build(40, edit=lambda i, t, b: (t - 600 * 8 if i == 25 else t, b))
        rpc, _ = node(bad)
        with self.assertRaises(ValueError) as ctx:
            self.best({"http://bad:1": rpc}, {"height": 10, "hash": dsha(bad[10])[::-1].hex()})
        self.assertIn("median", str(ctx.exception))

    def test_a_time_far_ahead_of_the_clock_is_refused(self):
        bad = build(40, edit=lambda i, t, b: (NOW + 3 * 3600 if i == 39 else t, b))
        rpc, _ = node(bad)
        with self.assertRaises(ValueError) as ctx:
            self.best({"http://bad:1": rpc}, {"height": 10, "hash": dsha(bad[10])[::-1].hex()})
        self.assertIn("two hours", str(ctx.exception))

    def test_a_header_that_is_not_what_was_named_is_refused(self):
        def lying(method, params):
            out = self.rpc(method, params)
            if method == "getblockheader" and not params[1] and params[0] == self.hashes[30]:
                return self.honest[31].hex()
            return out
        with self.assertRaises(ValueError) as ctx:
            self.best({"http://bad:1": lying})
        self.assertIn("UOL-SPV-008", str(ctx.exception))
        self.assertIn("does not hash", str(ctx.exception))

    def test_checkpoint_shapes(self):
        for cp in (None, {}, {"height": -1, "hash": "00" * 32}, {"height": 1, "hash": "zz"},
                   {"height": True, "hash": "00" * 32}, {"height": 1, "hash": "00" * 32, "x": 1}):
            with self.assertRaises(ValueError) as ctx:
                hd.check_checkpoint(cp)
            self.assertIn("UOL-SPV-007", str(ctx.exception))

    def test_a_node_below_the_checkpoint(self):
        with self.assertRaises(ValueError) as ctx:
            self.best({"http://a:1": self.rpc}, {"height": 100, "hash": "00" * 32})
        self.assertIn("below the checkpoint", str(ctx.exception))

    def test_too_many_headers(self):
        with mock.patch.object(hd, "MAX_HEADERS", 20):
            with self.assertRaises(ValueError) as ctx:
                self.best({"http://a:1": self.rpc})
        self.assertIn("newer checkpoint", str(ctx.exception))

    def test_credentials_never_appear_in_the_answer(self):
        out = self.best({"http://user:secret@a:1/wallet/x": self.rpc})
        self.assertEqual(out["endpoints"][0]["endpoint"], "a:1")
        self.assertNotIn("secret", repr(out))


class InTheLanguage(unittest.TestCase):
    def test_the_third_argument_is_a_checkpoint_or_refused(self):
        import subprocess
        import tempfile
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        binary = next((os.path.join(root, "target", p, "uol") for p in ("release", "debug")
                       if os.path.exists(os.path.join(root, "target", p, "uol"))), None)
        if binary is None:
            self.skipTest("build first: cargo build")
        src = ('mode read\n'
               'node btc = rpc("http://127.0.0.1:1") chain "btc-regtest" network "regtest"\n'
               'let good = {"checkpoint": {"height": 5, "hash": "%s"}}\n'
               'try\n  let q = inclusion(btc, "%s", good)\ncatch e\n  print("good: " + e["code"])\nend\n'
               'let p = inclusion(btc, "%s", {"anything": 1})\n' % ("ab" * 32, "00" * 32, "00" * 32))
        with tempfile.NamedTemporaryFile("w", suffix=".uol", delete=False) as fh:
            fh.write(src)
        try:
            proc = subprocess.run([binary, "run", fh.name], capture_output=True, text=True, timeout=60)
            checked = subprocess.run([binary, "check", fh.name], capture_output=True, text=True, timeout=60)
        finally:
            os.unlink(fh.name)
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("UOL-SPV-007", proc.stderr + proc.stdout)
        # a checkpoint held in a variable gets past the check, to the node (which is not there)
        self.assertIn("good: ", proc.stdout)
        self.assertNotIn("good: UOL-SPV-007", proc.stdout)
        self.assertEqual(checked.returncode, 0, checked.stderr)


if __name__ == "__main__":
    unittest.main()
