"""What an account's own ECDSA signatures give away, from transactions shaped as a
node returns them. The values here are the shapes each finding is about; honest
transactions signed by UOL and by anvil are checked for no finding in test_tx."""

from __future__ import annotations

import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "sidecar"))

import uol_sigcheck as sc  # noqa: E402

N = sc.N
A = "0x" + "aa" * 20
B = "0x" + "bb" * 20


def tx(h, frm, r, s, v=1, t=2):
    return {"hash": h, "from": frm, "r": hex(r), "s": hex(s), "v": hex(v), "type": hex(t)}


class Analyse(unittest.TestCase):
    def test_clean(self):
        out = sc.analyse([tx("0x01", A, 5, 7), tx("0x02", A, 6, 7), tx("0x03", A, 9, 8, v=37, t=0)])
        self.assertEqual((out["checked"], out["findings"]), (3, []))

    def test_a_reused_nonce_is_critical_and_comes_first(self):
        out = sc.analyse([tx("0x01", A, 5, N - 1), tx("0x02", A, 5, 7)])
        kinds = [f["kind"] for f in out["findings"]]
        self.assertEqual(kinds, ["nonce_reuse", "malleable"])
        self.assertIn("0x01 and 0x02", out["findings"][0]["what"])
        self.assertEqual(out["counts"], {"critical": 1, "high": 0, "medium": 1})

    def test_a_nonce_shared_between_keys_is_high(self):
        out = sc.analyse([tx("0x01", A, 5, 7), tx("0x02", B, 5, 8)])
        self.assertEqual([f["kind"] for f in out["findings"]], ["shared_nonce"])

    def test_no_chain_id_is_replayable(self):
        for v in (27, 28):
            out = sc.analyse([tx("0x01", A, 5, 7, v=v, t=0)])
            self.assertEqual([f["kind"] for f in out["findings"]], ["replay"])
        # a typed transaction's v is a parity bit, and it carries a chain id
        self.assertEqual(sc.analyse([tx("0x01", A, 5, 7, v=1, t=2)])["findings"], [])

    def test_out_of_range(self):
        for r, s in ((0, 7), (N, 7), (5, 0)):
            out = sc.analyse([tx("0x01", A, r, s)])
            self.assertEqual([f["kind"] for f in out["findings"]], ["invalid"])


if __name__ == "__main__":
    unittest.main()
