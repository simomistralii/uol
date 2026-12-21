"""Shamir backup of a phrase (SLIP-39): the reference vectors and the round trip.

tests/vectors/slip39/vectors.json is the reference implementation's own set
(trezor/python-shamir-mnemonic, passphrase "TREZOR"): 15 valid share sets with
their master secret and 30 invalid ones. They run here through uol-signer, which
makes and reads every share.
"""

import itertools
import json
import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "sidecar"))

import uol_signer  # noqa: E402
import uol_slip39  # noqa: E402

PHRASE = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
PHRASE24 = " ".join(["zoo"] * 23 + ["vote"])


def code(fn, *args):
    try:
        fn(*args)
    except ValueError as exc:
        return str(exc).split(":")[0]
    return None


@unittest.skipUnless(uol_signer.available(), "SLIP-39 runs in uol-signer (cargo build)")
class Slip39(unittest.TestCase):
    def test_reference_vectors(self):
        with open(os.path.join(ROOT, "tests", "vectors", "slip39", "vectors.json")) as f:
            cases = json.load(f)
        for name, mnemonics, secret, _xprv in cases:
            with self.subTest(case=name):
                try:
                    got = uol_signer.call("slip39_combine", mnemonics=mnemonics, passphrase="TREZOR")["secret"]
                except ValueError:
                    got = ""
                self.assertEqual(got, secret)

    def test_any_threshold_of_shares_gives_the_phrase_back(self):
        for phrase in (PHRASE, PHRASE24):
            out = uol_slip39.split(phrase, 3, 5)
            self.assertEqual(len(out["shares"]), 5)
            for picked in itertools.combinations(out["shares"], 3):
                self.assertEqual(uol_slip39.combine(list(picked))["phrase"], phrase)
            for picked in itertools.combinations(out["shares"], 2):
                self.assertEqual(code(uol_slip39.combine, list(picked)), "UOL-SHARE-002")

    def test_two_splits_of_one_phrase_are_different_shares(self):
        self.assertNotEqual(uol_slip39.split(PHRASE, 2, 3)["shares"], uol_slip39.split(PHRASE, 2, 3)["shares"])

    def test_a_passphrase_is_needed_to_get_the_same_phrase(self):
        shares = uol_slip39.split(PHRASE, 2, 2, "correct horse")["shares"]
        self.assertEqual(uol_slip39.combine(shares, "correct horse")["phrase"], PHRASE)
        # SLIP-39 has no way to tell a wrong passphrase: it gives another phrase
        self.assertNotEqual(uol_slip39.combine(shares, "")["phrase"], PHRASE)

    def test_a_mistyped_share_is_refused(self):
        shares = uol_slip39.split(PHRASE, 2, 3)["shares"]
        words = shares[0].split()
        words[5] = "academic" if words[5] != "academic" else "acid"
        self.assertEqual(code(uol_slip39.combine, [" ".join(words), shares[1]]), "UOL-SHARE-002")

    def test_bad_requests_are_refused(self):
        self.assertEqual(code(uol_slip39.split, PHRASE.replace("about", "abandon"), 2, 3), "UOL-SHARE-001")
        self.assertEqual(code(uol_slip39.split, PHRASE, 4, 3), "UOL-SHARE-002")
        self.assertEqual(code(uol_slip39.split, PHRASE, 1, 3), "UOL-SHARE-002")
        self.assertEqual(code(uol_slip39.split, PHRASE, 2, 17), "UOL-SHARE-002")


if __name__ == "__main__":
    unittest.main()
