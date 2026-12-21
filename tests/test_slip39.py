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


@unittest.skipUnless(uol_signer.available(), "SLIP-39 runs in uol-signer (cargo build)")
class Guardians(unittest.TestCase):
    """Social recovery: groups of guardians, any `need` of which give the phrase back."""

    PLAN = {"need": 2, "groups": [{"name": "me", "threshold": 1, "count": 1},
                                  {"name": "family", "threshold": 2, "count": 3},
                                  {"name": "friends", "threshold": 2, "count": 3}]}

    def test_every_pair_of_groups_recovers_and_less_does_not(self):
        out = uol_slip39.guardians(PHRASE24, self.PLAN)
        self.assertEqual((out["need"], [g["name"] for g in out["groups"]]), (2, ["me", "family", "friends"]))
        groups = {g["name"]: g for g in out["groups"]}
        self.assertEqual([len(g["shares"]) for g in out["groups"]], [1, 3, 3])
        for a, b in itertools.combinations(groups, 2):
            for ma in itertools.combinations(groups[a]["shares"], groups[a]["threshold"]):
                for mb in itertools.combinations(groups[b]["shares"], groups[b]["threshold"]):
                    self.assertEqual(uol_slip39.combine(list(mb) + list(ma))["phrase"], PHRASE24)
        too_few = [groups["family"]["shares"][:2], groups["friends"]["shares"][:1] + groups["family"]["shares"][:2],
                   groups["me"]["shares"] + groups["friends"]["shares"][:1]]
        for shares in too_few:
            with self.assertRaises(ValueError):
                uol_slip39.combine(shares)

    def test_one_group_alone_is_a_plain_split(self):
        out = uol_slip39.guardians(PHRASE, {"need": 1, "groups": [{"name": "vault", "threshold": 3, "count": 5}]})
        shares = out["groups"][0]["shares"]
        self.assertEqual(uol_slip39.combine(shares[2:])["phrase"], PHRASE)

    def test_the_passphrase_is_part_of_the_backup(self):
        out = uol_slip39.guardians(PHRASE, self.PLAN, "TREZOR")
        pick = out["groups"][0]["shares"] + out["groups"][1]["shares"][:2]
        self.assertEqual(uol_slip39.combine(pick, "TREZOR")["phrase"], PHRASE)
        self.assertNotEqual(uol_slip39.combine(pick)["phrase"], PHRASE)

    def test_a_plan_that_is_not_one_is_refused(self):
        bad = [
            "plan", {"need": 1}, {"need": 0, "groups": [{"name": "a", "threshold": 1, "count": 1}]},
            {"need": 2, "groups": [{"name": "a", "threshold": 1, "count": 1}]},
            {"need": True, "groups": [{"name": "a", "threshold": 1, "count": 1}]},
            {"need": 1, "groups": [{"name": "a", "threshold": 1, "count": 2}]},
            {"need": 1, "groups": [{"name": "a", "threshold": 3, "count": 2}]},
            {"need": 1, "groups": [{"name": "a", "threshold": 2, "count": 17}]},
            {"need": 1, "groups": [{"name": "", "threshold": 1, "count": 1}]},
            {"need": 1, "groups": [{"name": "a", "threshold": 1, "count": 1}, {"name": "a", "threshold": 1, "count": 1}]},
            {"need": 1, "groups": [{"name": "x" * 33, "threshold": 1, "count": 1}]},
            {"need": 1, "groups": [{"name": "g%d" % i, "threshold": 1, "count": 1} for i in range(17)]},
        ]
        for plan in bad:
            with self.assertRaises(ValueError) as ctx:
                uol_slip39.guardians(PHRASE, plan)
            self.assertIn("UOL-SHARE-004", str(ctx.exception), plan)
        with self.assertRaises(ValueError) as ctx:
            uol_slip39.guardians("not a phrase", self.PLAN)
        self.assertIn("UOL-SHARE-001", str(ctx.exception))
