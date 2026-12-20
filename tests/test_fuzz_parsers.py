"""Every parser of outside bytes reads its input or refuses it: never a crash.

fuzz/parsers.py feeds each parser seeded mutations of valid samples and generated
inputs whose framing or checksum is right and whose content is not. A push runs a
few hundred of each here; the weekly fuzz workflow runs many more over a new seed.
The regressions below are what it found the first time it ran.
"""

import base64
import os
import random
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "sidecar"))
sys.path.insert(0, os.path.join(ROOT, "fuzz"))

import parsers  # noqa: E402
import uol_address  # noqa: E402
import uol_btc  # noqa: E402
import uol_mpt  # noqa: E402
import uol_psbt  # noqa: E402

CASES = int(os.environ.get("UOL_FUZZ_CASES", "250"))


def code(fn, *args):
    try:
        fn(*args)
    except ValueError as exc:
        return str(exc).split(":")[0]
    return None


class Sweep(unittest.TestCase):
    def test_every_parser_reads_or_refuses(self):
        for name in list(parsers.TARGETS) + list(parsers.GENERATED):
            with self.subTest(parser=name):
                findings = parsers.run(CASES, seed=11, only=[name])
                self.assertEqual(findings[:1], [], "%s crashed" % name)


class Typos(unittest.TestCase):
    def test_one_wrong_character_is_refused_on_bitcoin(self):
        # Bech32 and Bech32m guarantee it for any one substitution
        for chain, text in parsers.TYPO_SAMPLES[:2]:
            for i in range(3, len(text)):
                for c in uol_address.CHARSET:
                    if c != text[i]:
                        self.assertEqual(code(uol_address.validate, chain, text[:i] + c + text[i + 1:], True),
                                         "UOL-ADDR-001")

    def test_a_case_flip_is_refused_on_evm(self):
        chain, text = parsers.TYPO_SAMPLES[3]
        for i in range(2, len(text)):
            if text[i].isalpha():
                self.assertIn(code(uol_address.validate, chain, text[:i] + text[i].swapcase() + text[i + 1:], True),
                              ("UOL-ADDR-004", "UOL-ADDR-003"))

    def test_another_hex_digit_slips_past_eip55_rarely(self):
        # EIP-55 is no checksum for every typo: this measures how often one gets
        # through, so docs/limits.md can say it and `known` covers the rest
        chain, text = parsers.TYPO_SAMPLES[3]
        rng = random.Random(5)
        accepted = 0
        trials = 4000
        for _ in range(trials):
            i = rng.randrange(2, len(text))
            c = rng.choice([a for a in "0123456789abcdef" if a != text[i].lower()])
            if code(uol_address.validate, chain, text[:i] + c + text[i + 1:], True) is None:
                accepted += 1
        self.assertLess(accepted / trials, 0.01)


class Regressions(unittest.TestCase):
    def _psbt(self, in_value, out_value):
        script = parsers._our_script()
        tx = {"version": 2, "locktime": 0,
              "inputs": [{"txid_le": b"\x01" * 32, "vout": 0, "script_sig": b"", "sequence": 0xFFFFFFFD}],
              "outputs": [{"value": out_value, "script": b"\x00\x14" + b"\x02" * 20}]}
        return uol_psbt.encode({"global": [(b"\x00", uol_psbt.serialize_tx(tx))], "tx": tx,
                                "inputs": [[(b"\x01", uol_psbt._txout(in_value, script))]], "outputs": [[]]})

    def test_a_summary_never_shows_a_negative_fee(self):
        self.assertEqual(code(uol_psbt.summary, self._psbt(1000, 5000), "btc-regtest"), "UOL-PSBT-009")
        self.assertEqual(code(uol_psbt.sign, parsers.TEST_MNEMONIC, "btc-regtest", self._psbt(1000, 5000)),
                         "UOL-PSBT-009")

    def test_no_amount_above_all_bitcoin(self):
        self.assertEqual(code(uol_psbt.summary, self._psbt(2 ** 64 - 1, 2 ** 63), "btc-regtest"), "UOL-PSBT-009")
        self.assertEqual(code(uol_psbt.summary, self._psbt(parsers.MAX_MONEY + 1, 1000), "btc-regtest"),
                         "UOL-PSBT-009")
        self.assertEqual(uol_psbt.summary(self._psbt(100_000, 99_000), "btc-regtest")["fee"], "1000")

    def test_deep_rlp_is_refused_not_a_stack_overflow(self):
        x = b"\xc0"
        for _ in range(5000):
            x = parsers._rlp_header(len(x), 0xC0) + x
        self.assertEqual(code(uol_mpt.rlp_decode, x), "UOL-PROOF-101")
        nested = b"\xc0"
        for _ in range(uol_mpt.MAX_DEPTH - 1):  # 32 lists in all
            nested = parsers._rlp_header(len(nested), 0xC0) + nested
        uol_mpt.rlp_decode(nested)

    def test_only_canonical_rlp_is_read(self):
        for raw in (b"\x81\x05", b"\xb8\x05hello", b"\xb9\x00\x40" + bytes(64), b"\xf8\x02\x80\x80"):
            self.assertEqual(code(uol_mpt.rlp_decode, raw), "UOL-PROOF-101", raw.hex())
        self.assertEqual(uol_mpt.rlp_decode(b"\x81\x80"), b"\x80")

    def test_a_trie_node_of_the_wrong_shape_is_refused(self):
        key = parsers.TRIE_KEY
        for node in (b"\x82\xe7\xea", uol_mpt.rlp_encode([[b"\x20"], b"x"]), uol_mpt.rlp_encode([b"\x45", b"x"]),
                     uol_mpt.rlp_encode([b"\x10" + b"\x01", b"\x01" * 5]),
                     uol_mpt.rlp_encode([b"\x05"] * 16 + [b""])):
            self.assertEqual(code(uol_mpt.verify_path, uol_mpt.keccak(node), key, [node]), "UOL-PROOF-102",
                             node.hex())
        good = parsers._trie_sample()
        self.assertIsNotNone(uol_mpt.verify_path(uol_mpt.keccak(good), key, [good]))


if __name__ == "__main__":
    unittest.main()
