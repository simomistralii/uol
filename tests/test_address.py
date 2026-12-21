"""Address validation in the sidecar: every destination and every read.

The vectors are published ones (BIP-84, BIP-173, BIP-350, EIP-55); the
corruption tests encode with the sidecar's own Bech32 encoder, which is a
separate implementation from the strict decoder under test, and check that
every single-character change is caught.
"""

import os
import random
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "sidecar"))

import uol_address as a
import uol_btc
import uol_crypto
import uol_rpc
import uol_tx

ANVIL_1 = "0x70997970C51812dc3A010C7d01b50e0d17dc79C8"


def code(fn, *args, **kwargs):
    try:
        fn(*args, **kwargs)
    except ValueError as exc:
        return str(exc).split(":", 1)[0]
    raise AssertionError("expected a refusal")


class Vectors(unittest.TestCase):
    def test_bip84_bip173_bip350(self):
        self.assertEqual(a.validate("btc-mainnet", "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu")["kind"], "p2wpkh")
        self.assertEqual(a.validate("btc-testnet", "tb1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3q0sl5k7")["kind"], "p2wsh")
        self.assertEqual(
            a.validate("btc-mainnet", "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0")["kind"], "p2tr")

    def test_base58check(self):
        self.assertEqual(a.validate("btc-mainnet", "1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN2")["kind"], "p2pkh")
        self.assertEqual(a.validate("btc-mainnet", "3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy")["kind"], "p2sh")
        self.assertEqual(a.validate("btc-testnet", "2MzQwSSnBHWHqSAqtTVQ6v47XtaisrJa1Vc")["kind"], "p2sh")

    def test_eip55_examples(self):
        for addr in ("0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed", "0xfB6916095ca1df60bB79Ce92cE3Ea74c37c5d359",
                     "0xdbF03B407c01E7cD3CBea99509d93f8DDDC8C6FB", "0xD1220A0cf47c7B9Be7A2E6BA89F429762e7b9aDb"):
            self.assertEqual(a.validate("eth-devnet", addr, strict=True)["address"], addr)


class Refusals(unittest.TestCase):
    def test_every_single_character_change_is_caught(self):
        rng = random.Random(7)
        for _ in range(20):
            program = bytes(rng.randrange(256) for _ in range(20))
            good = uol_crypto.bech32_encode("bcrt", 0, program)
            a.validate("btc-regtest", good)
            body = good.index("1") + 1
            for i in range(body, len(good)):
                for ch in a.CHARSET:
                    if ch == good[i]:
                        continue
                    bad = good[:i] + ch + good[i + 1:]
                    with self.assertRaises(a.AddressError, msg=bad):
                        a.validate("btc-regtest", bad)

    def test_the_example_address_that_carried_a_bad_checksum(self):
        # examples/send.btc.uol sent to this address before checksums were checked
        self.assertEqual(code(a.validate, "btc-regtest", "bcrt1qcr8te4kr609gcawutmrza0j4xv80jy8z9j0n0m"), "UOL-ADDR-001")
        a.validate("btc-regtest", "bcrt1qcr8te4kr609gcawutmrza0j4xv80jy8zeqchgx")

    def test_network_is_checked(self):
        self.assertEqual(code(a.validate, "btc-regtest", "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu"), "UOL-ADDR-002")
        self.assertEqual(code(a.validate, "btc-testnet", "3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy"), "UOL-ADDR-002")
        self.assertEqual(code(a.validate, "btc-mainnet", "2MzQwSSnBHWHqSAqtTVQ6v47XtaisrJa1Vc"), "UOL-ADDR-002")

    def test_encoding_must_match_witness_version(self):
        def encode(hrp, version, program, const):
            data = [version] + uol_crypto._convertbits(program, 8, 5)
            pm = a._polymod(a._hrp_expand(hrp) + data + [0] * 6) ^ const
            return hrp + "1" + "".join(a.CHARSET[d] for d in data + [(pm >> 5 * (5 - i)) & 31 for i in range(6)])
        program = bytes(range(32))
        # well-formed checksums, wrong constant for the version (BIP-350's rule)
        v1_as_bech32 = encode("bc", 1, program, a.BECH32_CONST)
        v0_as_bech32m = encode("bc", 0, program, a.BECH32M_CONST)
        self.assertIsNotNone(a.bech32_decode(v1_as_bech32))
        self.assertIn("Bech32m", str(self._refusal("btc-mainnet", v1_as_bech32)))
        self.assertIn("must use Bech32,", str(self._refusal("btc-mainnet", v0_as_bech32m)))
        self.assertEqual(a.validate("btc-mainnet", encode("bc", 1, program, a.BECH32M_CONST))["kind"], "p2tr")

    def _refusal(self, chain, address):
        with self.assertRaises(a.AddressError) as ctx:
            a.validate(chain, address)
        return ctx.exception

    def test_future_witness_versions_are_not_paid(self):
        two = uol_crypto.bech32_encode("bc", 2, bytes(range(16)))
        self.assertEqual(code(a.validate, "btc-mainnet", two), "UOL-ADDR-005")

    def test_evm_checksum_rules(self):
        lower = ANVIL_1.lower()
        self.assertEqual(code(a.validate, "eth-devnet", lower, strict=True), "UOL-ADDR-003")
        self.assertFalse(a.validate("eth-devnet", lower)["checksum"])
        self.assertEqual(code(a.validate, "eth-devnet", ANVIL_1[:-1] + "c"), "UOL-ADDR-004")
        self.assertEqual(code(a.validate, "eth-devnet", "0xabc"), "UOL-ADDR-001")
        self.assertEqual(code(a.validate, "eth-devnet", "0x" + "g" * 40), "UOL-ADDR-001")

    def test_an_evm_address_with_no_letter_to_raise_is_its_own_checksum(self):
        # all digits, and a letter whose hash nibble keeps it lowercase: EIP-55 leaves both as they are
        for own in ("0x0000000000000000000000000000000000007070", "0xa000000000000000000000000000000000000000"):
            self.assertEqual(uol_crypto.eip55(own[2:]), own)
            self.assertTrue(a.validate("eth-devnet", own, strict=True)["checksum"])
        self.assertEqual(code(a.validate, "eth-devnet", "0xA000000000000000000000000000000000000000", strict=True),
                         "UOL-ADDR-003")

    def test_solana_length(self):
        a.validate("sol-devnet", "HAgk14JpMQLgt6rVgv7cBQFJWFto5Dqxi472uT3DKpqk")
        self.assertEqual(code(a.validate, "sol-devnet", "HAgk14JpMQLgt6rVgv7cBQFJWFto5Dqxi47"), "UOL-ADDR-001")
        self.assertEqual(code(a.validate, "sol-devnet", "0OIl"), "UOL-ADDR-001")


class Scripts(unittest.TestCase):
    """The script that pays an address is decided by the address's type."""

    def test_p2sh_is_paid_with_a_p2sh_script(self):
        script = uol_btc.output_script("2MzQwSSnBHWHqSAqtTVQ6v47XtaisrJa1Vc", "testnet")
        self.assertEqual(script[:2], b"\xa9\x14")
        self.assertEqual(script[-1:], b"\x87")

    def test_p2pkh_p2wpkh_p2wsh_p2tr(self):
        self.assertEqual(uol_btc.output_script("1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN2", "mainnet")[:3], b"\x76\xa9\x14")
        self.assertEqual(uol_btc.output_script("bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu", "mainnet")[:2], b"\x00\x14")
        self.assertEqual(uol_btc.output_script(
            "tb1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3q0sl5k7", "testnet")[:2], b"\x00\x20")
        self.assertEqual(uol_btc.output_script(
            "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0", "mainnet")[:2], b"\x51\x20")

    def test_a_typo_never_becomes_a_script(self):
        with self.assertRaises(ValueError):
            uol_btc.output_script("bcrt1qcr8te4kr609gcawutmrza0j4xv80jy8z9j0n0m", "regtest")


class EvmDestination(unittest.TestCase):
    def test_a_missing_recipient_is_not_a_contract_creation(self):
        self.assertEqual(code(uol_tx.check_destination, "eth-devnet", {"value": 1}), "UOL-ADDR-006")
        self.assertEqual(code(uol_tx.check_destination, "eth-devnet", {"To": ANVIL_1, "value": 1}), "UOL-ADDR-006")

    def test_creation_must_be_explicit(self):
        self.assertEqual(uol_tx.check_destination("eth-devnet", {"create": True, "data": "0x6000"}), "")
        self.assertEqual(code(uol_tx.check_destination, "eth-devnet", {"create": True, "to": ANVIL_1, "data": "0x60"}),
                         "UOL-ADDR-006")

    def test_recipient_is_checked_before_any_node_is_asked(self):
        # no urls at all: the address refusal comes first
        self.assertEqual(code(uol_tx.sign_evm_eip1559, "test " * 11 + "junk", "eth-devnet",
                              {"to": ANVIL_1.lower(), "value": 1}, []), "UOL-ADDR-003")


class BitcoinFinality(unittest.TestCase):
    def test_finality_follows_the_outputs_read(self):
        f = uol_rpc.bitcoin_finality
        self.assertEqual(f({"height": 100, "unspents": [{"height": 95}]}), "finalized")
        self.assertEqual(f({"height": 100, "unspents": [{"height": 96}]}), "unfinalized")
        self.assertEqual(f({"height": 100, "unspents": [{"height": 10}, {"height": 99}]}), "unfinalized")
        self.assertEqual(f({"height": 100, "unspents": []}), "finalized")
        self.assertEqual(f({"unspents": [{"height": 1}]}), "unfinalized")

    def test_specification_v1_1_finality_for_bitcoin(self):
        d = uol_rpc.bitcoin_finality_detail
        self.assertEqual(d({"height": 100, "unspents": []}), "finalized")
        self.assertEqual(d({"height": 100, "unspents": [{"height": 100}]}), "confirmed(1)")
        self.assertEqual(d({"height": 100, "unspents": [{"height": 95}, {"height": 99}]}), "confirmed(2)")
        self.assertEqual(d({"height": 100, "unspents": [{"height": 95}]}), "finalized")
        self.assertEqual(d({"unspents": [{"height": 1}]}), "pending")
        self.assertEqual(uol_rpc.bitcoin_confirmations({"height": 100, "unspents": [{"height": 91}]}), 10)


if __name__ == "__main__":
    unittest.main()
