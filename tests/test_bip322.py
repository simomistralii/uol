"""BIP-322 simple signatures, against the BIP's own vectors.

tests/vectors/bip322/basic-test-vectors.json is bitcoin/bips
bip-0322/basic-test-vectors.json, unchanged.
"""

import json
import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "sidecar"))

import uol_address  # noqa: E402
import uol_bip322 as b  # noqa: E402
import uol_crypto  # noqa: E402
import uol_message as m  # noqa: E402

with open(os.path.join(HERE, "vectors", "bip322", "basic-test-vectors.json")) as f:
    V = json.load(f)

J = "test test test test test test test test test test test junk"


def script(address):
    return uol_address.output_script("btc-mainnet", address)


def wif(text):
    raw = uol_address.b58check_decode(text)
    return raw[1:33]


class Vectors(unittest.TestCase):
    def test_the_virtual_transactions_match(self):
        for v in V["tx_hashes"]:
            msg = v["message"].encode()
            spk = script(v["address"])
            self.assertEqual(b.message_hash(msg).hex(), v["message_hash"])
            self.assertEqual(b.to_spend_txid(spk, msg)[::-1].hex(), v["to_spend_tx_hash"])
            self.assertEqual(b.to_sign_txid(spk, msg)[::-1].hex(), v["to_sign_tx_hash"])

    def test_published_signatures_verify(self):
        n = 0
        for v in V["simple"]:
            if v["type"] not in ("p2wpkh", "p2tr"):
                continue
            for sig in v["bip322_signatures"]:
                self.assertTrue(b.verify(script(v["address"]), v["message"].encode(), sig), v)
                self.assertFalse(b.verify(script(v["address"]), v["message"].encode() + b"!", sig))
                n += 1
        self.assertGreaterEqual(n, 3)

    def test_error_cases_do_not_verify(self):
        for v in V["error"]:
            try:
                spk = script(v["address"])
            except ValueError:
                continue
            self.assertFalse(b.verify(spk, v["message"].encode(), v["signature"]), v["description"])

    def test_p2wpkh_signing_reproduces_the_bip(self):
        # ECDSA here is RFC 6979, so the same key and message give the BIP's own bytes
        for v in V["simple"]:
            if v["type"] != "p2wpkh":
                continue
            key = wif(v["private_keys"][0])
            pub = uol_crypto.pubkey_compressed(key)
            sig = b.sign_p2wpkh(key, pub, v["message"].encode())
            self.assertIn(sig, v["bip322_signatures"])

    def test_p2tr_signing_verifies(self):
        for v in V["simple"]:
            if v["type"] != "p2tr":
                continue
            spk = script(v["address"])
            sig = b.sign_p2tr(wif(v["private_keys"][0]), spk, v["message"].encode())
            self.assertTrue(b.verify(spk, v["message"].encode(), sig))

    def test_malformed_witnesses(self):
        for bad in ["smp", "smp!!!", "smpAA==" + "A", "smp" + "AQ==", 7]:
            with self.assertRaises(ValueError):
                b.decode_witness(bad)


class Message(unittest.TestCase):
    MSG = b"hello from uol".hex()

    def test_taproot_signs_with_bip322(self):
        out = m.sign(J, "btc-regtest", self.MSG, "m/86'/1'/0'/0/0")
        self.assertEqual(out["scheme"], "bip322-simple")
        self.assertTrue(out["signature"].startswith("smp"))
        self.assertTrue(m.verify("btc-regtest", out["address"], self.MSG, out["signature"], out["scheme"]))
        self.assertFalse(m.verify("btc-regtest", out["address"], "00", out["signature"], out["scheme"]))
        self.assertFalse(m.verify("btc-regtest", out["address"], self.MSG, "smpAAAA", out["scheme"]))
        self.assertNotIn("key", out)

    def test_segwit_gives_both_proofs(self):
        out = m.sign(J, "btc-regtest", self.MSG)
        self.assertEqual(out["scheme"], "bip137")
        self.assertTrue(m.verify("btc-regtest", out["address"], self.MSG, out["bip322"], "bip322-simple"))

    def test_a_proof_for_another_address_fails(self):
        a = m.sign(J, "btc-regtest", self.MSG, "m/86'/1'/0'/0/0")
        other = m.sign(J, "btc-regtest", self.MSG, "m/86'/1'/0'/0/1")
        self.assertFalse(m.verify("btc-regtest", other["address"], self.MSG, a["signature"], "bip322-simple"))


if __name__ == "__main__":
    unittest.main()
