"""Signing a message: never a bare digest that could be a transaction's.

Each chain's message format, held to published vectors where they exist: the
web3.js documentation's EIP-191 example, the Solana SDK's off-chain message
serialization tests. Then: every signature checks with public data only and
fails on another message; a 32-byte payload (a transaction's hash, say) is
signed as a message, so the signature does not verify as a signature over that
hash; and the refusals. anvil's eth_sign and bitcoind's verifymessage check the
same signatures in tests/test_tx.py.
"""

import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "sidecar"))

import uol_crypto  # noqa: E402
import uol_message as m  # noqa: E402
import uol_rotate  # noqa: E402

J = "test test test test test test test test test test test junk"


def code(fn, *args, **kw):
    try:
        fn(*args, **kw)
    except ValueError as exc:
        return str(exc).split(":")[0]
    raise AssertionError("no refusal")


class Vectors(unittest.TestCase):
    def test_eip191_as_web3js_documents_it(self):
        # web3.eth.accounts.sign('Some data', '0x4c08...2318')
        digest = uol_rotate._eip191_digest(b"Some data")
        self.assertEqual(digest.hex(), "1da44b586eb0729ff70a73c326926f6ed5a25f5b056e7f47fbc6e58d86871655")
        key = bytes.fromhex("4c0883a69102937d6231471b5dbb6204fe5129617082792ae468d01a3f362318")
        r, s, rec = uol_crypto.ecdsa_sign_recoverable(key, digest)
        sig = r.to_bytes(32, "big") + s.to_bytes(32, "big") + bytes([27 + rec])
        self.assertEqual(sig.hex(), "b91467e570a6466aa9e9876cbcd013baba02900b8979d43fe208a4a4f339f5fd6007e74cd82e037b8"
                                    "00186422fc2da167c747ef045e5d18a5f5d4300f8e1a0291c")

    def test_the_solana_offchain_format_as_the_sdk_serializes_it(self):
        ascii_ = m.solana_offchain(b"Test Message")
        self.assertEqual(list(ascii_), [255, 115, 111, 108, 97, 110, 97, 32, 111, 102, 102, 99, 104, 97, 105, 110, 0,
                                        0, 12, 0, 84, 101, 115, 116, 32, 77, 101, 115, 115, 97, 103, 101])
        self.assertEqual(uol_crypto.b58encode(uol_crypto.sha256(ascii_)), "HG5JydBGjtjTfD3sSn21ys5NTWPpXzmqifiGC2BVUjkD")
        utf8 = m.solana_offchain("Тестовое сообщение".encode())
        self.assertEqual(utf8[16:20], bytes([0, 1, 35, 0]))
        self.assertEqual(uol_crypto.b58encode(uol_crypto.sha256(utf8)), "6GXTveatZQLexkX4WeTpJ3E7uk1UojRXpKp43c4ArSun")
        self.assertEqual(m.solana_offchain(b"x" * 2000)[17], 2, "past the Ledger's 1212 bytes: extended UTF-8")


class Messages(unittest.TestCase):
    MSG = b"I agree to meet at noon".hex()

    def test_each_chain_signs_in_its_wallets_format_and_checks_from_public_data(self):
        for chain, scheme in (("eth-devnet", "eip191-personal-sign"), ("bnb-testnet", "eip191-personal-sign"),
                              ("btc-regtest", "bip137"), ("sol-devnet", "solana-offchain-v0")):
            out = m.sign(J, chain, self.MSG)
            self.assertEqual(out["scheme"], scheme)
            self.assertFalse(out["blind"])
            self.assertTrue(m.verify(chain, out["address"], self.MSG, out["signature"], scheme), chain)
            self.assertFalse(m.verify(chain, out["address"], self.MSG + "00", out["signature"], scheme), chain)
            other = m.sign("abandon " * 11 + "about", chain, self.MSG)["address"]
            self.assertFalse(m.verify(chain, other, self.MSG, out["signature"], scheme), chain)
        self.assertEqual(m.sign(J, "eth-devnet", "0x" + self.MSG)["signature"], m.sign(J, "eth-devnet", self.MSG)["signature"])

    def test_a_32_byte_payload_is_a_message_not_a_digest(self):
        # a transaction's hash handed over as "a message": what is signed is the
        # prefixed message, so the signature is no signature over the hash itself
        digest = bytes(range(32))
        for chain in ("eth-devnet", "btc-regtest"):
            out = m.sign(J, chain, digest.hex())
            acct = uol_crypto.derive_account(J, chain)
            pub = bytes.fromhex(acct["public_key"]) if "public_key" in acct else None
            if chain == "eth-devnet":
                sig = bytes.fromhex(out["signature"][2:])
            else:
                import base64
                sig = base64.b64decode(out["signature"])[1:] + bytes([base64.b64decode(out["signature"])[0] - 39])
            r, s = int.from_bytes(sig[:32], "big"), int.from_bytes(sig[32:64], "big")
            for rec in range(4):
                q = uol_rotate._recover(digest, r, s, rec)
                if q is None:
                    continue
                raw = q[0].to_bytes(32, "big") + q[1].to_bytes(32, "big")
                if chain == "eth-devnet":
                    self.assertNotEqual("0x" + uol_crypto.keccak256(raw)[-20:].hex(), acct["address"].lower())
                else:
                    self.assertNotEqual(uol_rotate._compressed(q), pub)
        # on Solana the key signs the off-chain frame, never the bytes alone, so a
        # transaction's message handed over as text gives no signature over it
        tx_message = bytes([1, 0, 1, 3]) + bytes(32 * 4) + bytes([1, 2, 2, 0, 1, 12, 2, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0])
        out = m.sign(J, "sol-devnet", tx_message.hex())
        payer = uol_crypto.b58decode(out["address"])
        self.assertFalse(uol_crypto.ed25519_verify(payer, tx_message, bytes.fromhex(out["signature"])))
        self.assertTrue(m.verify("sol-devnet", out["address"], tx_message.hex(), out["signature"], out["scheme"]))
        # and bytes that are not text are not signed at all, as the format asks
        self.assertEqual(code(m.sign, J, "sol-devnet", "ff00fe"), "UOL-MSG-002")

    def test_refusals(self):
        self.assertEqual(code(m.sign, J, "eth-devnet", ""), "UOL-MSG-001")
        self.assertEqual(code(m.sign, J, "eth-devnet", "xyz"), "UOL-MSG-001")
        self.assertEqual(code(m.sign, J, "eth-devnet", "abc"), "UOL-MSG-001")
        self.assertEqual(code(m.sign, J, "eth-devnet", "00" * (m.MAX_MESSAGE + 1)), "UOL-MSG-001")
        # Taproot outside Bitcoin has no message proof here
        self.assertEqual(code(m.sign, J, "ltc-regtest", self.MSG, "m/86'/1'/0'/0/0"), "UOL-MSG-003")


if __name__ == "__main__":
    unittest.main()
