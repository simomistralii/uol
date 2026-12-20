"""uol-signer (Rust, k256 and ed25519-dalek) against the Python reference.

Every derivation and signature the sidecar makes goes to uol-signer when it is
built. These tests ask both for the same thing and require byte-for-byte the
same answer, so the reference keeps checking the production path and the
production path keeps the reference honest.
"""

import hashlib
import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "sidecar"))

import uol_crypto as c  # noqa: E402
import uol_signer  # noqa: E402

HAVE = uol_signer.available()
MNEMONIC = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"


@unittest.skipUnless(HAVE, "uol-signer is not built (cargo build)")
class SignerMatchesReference(unittest.TestCase):
    def test_bip32_paths(self):
        for i in range(5):
            seed = hashlib.sha512(b"seed-%d" % i).digest()
            for path in ("m/0", "m/44'/0'/0'/0/%d" % i, "m/84'/1'/0'/1/7", "m/44'/60'/0'/0/%d" % (i * 1000)):
                ref, _ = c.bip32_derive(seed, path)
                got = uol_signer.call("derive", seed=seed.hex(), path=path, curve="secp256k1")
                self.assertEqual(got["private_key"], ref.hex(), path)
                self.assertEqual(got["public_key"], c._ref_pubkey_compressed(ref).hex())
                self.assertEqual(got["public_key_uncompressed"], c._ref_pubkey_uncompressed(ref).hex())

    def test_slip10_paths(self):
        for i in range(5):
            seed = hashlib.sha512(b"ed-%d" % i).digest()
            for path in ("m/44'/501'/0'/0'", "m/44'/501'/%d'/0'" % i, "m/0'"):
                ref, _ = c.slip10_derive(seed, path)
                got = uol_signer.call("derive", seed=seed.hex(), path=path, curve="ed25519")
                self.assertEqual(got["private_key"], ref.hex(), path)
                self.assertEqual(got["public_key"], c._ref_ed25519_pubkey(ref).hex())

    def test_ecdsa_is_identical_including_recovery_id(self):
        for i in range(20):
            priv = hashlib.sha256(b"key-%d" % i).digest()
            digest = hashlib.sha256(b"msg-%d" % i).digest()
            self.assertEqual(c.ecdsa_sign_recoverable(priv, digest), c._ref_ecdsa_sign_recoverable(priv, digest))
            self.assertEqual(c.ecdsa_sign_secp256k1(priv, digest), c._ref_ecdsa_sign_secp256k1(priv, digest))

    def test_ed25519_is_identical(self):
        for i in range(15):
            seed = hashlib.sha256(b"ed-key-%d" % i).digest()
            msg = hashlib.sha512(b"m%d" % i).digest()[: i * 2]
            self.assertEqual(c.ed25519_sign(seed, msg), c._ref_ed25519_sign(seed, msg))
            self.assertTrue(c.ed25519_verify(c.ed25519_pubkey(seed), msg, c.ed25519_sign(seed, msg)))

    def test_accounts_name_their_signer(self):
        for chain in ("btc-mainnet", "eth-mainnet", "sol-mainnet"):
            acct = c.derive_account(MNEMONIC, chain)
            self.assertEqual(acct["signer"], uol_signer.NATIVE)
        out = c.sign_payload(MNEMONIC, "eth-devnet", "deadbeef")
        self.assertEqual(out["signer"], uol_signer.NATIVE)

    def test_published_addresses_still_derive(self):
        # BIP-84 and the anvil account, through the native path.
        self.assertEqual(c.derive_account(MNEMONIC, "btc-mainnet")["address"],
                         "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu")
        anvil = c.derive_account("test test test test test test test test test test test junk", "eth-mainnet")
        self.assertEqual(anvil["address"], "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266")

    def test_errors_carry_no_secret(self):
        with self.assertRaises(ValueError) as ctx:
            uol_signer.call("sign_ecdsa", private_key="00" * 32, digest="11" * 32)
        self.assertNotIn("00" * 32, str(ctx.exception))
        self.assertIn("UOL-KEY-012", str(ctx.exception))


class Locate(unittest.TestCase):
    def test_python_forces_the_reference(self):
        old = os.environ.get("UOL_SIGNER")
        os.environ["UOL_SIGNER"] = "python"
        try:
            self.assertIsNone(uol_signer._locate())
        finally:
            if old is None:
                del os.environ["UOL_SIGNER"]
            else:
                os.environ["UOL_SIGNER"] = old


if __name__ == "__main__":
    unittest.main()
