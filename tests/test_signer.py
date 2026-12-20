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

    def test_taproot_keys_and_schnorr_are_identical(self):
        for i in range(10):
            priv = hashlib.sha256(b"tr-%d" % i).digest()
            internal, output, tweaked = c._ref_taproot(priv)
            self.assertEqual(c.taproot_keys(priv), (internal, output))
            digest = hashlib.sha256(b"sighash-%d" % i).digest()
            aux = hashlib.sha256(b"aux-%d" % i).digest()
            sig = c.schnorr_sign_taproot(priv, digest, aux)
            self.assertEqual(sig, c._ref_schnorr_sign(tweaked, digest, aux))
            self.assertTrue(c.schnorr_verify(output, digest, sig))
            self.assertFalse(c.schnorr_verify(internal, digest, sig))

    def test_bip86_address(self):
        acct = c.derive_account(MNEMONIC, "btc-mainnet", "m/86'/0'/0'/0/0")
        self.assertEqual(acct["address"], "bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr")
        self.assertEqual(acct["internal_key"], "cc8a4bc64d897bddc5fbc2f670f7a8ba0b386779106cf1223c6fc5d7cd6fc115")
        self.assertEqual(acct["type"], "p2tr")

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


class Bip340Reference(unittest.TestCase):
    def test_vector_0_and_1(self):
        self.assertEqual(
            c._ref_schnorr_sign((3).to_bytes(32, "big"), bytes(32), bytes(32)).hex(),
            "e907831f80848d1069a5371b402410364bdf1c5f8307b0084c55f1ce2dca821525f66a4a85ea8b71e482a74f382d2ce5ebeee8fdb2172f477df4900d310536c0")
        k = bytes.fromhex("b7e151628aed2a6abf7158809cf4f3c762e7160f38b4da56a784d9045190cfef")
        msg = bytes.fromhex("243f6a8885a308d313198a2e03707344a4093822299f31d0082efa98ec4e6c89")
        sig = c._ref_schnorr_sign(k, msg, (1).to_bytes(32, "big"))
        self.assertEqual(sig.hex(), "6896bd60eeae296db48a229ff71dfe071bde413e6d43f917dc8dcf8c78de33418906d11ac976abccb20b091292bff4ea897efcb639ea871cfa95f6de339e4b0a")
        pub = bytes.fromhex("dff1d77f2a671c5f36183726db2341be58feae1da2deced843240f7b502ba659")
        self.assertTrue(c.schnorr_verify(pub, msg, sig))
        self.assertFalse(c.schnorr_verify(pub, msg, sig[:63] + bytes([sig[63] ^ 1])))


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
