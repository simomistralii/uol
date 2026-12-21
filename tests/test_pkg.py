"""Signed packages: what verification catches.

Every refusal here is a case a package manager has to get right, so the tests
are as much about what is rejected as about the happy path.
"""

import json
import os
import shutil
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "sidecar"))
import uol_crypto  # noqa: E402
import uol_pkg  # noqa: E402
import uol_signer  # noqa: E402

SEED = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"
PUB = uol_crypto.ed25519_pubkey(bytes.fromhex(SEED)).hex()


class PackageTests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        with open(os.path.join(self.dir, "main.uol"), "w") as fh:
            fh.write("mode read\nprint(1)\n")
        # the trust file lives outside the package: a key inside the package
        # would be trusted by whoever wrote the package, which proves nothing
        self.outside = tempfile.mkdtemp()
        self.trust = os.path.join(self.outside, "trust.txt")
        with open(self.trust, "w") as fh:
            fh.write("# trusted\n%s\n" % PUB)

    def tearDown(self):
        shutil.rmtree(self.dir, ignore_errors=True)
        shutil.rmtree(self.outside, ignore_errors=True)

    def sign(self, **kwargs):
        return uol_pkg.sign(self.dir, SEED, kwargs.get("name", "demo"), kwargs.get("version", "1.0.0"), "main.uol")

    def test_sign_then_verify(self):
        self.sign()
        report = uol_pkg.verify(self.dir, self.trust)
        self.assertTrue(report["verified"])
        self.assertEqual(report["files"], 1)
        self.assertEqual(report["public_key"], PUB)

    def test_the_signature_is_over_a_canonical_manifest(self):
        self.sign()
        manifest = json.load(open(os.path.join(self.dir, uol_pkg.MANIFEST)))
        self.assertEqual(uol_pkg.canonical(manifest), uol_pkg.canonical(json.loads(json.dumps(manifest))))

    def test_a_changed_file_is_refused(self):
        self.sign()
        with open(os.path.join(self.dir, "main.uol"), "a") as fh:
            fh.write("print(2)\n")
        with self.assertRaises(uol_pkg.PkgError) as caught:
            uol_pkg.verify(self.dir, self.trust)
        self.assertEqual(caught.exception.code, "UOL-PKG-002")

    def test_an_extra_file_is_refused(self):
        self.sign()
        with open(os.path.join(self.dir, "extra.uol"), "w") as fh:
            fh.write("print(3)\n")
        with self.assertRaises(uol_pkg.PkgError) as caught:
            uol_pkg.verify(self.dir, self.trust)
        self.assertEqual(caught.exception.code, "UOL-PKG-002")

    def test_a_tampered_manifest_is_refused(self):
        self.sign()
        path = os.path.join(self.dir, uol_pkg.MANIFEST)
        manifest = json.load(open(path))
        manifest["version"] = "9.9.9"
        json.dump(manifest, open(path, "w"))
        with self.assertRaises(uol_pkg.PkgError) as caught:
            uol_pkg.verify(self.dir, self.trust)
        self.assertEqual(caught.exception.code, "UOL-PKG-003")

    def test_an_untrusted_signer_is_refused(self):
        self.sign()
        other = os.path.join(self.outside, "other.txt")
        with open(other, "w") as fh:
            fh.write("11" * 32 + "\n")
        with self.assertRaises(uol_pkg.PkgError) as caught:
            uol_pkg.verify(self.dir, other)
        self.assertEqual(caught.exception.code, "UOL-PKG-004")

    def test_a_missing_trust_anchor_is_refused(self):
        self.sign()
        with self.assertRaises(uol_pkg.PkgError) as caught:
            uol_pkg.verify(self.dir, None)
        self.assertEqual(caught.exception.code, "UOL-PKG-004")

    def test_an_unsigned_package_is_refused(self):
        with self.assertRaises(uol_pkg.PkgError) as caught:
            uol_pkg.verify(self.dir, self.trust)
        self.assertEqual(caught.exception.code, "UOL-PKG-001")

    def test_a_floating_version_is_refused(self):
        with self.assertRaises(uol_pkg.PkgError) as caught:
            self.sign(version="^1.0.0")
        self.assertEqual(caught.exception.code, "UOL-PKG-006")

    def test_an_unknown_registry_is_refused(self):
        with self.assertRaises(uol_pkg.PkgError) as caught:
            uol_pkg.sign(self.dir, SEED, "demo", "1.0.0", "main.uol", registry="npm")
        self.assertEqual(caught.exception.code, "UOL-PKG-005")

    def test_a_missing_entry_is_refused(self):
        with self.assertRaises(uol_pkg.PkgError) as caught:
            uol_pkg.sign(self.dir, SEED, "demo", "1.0.0", "nope.uol")
        self.assertEqual(caught.exception.code, "UOL-PKG-007")

    def test_ed25519_verification_rejects_a_tampered_signature(self):
        seed = bytes.fromhex(SEED)
        pub = uol_crypto.ed25519_pubkey(seed)
        sig = uol_crypto.ed25519_sign(seed, b"payload")
        self.assertTrue(uol_crypto.ed25519_verify(pub, b"payload", sig))
        self.assertFalse(uol_crypto.ed25519_verify(pub, b"payloaD", sig))
        broken = bytearray(sig)
        broken[5] ^= 1
        self.assertFalse(uol_crypto.ed25519_verify(pub, b"payload", bytes(broken)))


if __name__ == "__main__":
    unittest.main()


@unittest.skipUnless(uol_signer.available(), "ML-DSA needs uol-signer (cargo build)")
class PostQuantum(unittest.TestCase):
    """The ML-DSA-65 half of the signature, and --strict-pqc."""

    def setUp(self):
        self.dir = tempfile.mkdtemp()
        with open(os.path.join(self.dir, "main.uol"), "w") as fh:
            fh.write("mode read\nprint(1)\n")
        self.outside = tempfile.mkdtemp()
        self.made = uol_pkg.sign(self.dir, SEED, "demo", "1.0.0", "main.uol")

    def tearDown(self):
        shutil.rmtree(self.dir, ignore_errors=True)
        shutil.rmtree(self.outside, ignore_errors=True)

    def trust(self, text):
        path = os.path.join(self.outside, "trust.txt")
        with open(path, "w") as fh:
            fh.write(text + "\n")
        return path

    def code(self, *args, **kwargs):
        with self.assertRaises(uol_pkg.PkgError) as caught:
            uol_pkg.verify(*args, **kwargs)
        return caught.exception.code

    def test_both_signatures_and_both_keys_are_checked(self):
        sig = json.load(open(os.path.join(self.dir, uol_pkg.SIGNATURE)))
        self.assertEqual(sig["scheme"], "ed25519+ml-dsa-65")
        self.assertEqual((len(sig["pq_public_key"]), len(sig["pq_signature"])), (1952 * 2, 3309 * 2))
        report = uol_pkg.verify(self.dir, self.trust(self.made["trust_line"]), strict_pqc=True)
        self.assertEqual(report["post_quantum"], "verified")

    def test_a_trust_line_without_the_ml_dsa_key_is_not_enough_under_strict_pqc(self):
        old = self.trust(PUB)
        self.assertEqual(uol_pkg.verify(self.dir, old)["post_quantum"], "unanchored")
        self.assertEqual(self.code(self.dir, old, strict_pqc=True), "UOL-PKG-012")

    def test_another_ml_dsa_key_is_refused(self):
        # someone who could forge Ed25519 still needs the trusted ML-DSA key
        self.assertEqual(self.code(self.dir, self.trust("%s ml-dsa-65:%s" % (PUB, "00" * 32))), "UOL-PKG-004")

    def test_a_broken_ml_dsa_signature_is_refused(self):
        path = os.path.join(self.dir, uol_pkg.SIGNATURE)
        sig = json.load(open(path))
        sig["pq_signature"] = ("00" if sig["pq_signature"][:2] != "00" else "01") + sig["pq_signature"][2:]
        json.dump(sig, open(path, "w"))
        self.assertEqual(self.code(self.dir, self.trust(self.made["trust_line"])), "UOL-PKG-003")

    def test_an_ed25519_only_package_is_refused_under_strict_pqc(self):
        path = os.path.join(self.dir, uol_pkg.SIGNATURE)
        sig = json.load(open(path))
        json.dump({"scheme": "ed25519", "public_key": sig["public_key"], "signature": sig["signature"]}, open(path, "w"))
        self.assertTrue(uol_pkg.verify(self.dir, self.trust(PUB))["verified"])
        self.assertEqual(self.code(self.dir, self.trust(PUB), strict_pqc=True), "UOL-PKG-012")
