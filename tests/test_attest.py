"""Hybrid (Ed25519 + ML-DSA-65) attestations on the audit log and the SBOM.

The cases mirror the package tests: what matters most is what is refused.
"""

import json
import os
import shutil
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "sidecar"))
import uol_attest  # noqa: E402
import uol_auditlog  # noqa: E402
import uol_crypto  # noqa: E402
import uol_signer  # noqa: E402

SEED = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"
OTHER = "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb"
PUB = uol_crypto.ed25519_pubkey(bytes.fromhex(SEED)).hex()


@unittest.skipUnless(uol_signer.available(), "ML-DSA needs uol-signer (cargo build)")
class Attestations(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.outside = tempfile.mkdtemp()
        self.file = os.path.join(self.dir, "sbom.json")
        with open(self.file, "w") as fh:
            fh.write('{"bomFormat": "CycloneDX"}\n')
        self.made = uol_attest.sign(self.file, SEED)

    def tearDown(self):
        shutil.rmtree(self.dir, ignore_errors=True)
        shutil.rmtree(self.outside, ignore_errors=True)

    def trust(self, text):
        path = os.path.join(self.outside, "trust.txt")
        with open(path, "w") as fh:
            fh.write(text + "\n")
        return path

    def code(self, *args, **kwargs):
        with self.assertRaises(ValueError) as caught:
            uol_attest.verify(*args, **kwargs)
        return str(caught.exception).split(":")[0]

    def test_sign_then_verify_with_both_keys(self):
        sig = json.load(open(self.file + ".sig"))
        self.assertEqual(sig["scheme"], "ed25519+ml-dsa-65")
        self.assertEqual(sig["statement"]["file"], "sbom.json")
        self.assertEqual((len(sig["pq_public_key"]), len(sig["pq_signature"])), (1952 * 2, 3309 * 2))
        report = uol_attest.verify(self.file, self.trust(self.made["trust_line"]), strict_pqc=True)
        self.assertEqual((report["verified"], report["post_quantum"]), (True, "verified"))

    def test_the_keys_are_the_ones_packages_use(self):
        self.assertEqual(self.made["public_key"], PUB)

    def test_a_changed_file_is_refused(self):
        with open(self.file, "a") as fh:
            fh.write(" ")
        self.assertEqual(self.code(self.file, self.trust(self.made["trust_line"])), "UOL-ATTEST-002")

    def test_a_signature_moved_to_another_file_is_refused(self):
        other = os.path.join(self.dir, "other.json")
        shutil.copy(self.file, other)
        shutil.copy(self.file + ".sig", other + ".sig")
        # same bytes, but the statement names sbom.json
        self.assertEqual(self.code(other, self.trust(self.made["trust_line"])), "UOL-ATTEST-002")

    def test_no_trust_anchor_is_refused(self):
        self.assertEqual(self.code(self.file, None), "UOL-ATTEST-003")

    def test_an_untrusted_signer_is_refused(self):
        other = uol_crypto.ed25519_pubkey(bytes.fromhex(OTHER)).hex()
        self.assertEqual(self.code(self.file, self.trust(other)), "UOL-ATTEST-003")

    def test_another_ml_dsa_key_is_refused(self):
        self.assertEqual(self.code(self.file, self.trust("%s ml-dsa-65:%s" % (PUB, "00" * 32))), "UOL-ATTEST-003")

    def test_an_ed25519_only_trust_line_is_unanchored_and_refused_under_strict_pqc(self):
        old = self.trust(PUB)
        self.assertEqual(uol_attest.verify(self.file, old)["post_quantum"], "unanchored")
        self.assertEqual(self.code(self.file, old, strict_pqc=True), "UOL-ATTEST-004")

    def test_a_broken_signature_is_refused(self):
        for field in ("signature", "pq_signature"):
            uol_attest.sign(self.file, SEED)
            path = self.file + ".sig"
            sig = json.load(open(path))
            sig[field] = ("00" if sig[field][:2] != "00" else "01") + sig[field][2:]
            json.dump(sig, open(path, "w"))
            self.assertEqual(self.code(self.file, self.trust(self.made["trust_line"])), "UOL-ATTEST-002", field)

    def test_an_unknown_scheme_is_refused(self):
        path = self.file + ".sig"
        sig = json.load(open(path))
        sig["scheme"] = "ed25519"
        json.dump(sig, open(path, "w"))
        self.assertEqual(self.code(self.file, self.trust(PUB)), "UOL-ATTEST-002")

    def test_signing_needs_a_file_and_a_32_byte_seed(self):
        for path, seed in ((self.dir, SEED), (self.file, "00" * 31)):
            with self.assertRaises(ValueError) as caught:
                uol_attest.sign(path, seed)
            self.assertTrue(str(caught.exception).startswith("UOL-ATTEST-001"))


@unittest.skipUnless(uol_signer.available(), "ML-DSA needs uol-signer (cargo build)")
class AuditLog(unittest.TestCase):
    """A signed audit log: the chain says nothing was edited, the signature says who vouches."""

    def test_the_signature_catches_a_cut_tail_the_chain_cannot(self):
        work = tempfile.mkdtemp()
        try:
            log = os.path.join(work, "audit.jsonl")
            writer = uol_auditlog.AuditLog(log)
            for i in range(3):
                writer.append("node_call", {"n": i})
            made = uol_attest.sign(log, SEED)
            trust = os.path.join(work, "t.txt")
            with open(trust, "w") as fh:
                fh.write(made["trust_line"] + "\n")
            self.assertTrue(uol_attest.verify(log, trust, strict_pqc=True)["verified"])
            # dropping the last entry leaves an intact chain, so only the
            # signature can tell that the log was cut
            lines = open(log).read().splitlines()
            with open(log, "w") as fh:
                fh.write("\n".join(lines[:-1]) + "\n")
            with self.assertRaises(ValueError) as caught:
                uol_attest.verify(log, trust)
            self.assertIn("UOL-ATTEST-002", str(caught.exception))
        finally:
            shutil.rmtree(work, ignore_errors=True)

if __name__ == "__main__":
    unittest.main()
