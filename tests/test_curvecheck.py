"""`audit(curve)` runs through the vendored curvecheck, and a disagreement is refused.

curvecheck is the owner's lab, vendored under vendor/curvecheck at the commit
vendor/VENDOR.md pins. These tests prove four things: the audit really runs
through it (the backend names it, at that commit), a deliberately broken curve
is flagged by both audits on the same property, a forced disagreement between
the two is refused with UOL-AUDIT-001 rather than settled, and what curvecheck
checks beyond the built-in audit reaches the result.
"""

from __future__ import annotations

import dataclasses
import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "sidecar"))

import uol_audit  # noqa: E402
import uol_labs  # noqa: E402

BINARY = next((os.path.join(ROOT, "target", p, "uol") for p in ("release", "debug")
               if os.path.exists(os.path.join(ROOT, "target", p, "uol"))), None)

SECP = uol_audit.CURVES["secp256k1"]
#: a prime that divides p - 1 for secp256k1's field: as a group order it has
#: embedding degree 1, the textbook transfer (MOV/Frey-Rueck) weakness
P_MINUS_1_FACTOR = (SECP["p"] - 1) // (2 * 3 * 7 * 13441)


def read(*parts: str) -> str:
    with open(os.path.join(ROOT, *parts), encoding="utf-8") as fh:
        return fh.read()


def pinned_commit() -> str:
    text = read("vendor", "VENDOR.md")
    return re.search(r"^\| `curvecheck/` \|[^\n]*?`([0-9a-f]{40})`", text, re.M).group(1)


def vendored_version() -> str:
    text = read("vendor", "curvecheck", "pyproject.toml")
    return re.search(r'^version = "([^"]+)"', text, re.M).group(1)


class RunsThroughCurvecheck(unittest.TestCase):
    def test_the_vendored_copy_is_the_one_imported(self):
        self.assertIsNotNone(uol_labs.curvecheck, "vendor/curvecheck did not import")
        self.assertTrue(os.path.abspath(uol_labs.curvecheck.__file__).startswith(
            os.path.join(ROOT, "vendor", "curvecheck", "src")), uol_labs.curvecheck.__file__)
        self.assertEqual(uol_labs.CURVECHECK_VERSION, vendored_version())

    def test_the_backend_names_curvecheck_at_its_pinned_commit(self):
        want = "curvecheck %s @ %s" % (vendored_version(), pinned_commit()[:7])
        for curve in ("secp256k1", "p256", "ed25519", "curve25519"):
            self.assertEqual(uol_audit.audit(curve)["backend"], want, curve)
        self.assertEqual(uol_labs.status()["curvecheck"], want)

    def test_every_shared_property_was_compared(self):
        r = uol_audit.audit("secp256k1")
        self.assertEqual(r["curvecheck"]["agreed"],
                         ["parameters", "prime_field", "prime_order", "embedding_degree_le_64", "security_bits_rho"])

    def test_what_only_curvecheck_checks_is_in_the_result(self):
        secp = uol_audit.audit("secp256k1")["curvecheck"]
        self.assertEqual(len(secp["criteria"]), 13)
        # SafeCurves' published verdicts: |D| = 3 for secp256k1, no ladder, no
        # complete law, no Elligator map; the twist and the base point pass
        self.assertEqual(secp["failed"], ["disc", "ladder", "complete", "ind"])
        self.assertEqual(secp["criteria"]["twist"], "pass")
        self.assertEqual(secp["criteria"]["base"], "pass")
        self.assertEqual(secp["rho_bits"], 127.8)
        self.assertFalse(secp["seed"]["applicable"])  # SEC 2 records no seed
        p256 = uol_audit.audit("p256")["curvecheck"]
        self.assertTrue(p256["seed"]["derives"])  # the X9.62 derivation reproduces c
        self.assertIn("rigid", p256["failed"])
        ed = uol_audit.audit("ed25519")["curvecheck"]
        self.assertEqual((ed["curve"], ed["failed"], ed["partial"]), ("Ed25519", [], []))
        self.assertTrue(ed["conclusion"])
        self.assertTrue(any("implementations" in item for item in ed["not_checked"]))

    def test_curve25519_is_audited_in_its_own_shape(self):
        r = uol_audit.audit("curve25519")
        self.assertEqual(r["curve"], "ed25519")  # the built-in table has one entry for both
        self.assertEqual((r["curvecheck"]["curve"], r["curvecheck"]["shape"]), ("Curve25519", "montgomery"))

    def test_the_notes_no_longer_send_the_reader_to_curvecheck_for_code(self):
        notes = " ".join(uol_audit.audit("p256")["notes"])
        self.assertIn("NOT evaluated, here or by curvecheck", notes)
        self.assertIn("ran its 13 criteria on P-256", notes)

    def test_through_the_sidecar_process(self):
        proc = subprocess.run([sys.executable, os.path.join(ROOT, "sidecar", "uol_sidecar.py")],
                              input=json.dumps({"jsonrpc": "2.0", "id": 1, "method": "audit.curve",
                                                "params": {"curve": "secp256k1"}}) + "\n",
                              capture_output=True, text=True, cwd=os.path.join(ROOT, "sidecar"), timeout=60)
        result = json.loads(proc.stdout.splitlines()[0])["result"]
        self.assertTrue(result["backend"].startswith("curvecheck "), result["backend"])
        self.assertEqual(result["curvecheck"]["criteria"]["disc"], "fail")


class BrokenCurvesAreFlaggedByBoth(unittest.TestCase):
    """The same broken parameter set, given to both audits."""

    def both(self, **change):
        lab = dataclasses.replace(uol_labs.curvecheck_curve("secp256k1"), **change)
        return uol_audit.audit_parameters("secp256k1", dict(SECP, **change), lab)

    def test_a_wrong_group_order(self):
        r = self.both(n=SECP["n"] + 2)  # even, so composite
        self.assertFalse(r["prime_order"])
        self.assertIn("prime_order", r["curvecheck"]["agreed"])
        self.assertEqual(r["curvecheck"]["criteria"]["base"], "fail")  # n is not prime, and n*G is not O
        self.assertIsNone(r["curvecheck"]["conclusion"], "a verdict written for the real curve must not be shown")

    def test_an_order_with_embedding_degree_one(self):
        r = self.both(n=P_MINUS_1_FACTOR)
        self.assertTrue(r["prime_order"])
        self.assertEqual(r["embedding_degree_le_64"], 1)
        self.assertEqual(r["curvecheck"]["criteria"]["transfer"], "fail")
        self.assertEqual(r["curvecheck"]["embedding_degree_le_10000"], 1)
        self.assertIn("embedding_degree_le_64", r["curvecheck"]["agreed"])
        self.assertLess(r["security_bits_rho"], 120)  # what the audit_curve agent fails on


class DisagreementIsRefused(unittest.TestCase):
    def assertRefused(self, what):
        with self.assertRaises(uol_audit.AuditDisagreement) as ctx:
            uol_audit.audit("secp256k1")
        self.assertEqual(ctx.exception.code, "UOL-AUDIT-001")
        self.assertTrue(str(ctx.exception).startswith("UOL-AUDIT-001: "), str(ctx.exception))
        self.assertIn("secp256k1's %s" % what, str(ctx.exception))
        return str(ctx.exception)

    def lab_says(self, change):
        real = uol_labs.curvecheck_audit

        def patched(curve):
            out = real(curve)
            change(out)
            return out
        return mock.patch.object(uol_labs, "curvecheck_audit", patched)

    def test_on_the_primality_of_the_order(self):
        with self.lab_says(lambda out: out.update(order_is_prime=False)):
            message = self.assertRefused("prime_order")
        self.assertIn("curvecheck says False, the built-in says True", message)

    def test_on_the_primality_of_the_field(self):
        def fail_field(out):
            for check in out["checks"]:
                if check["key"] == "field":
                    check["status"] = "fail"
        with self.lab_says(fail_field):
            self.assertRefused("prime_field")

    def test_on_a_small_embedding_degree(self):
        with self.lab_says(lambda out: out["cost"].update(embedding_degree=2, embedding_capped=False)):
            self.assertRefused("embedding_degree_le_64")

    def test_on_the_generic_security(self):
        with self.lab_says(lambda out: out["cost"].update(security_bits=out["cost"]["security_bits"] - 1)):
            self.assertRefused("security_bits_rho")
        # one rounding step of the printed decimal is the same answer
        with self.lab_says(lambda out: out["cost"].update(security_bits=out["cost"]["security_bits"] - 0.05)):
            self.assertEqual(uol_audit.audit("secp256k1")["security_bits_rho"], 128.0)

    def test_when_uols_table_is_not_the_published_curve(self):
        with mock.patch.dict(uol_audit.CURVES, {"secp256k1": dict(SECP, b=5)}):
            message = self.assertRefused("parameters")
        self.assertIn("b in UOL's table", message)

    def test_the_built_in_alone_says_so(self):
        with mock.patch.object(uol_labs, "curvecheck_curve", lambda key: None):
            r = uol_audit.audit("secp256k1")
        self.assertEqual(r["backend"], "uol builtin")
        self.assertNotIn("curvecheck", r)

    def test_the_refusal_is_documented(self):
        page = read("docs", "refusals.md")
        self.assertIn("`UOL-AUDIT-001`", page)


class Sbom(unittest.TestCase):
    def test_the_vendored_labs_are_components_at_their_pins(self):
        out = os.path.join(tempfile.mkdtemp(), "sbom.json")
        subprocess.run([sys.executable, os.path.join(ROOT, "scripts", "sbom.py"), out], check=True,
                       capture_output=True, cwd=ROOT, timeout=120)
        with open(out, encoding="utf-8") as fh:
            components = json.load(fh)["components"]
        vendored = {c["name"]: c for c in components if c["ecosystem"] == "vendored"}
        self.assertEqual(sorted(vendored), ["curvecheck", "indexer-lab", "registry-lab", "rpc-mesh"])
        self.assertEqual(vendored["curvecheck"]["commit"], pinned_commit())
        self.assertEqual(vendored["curvecheck"]["version"], vendored_version())
        self.assertEqual(vendored["curvecheck"]["license"], "MIT")


@unittest.skipUnless(BINARY, "build first: cargo build --release")
class FromAProgram(unittest.TestCase):
    def test_a_program_sees_curvechecks_verdict(self):
        state = tempfile.mkdtemp()
        path = os.path.join(state, "audit.uol")
        with open(path, "w", encoding="utf-8") as fh:
            fh.write('mode audit\nlet r = audit("p256")\n'
                     'print(r["backend"])\nprint(str(r["curvecheck"]["seed"]["derives"]))\n'
                     'print(r["curvecheck"]["criteria"]["rigid"])\n')
        proc = subprocess.run([BINARY, "run", path], capture_output=True, text=True, cwd=ROOT, timeout=120,
                              env=dict(os.environ, UOL_STATE_DIR=state))
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(proc.stdout.strip().splitlines(),
                         ["curvecheck %s @ %s" % (vendored_version(), pinned_commit()[:7]), "true", "fail"])



class PairingCurves(unittest.TestCase):
    """BN254 and BLS12-381, the curves UOL verifies with (deviations section 135)."""

    def test_the_parameters_are_the_published_ones(self):
        # computed in the table from each family's seed; checked here against the published values
        bn = uol_audit.CURVES["bn254"]
        self.assertEqual(bn["p"], 21888242871839275222246405745257275088696311157297823662689037894645226208583)
        self.assertEqual(bn["n"], 21888242871839275222246405745257275088548364400416034343698204186575808495617)
        bls = uol_audit.CURVES["bls12_381"]
        self.assertEqual(hex(bls["p"]), "0x1a0111ea397fe69a4b1ba7b6434bacd764774b84f38512bf6730d2a0f6b0f6241e"
                                        "abfffeb153ffffb9feffffffffaaab")
        self.assertEqual(hex(bls["n"]), "0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001")
        self.assertEqual(hex(bls["h"]), "0x396c8c005555e1568c00aaab0000aaab")
        # G1's order is h * r = p + 1 - t, with trace t = x + 1
        self.assertEqual(bls["h"] * bls["n"], bls["p"] + 1 - (uol_audit._BLS_X + 1))

    def test_both_are_audited_as_pairing_curves_with_embedding_degree_12(self):
        for name in ("bn254", "alt_bn128", "bls12_381", "bls12-381"):
            r = uol_audit.audit(name)
            self.assertTrue(r["prime_field"] and r["prime_order"], name)
            self.assertEqual(r["embedding_degree_le_64"], 12, name)
            self.assertTrue(r["pairing_friendly"], name)
            self.assertEqual(r["backend"], "uol builtin", name)  # curvecheck does not carry them
            self.assertTrue(any("by design" in n for n in r["notes"]), name)
            self.assertTrue(any("not a curve to sign with" in n for n in r["notes"]), name)
        self.assertEqual(uol_audit.audit("bn254")["security_bits_pairing"], "about 100")
        self.assertIsNone(uol_audit.audit("secp256k1")["security_bits_pairing"])

    def test_a_table_whose_embedding_degree_is_wrong_is_refused(self):
        broken = dict(uol_audit.CURVES["bn254"])
        broken["pairing"] = dict(broken["pairing"], embedding_degree=6)
        with self.assertRaises(uol_audit.AuditDisagreement) as caught:
            uol_audit.audit_parameters("bn254", broken)
        self.assertEqual(caught.exception.code, "UOL-AUDIT-001")

    @unittest.skipIf(BINARY is None, "build uol first")
    def test_a_program_audits_both(self):
        with tempfile.NamedTemporaryFile("w", suffix=".uol", delete=False, encoding="utf-8") as fh:
            fh.write('mode audit\nprint(audit("bn254")["embedding_degree_le_64"])\n'
                     'print(audit("bls12_381")["pairing_friendly"])\n')
        self.addCleanup(os.unlink, fh.name)
        out = subprocess.run([BINARY, "run", fh.name], capture_output=True, text=True, cwd=ROOT, timeout=120)
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertEqual(out.stdout.split(), ["12", "true"])


if __name__ == "__main__":
    unittest.main()
