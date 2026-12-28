"""Groth16 on BLS12-381 and EIP-4844's KZG point evaluation, through the `uol` binary.

Both are verified in Rust (crates/uol-core/src/zk.rs), whose own tests
run the consensus specification's 122 `verify_kzg_proof` cases and a Groth16
setup and prover written there. These tests check what a program sees: the
two builtins in every mode and language, every refusal by its code, and that
KZG is refused before it runs when the program declares no setup
(specification 1.1, section 12). The proof in
tests/vectors/groth16-bls12-381/cubic.json is also checked here, with Python's
own integers, to be made of points on BLS12-381 written in snarkjs's order.
"""

import copy
import hashlib
import json
import os
import re
import subprocess
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
VECTORS = os.path.join(ROOT, "tests", "vectors")

P = 0x1A0111EA397FE69A4B1BA7B6434BACD764774B84F38512BF6730D2A0F6B0F6241EABFFFEB153FFFFB9FEFFFFFFFFAAAB
R = 0x73EDA753299D7D483339D80809A1D80553BDA402FFFE5BFEFFFFFFFF00000001


def load(path):
    with open(os.path.join(VECTORS, path), encoding="utf-8") as fh:
        return json.load(fh)


def fp2_mul(a, b):
    # (a0 + a1 u)(b0 + b1 u) with u^2 = -1
    return ((a[0] * b[0] - a[1] * b[1]) % P, (a[0] * b[1] + a[1] * b[0]) % P)


def on_g1(pt):
    x, y = int(pt[0]), int(pt[1])
    return (y * y - x * x * x - 4) % P == 0


def on_g2(pt):
    x = (int(pt[0][0]), int(pt[0][1]))
    y = (int(pt[1][0]), int(pt[1][1]))
    lhs = fp2_mul(y, y)
    rhs = fp2_mul(fp2_mul(x, x), x)
    rhs = ((rhs[0] + 4) % P, (rhs[1] + 4) % P)  # + 4(1 + u)
    return lhs == rhs


def compress_g2(pt):
    """The 96-byte compressed form of a G2 point (x.c1 || x.c0, with the
    compression flag and, when y is the larger of y and -y, the sort flag)."""
    x0, x1 = int(pt[0][0]), int(pt[0][1])
    y0, y1 = int(pt[1][0]), int(pt[1][1])
    half = (P - 1) // 2
    largest = y1 > half if y1 else y0 > half
    raw = bytearray(x1.to_bytes(48, "big") + x0.to_bytes(48, "big"))
    raw[0] |= 0x80 | (0x20 if largest else 0)
    return "0x" + raw.hex()


def binary():
    for kind in ("release", "debug"):
        path = os.path.join(ROOT, "target", kind, "uol")
        if os.path.exists(path):
            return path
    return None


class Fixture(unittest.TestCase):
    def test_the_points_are_on_bls12_381_in_snarkjs_order(self):
        f = load("groth16-bls12-381/cubic.json")
        vk, proof = f["verification_key"], f["proof"]
        self.assertEqual(vk["curve"], "bls12381")
        for pt in [vk["vk_alpha_1"], proof["pi_a"], proof["pi_c"]] + vk["IC"]:
            self.assertTrue(on_g1(pt), pt)
            self.assertTrue(all(0 <= int(c) < P for c in pt[:2]))
        for pt in (vk["vk_beta_2"], vk["vk_gamma_2"], vk["vk_delta_2"], proof["pi_b"]):
            self.assertTrue(on_g2(pt), pt)
            # x0 + x1 u: swapping the halves gives a point off the twist
            self.assertFalse(on_g2([[pt[0][1], pt[0][0]], pt[1]]))
        # the samples outside the subgroups are on their curves, so only the
        # subgroup check can refuse them
        self.assertTrue(on_g1(f["g1_off_subgroup"]))
        self.assertTrue(on_g2(f["g2_off_subgroup"]))
        self.assertEqual(f["public"], ["35"])

    def test_the_kzg_vectors_and_setup_are_what_their_readme_says(self):
        cases = load("kzg/verify_kzg_proof.json")["cases"]
        outputs = [c["output"] for c in cases.values()]
        self.assertEqual((outputs.count(True), outputs.count(False), outputs.count(None)), (54, 48, 20))
        setup = load("kzg/mainnet-setup.json")
        self.assertEqual((setup["protocol"], len(setup["tau_g2"])), ("kzg", 2 + 192))


class Language(unittest.TestCase):
    def setUp(self):
        self.bin = binary()
        if self.bin is None:
            self.skipTest("build first: cargo build")
        self.f = load("groth16-bls12-381/cubic.json")
        self.setup = load("kzg/mainnet-setup.json")
        self.cases = load("kzg/verify_kzg_proof.json")["cases"]

    def run_uol(self, src, *flags, command="run"):
        with tempfile.NamedTemporaryFile("w", suffix=".uol", delete=False, encoding="utf-8") as fh:
            fh.write(src)
        try:
            return subprocess.run([self.bin, command, fh.name, *flags], capture_output=True, text=True, timeout=120)
        finally:
            os.unlink(fh.name)

    def groth(self, vk, proof, public, mode="audit", word="zk_verify"):
        src = "mode %s\nlet r = %s(%s, %s, %s)\nprint(r[\"valid\"])\n" % (
            mode, word, json.dumps(vk), json.dumps(proof), json.dumps(public))
        return self.run_uol(src)

    def kzg(self, case, mode="audit", word="kzg_verify", setup=None, extra=""):
        i = self.cases[case]["input"]
        args = ", ".join(json.dumps(i[k]) for k in ("commitment", "z", "y", "proof"))
        src = "mode %s\nlet setup = %s\nlet r = %s(setup, %s%s)\nprint(r[\"valid\"])\n" % (
            mode, json.dumps(setup or self.setup), word, args, extra)
        return self.run_uol(src)

    def code(self, proc):
        self.assertNotEqual(proc.returncode, 0, proc.stdout)
        found = re.search(r"UOL-[A-Z]+-\d{3}", proc.stderr)
        return found.group(0) if found else proc.stderr

    # ---------------------------------------------------------------- Groth16

    def test_groth16_on_bls12_381_in_every_mode_and_language(self):
        vk, proof = self.f["verification_key"], self.f["proof"]
        for mode, word in (("audit", "zk_verify"), ("read", "vérifier_zk"), ("sign", "تحقق_من_الإثبات_الصفري")):
            ok = self.groth(vk, proof, ["35"], mode, word)
            self.assertEqual((ok.returncode, ok.stdout.split()), (0, ["true"]), ok.stderr)
            no = self.groth(vk, proof, ["36"], mode, word)
            self.assertEqual((no.returncode, no.stdout.split()), (0, ["false"]), no.stderr)

    def test_a_tampered_groth16_proof_or_key_is_invalid_or_refused(self):
        vk, proof = self.f["verification_key"], self.f["proof"]
        swapped = dict(proof, pi_a=proof["pi_c"], pi_c=proof["pi_a"])
        self.assertEqual(self.groth(vk, swapped, ["35"]).stdout.split(), ["false"])
        other_ic = dict(vk, IC=[vk["IC"][1], vk["IC"][0]])
        self.assertEqual(self.groth(other_ic, proof, ["35"]).stdout.split(), ["false"])
        off = copy.deepcopy(proof)
        off["pi_c"][1] = str((int(off["pi_c"][1]) + 1) % P)
        self.assertEqual(self.code(self.groth(vk, off, ["35"])), "UOL-ZK-002")
        self.assertEqual(self.code(self.groth(vk, dict(proof, pi_a=self.f["g1_off_subgroup"]), ["35"])), "UOL-ZK-002")
        self.assertEqual(self.code(self.groth(vk, dict(proof, pi_b=self.f["g2_off_subgroup"]), ["35"])), "UOL-ZK-002")
        self.assertEqual(self.code(self.groth(dict(vk, vk_gamma_2=self.f["g2_off_subgroup"]), proof, ["35"])),
                         "UOL-ZK-002")
        too_big = copy.deepcopy(proof)
        too_big["pi_a"][0] = str(P)
        self.assertEqual(self.code(self.groth(vk, too_big, ["35"])), "UOL-ZK-002")
        self.assertEqual(self.code(self.groth(vk, proof, [str(R)])), "UOL-ZK-004")
        self.assertEqual(self.code(self.groth(vk, proof, ["35", "1"])), "UOL-ZK-004")
        self.assertEqual(self.code(self.groth(dict(vk, IC=vk["IC"] + [vk["IC"][0]]), proof, ["35"])), "UOL-ZK-001")
        self.assertEqual(self.code(self.groth(dict(vk, IC=[]), proof, [])), "UOL-ZK-001")
        self.assertEqual(self.code(self.groth(vk, dict(proof, curve="bn128"), ["35"])), "UOL-ZK-003")
        self.assertEqual(self.code(self.groth(dict(vk, protocol="plonk"), proof, ["35"])), "UOL-ZK-003")

    def test_an_unknown_curve_is_refused_by_code_before_any_verifier(self):
        vk, proof = self.f["verification_key"], self.f["proof"]
        for curve in ("secp256k1", "bls12377", "BN-P256"):
            proc = self.groth(dict(vk, curve=curve), proof, ["35"])
            self.assertEqual(self.code(proc), "UOL-ZK-003", curve)
        # the name is read without regard to case
        self.assertEqual(self.groth(dict(vk, curve="BLS12381"), proof, ["35"]).stdout.split(), ["true"])

    def test_the_example_verifies_its_proof_and_only_for_its_input(self):
        proc = subprocess.run([self.bin, "run", os.path.join(ROOT, "examples", "zk_bls.uol")],
                              capture_output=True, text=True, timeout=120)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(proc.stdout.strip().splitlines(),
                         ["the proof for 35 holds: true", "the same proof for 36 holds: false"])

    # ---------------------------------------------------------------- KZG

    def test_kzg_in_every_mode_and_language_and_read_only(self):
        for mode, word in (("audit", "kzg_verify"), ("read", "vérifier_kzg"), ("sign", "تحقق_من_إثبات_الالتزام")):
            for case, want in (("verify_kzg_proof_case_correct_proof_3_1", "true"),
                               ("verify_kzg_proof_case_incorrect_proof_3_1", "false")):
                proc = self.kzg(case, mode, word)
                self.assertEqual((proc.returncode, proc.stdout.split()), (0, [want]), (mode, case, proc.stderr))
        i = self.cases["verify_kzg_proof_case_correct_proof_2_0"]["input"]
        src = "mode read\nlet setup = %s\nprint(kzg_verify(setup, %s)[\"valid\"])\n" % (
            json.dumps(self.setup), ", ".join(json.dumps(i[k]) for k in ("commitment", "z", "y", "proof")))
        proc = self.run_uol(src, "--read-only")
        self.assertEqual((proc.returncode, proc.stdout.split()), (0, ["true"]), proc.stderr)

    def test_kzg_agrees_with_the_consensus_specification_through_the_binary(self):
        # one case of each kind; crates/uol-core/tests/zk.rs runs all 122
        kinds = {}
        for name, case in sorted(self.cases.items()):
            kind = name.rsplit("_", 1)[0] if name[-1].isdigit() else name
            kinds.setdefault(kind, (name, case))
        self.assertGreaterEqual(len(kinds), 15)
        for kind, (name, case) in kinds.items():
            proc = self.kzg(name)
            if case["output"] is None:
                self.assertIn(self.code(proc), ("UOL-ZK-001", "UOL-ZK-002", "UOL-ZK-004"), name)
            else:
                self.assertEqual(proc.stdout.split(), [json.dumps(case["output"])], (name, proc.stderr))

    def test_the_versioned_hash_is_checked_when_given(self):
        case = "verify_kzg_proof_case_correct_proof_3_1"
        i = self.cases[case]["input"]
        vh = "0x01" + hashlib.sha256(bytes.fromhex(i["commitment"][2:])).hexdigest()[2:]
        self.assertEqual(self.kzg(case, extra=", %s" % json.dumps(vh)).stdout.split(), ["true"])
        wrong = "0x02" + vh[4:]
        self.assertEqual(self.kzg(case, extra=", %s" % json.dumps(wrong)).stdout.split(), ["false"])
        self.assertEqual(self.code(self.kzg(case, extra=', "0x01"')), "UOL-ZK-001")

    def test_a_kzg_proof_holds_under_its_declared_setup_only(self):
        case = "verify_kzg_proof_case_correct_proof_3_1"
        # another point of G2 (the Groth16 key's delta) as [tau]G2: a setup, not the ceremony's
        other = dict(self.setup, tau_g2=compress_g2(self.f["verification_key"]["vk_delta_2"]))
        self.assertEqual(self.kzg(case, setup=other).stdout.split(), ["false"])
        self.assertEqual(self.code(self.kzg(case, setup=dict(self.setup, curve="bn128"))), "UOL-ZK-003")
        not_a_point = dict(self.setup, tau_g2="0x" + "11" * 96)
        self.assertEqual(self.code(self.kzg(case, setup=not_a_point)), "UOL-ZK-002")

    def test_kzg_with_no_declared_setup_is_refused_by_check(self):
        i = self.cases["verify_kzg_proof_case_correct_proof_3_1"]["input"]
        args = ", ".join(json.dumps(i[k]) for k in ("commitment", "z", "y", "proof"))
        programs = [
            "mode audit\nprint(kzg_verify(%s))\n" % args,
            "mode audit\nprint(kzg_verify(\"0x00\", %s))\n" % args,
            "mode audit\nprint(kzg_verify({\"tau_g2\": \"0x00\"}, %s))\n" % args,
            "mode audit\nlet setup = {\"protocol\": \"kzg\"}\nprint(kzg_verify(setup, %s))\n" % args,
        ]
        for src in programs:
            proc = self.run_uol(src, command="check")
            self.assertEqual(self.code(proc), "UOL-ZK-005", src)
        proc = subprocess.run([self.bin, "check", os.path.join(ROOT, "examples", "refused", "kzg-without-setup.uol")],
                              capture_output=True, text=True, timeout=120)
        self.assertEqual(self.code(proc), "UOL-ZK-005")
        # a setup computed at run time is checked then, with the same code
        proc = self.run_uol("mode audit\nlet s = str(1)\nprint(kzg_verify(s, %s))\n" % args)
        self.assertEqual(self.code(proc), "UOL-ZK-005")
        proc = self.run_uol("mode audit\nfn setup()\n  return {\"protocol\": \"kzg\"}\nend\n"
                            "print(kzg_verify(setup(), %s))\n" % args)
        self.assertEqual(self.code(proc), "UOL-ZK-005")

    def test_the_kzg_example_runs(self):
        proc = subprocess.run([self.bin, "run", os.path.join(ROOT, "examples", "kzg.uol")],
                              capture_output=True, text=True, timeout=120)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        out = proc.stdout.strip().splitlines()
        self.assertEqual(out[0], "the commitment opens to y at z: true")
        self.assertTrue(out[1].startswith("its versioned hash: 0x01"))
        self.assertEqual(out[2:], ["and matches it: true", "the same proof for another y holds: false"])

    def test_the_compiled_targets_refuse_both_by_code(self):
        for example in ("zk_bls.uol", "kzg.uol"):
            for target in ("js", "rust"):
                with tempfile.TemporaryDirectory() as out:
                    proc = subprocess.run([self.bin, "build", os.path.join(ROOT, "examples", example), "--target",
                                           target, "--out", os.path.join(out, "program")],
                                          capture_output=True, text=True, timeout=120)
                self.assertEqual(self.code(proc), "UOL-CODEGEN-002", (example, target))


if __name__ == "__main__":
    unittest.main()
