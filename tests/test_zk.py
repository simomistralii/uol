"""Groth16 on BN254 (sidecar/uol_bn254.py), and zk_verify in the language.

The curve and the pairing are checked by their own laws (the generators are on
their curves and of order N, the pairing is bilinear and not degenerate) and,
on a real node, against Ethereum's precompiles: anvil's ecPairing (0x08) gives
the same answer for the same pairs (tests/test_tx.py). A Groth16 verification
key and proofs are made here with the setup's trapdoor known, which is how a
simulator makes proofs that verify; the verifier cannot tell, so they test the
verification equation, the parsing of snarkjs's format and every refusal.
"""

import json
import os
import random
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "sidecar"))

import uol_bn254 as bn  # noqa: E402


def g1_json(pt):
    return [str(pt[0].v), str(pt[1].v), "1"]


def g2_json(pt):
    return [[str(pt[0].c[0]), str(pt[0].c[1])], [str(pt[1].c[0]), str(pt[1].c[1])], ["1", "0"]]


def setup(n_public: int, seed: int = 7):
    """A verification key with its trapdoor, for a circuit with n_public inputs."""
    rnd = random.Random(seed)
    t = {k: rnd.randrange(1, bn.N) for k in ("alpha", "beta", "gamma", "delta")}
    t["u"] = [rnd.randrange(1, bn.N) for _ in range(n_public + 1)]
    vk = {"protocol": "groth16", "curve": "bn128", "nPublic": n_public,
          "vk_alpha_1": g1_json(bn.multiply(bn.G1, t["alpha"])),
          "vk_beta_2": g2_json(bn.multiply(bn.G2, t["beta"])),
          "vk_gamma_2": g2_json(bn.multiply(bn.G2, t["gamma"])),
          "vk_delta_2": g2_json(bn.multiply(bn.G2, t["delta"])),
          "IC": [g1_json(bn.multiply(bn.G1, u)) for u in t["u"]]}
    return vk, t


def prove(t: dict, public: list, seed: int = 11):
    """A proof that verifies for `public`, made with the trapdoor: pick A and B,
    and solve the equation for C."""
    rnd = random.Random(seed)
    a, b = rnd.randrange(1, bn.N), rnd.randrange(1, bn.N)
    x = (t["u"][0] + sum(int(p) * u for p, u in zip(public, t["u"][1:]))) % bn.N
    c = (a * b - t["alpha"] * t["beta"] - x * t["gamma"]) * pow(t["delta"], -1, bn.N) % bn.N
    return {"protocol": "groth16", "curve": "bn128", "pi_a": g1_json(bn.multiply(bn.G1, a)),
            "pi_b": g2_json(bn.multiply(bn.G2, b)), "pi_c": g1_json(bn.multiply(bn.G1, c))}


class Curve(unittest.TestCase):
    def test_generators(self):
        self.assertTrue(bn.on_curve(bn.G1, bn.B1))
        self.assertTrue(bn.on_curve(bn.G2, bn.B2))
        self.assertIsNone(bn.multiply(bn.G1, bn.N))
        self.assertIsNone(bn.multiply(bn.G2, bn.N))
        self.assertEqual(bn.add(bn.G1, bn.G1), bn.multiply(bn.G1, 2))
        self.assertEqual(bn.add(bn.multiply(bn.G2, 5), bn.neg(bn.multiply(bn.G2, 2))), bn.multiply(bn.G2, 3))

    def test_field_inverses(self):
        for x in (bn.FQ2([3, 4]), bn.FQ12(list(range(1, 13)))):
            self.assertEqual(x * x.inv(), type(x).one())

    def test_the_pairing_is_bilinear_and_not_degenerate(self):
        e = bn.pairing(bn.G2, bn.G1)
        self.assertNotEqual(e, bn.FQ12.one())
        self.assertEqual(e ** bn.N, bn.FQ12.one())
        self.assertEqual(bn.pairing(bn.multiply(bn.G2, 3), bn.multiply(bn.G1, 5)), e ** 15)
        self.assertTrue(bn.pairing_check([(bn.multiply(bn.G1, 6), bn.G2),
                                          (bn.neg(bn.multiply(bn.G1, 2)), bn.multiply(bn.G2, 3))]))
        self.assertFalse(bn.pairing_check([(bn.multiply(bn.G1, 6), bn.G2),
                                           (bn.neg(bn.multiply(bn.G1, 2)), bn.multiply(bn.G2, 4))]))
        self.assertTrue(bn.pairing_check([]))

    def test_points_from_outside_are_checked(self):
        for bad in ((1, 3), (bn.P, 2)):
            with self.assertRaises(ValueError) as ctx:
                bn.g1_point(*bad)
            self.assertIn("UOL-ZK-002", str(ctx.exception))
        g = bn.G2
        with self.assertRaises(ValueError):
            bn.g2_point(g[0].c[0], g[0].c[1], g[1].c[0], (g[1].c[1] + 1) % bn.P)
        self.assertIsNone(bn.g1_point(0, 0))

    def test_eip197_encoding(self):
        self.assertEqual(bn.encode_g1(bn.G1), (1).to_bytes(32, "big") + (2).to_bytes(32, "big"))
        enc = bn.encode_g2(bn.G2)
        self.assertEqual(int.from_bytes(enc[:32], "big"), bn.G2[0].c[1])  # imaginary part first
        self.assertEqual(int.from_bytes(enc[32:64], "big"), bn.G2[0].c[0])


class Groth16(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.vk, cls.t = setup(2)
        cls.public = ["33", "12345678901234567890123456789012345678901234567890"]
        cls.proof = prove(cls.t, cls.public)

    def code(self, *args):
        with self.assertRaises(ValueError) as ctx:
            bn.groth16_verify(*args)
        return str(ctx.exception).split(":")[0]

    def test_a_proof_verifies_for_its_inputs_only(self):
        out = bn.groth16_verify(self.vk, self.proof, self.public)
        self.assertEqual((out["valid"], out["public_inputs"]), (True, 2))
        self.assertFalse(bn.groth16_verify(self.vk, self.proof, ["34", self.public[1]])["valid"])
        self.assertFalse(bn.groth16_verify(self.vk, self.proof, list(reversed(self.public)))["valid"])

    def test_a_changed_proof_does_not_verify(self):
        swapped = dict(self.proof, pi_a=self.proof["pi_c"], pi_c=self.proof["pi_a"])
        self.assertFalse(bn.groth16_verify(self.vk, swapped, self.public)["valid"])
        other = prove(self.t, self.public, seed=12)
        mixed = dict(self.proof, pi_c=other["pi_c"])
        self.assertFalse(bn.groth16_verify(self.vk, mixed, self.public)["valid"])
        self.assertTrue(bn.groth16_verify(self.vk, other, self.public)["valid"])

    def test_another_key_does_not_verify_it(self):
        vk2, _t = setup(2, seed=8)
        self.assertFalse(bn.groth16_verify(vk2, self.proof, self.public)["valid"])

    def test_numbers_as_snarkjs_writes_them_or_as_hex(self):
        hexed = ["0x21", hex(int(self.public[1]))]
        self.assertTrue(bn.groth16_verify(self.vk, self.proof, hexed)["valid"])

    def test_refusals(self):
        self.assertEqual(self.code(self.vk, self.proof, self.public[:1]), "UOL-ZK-004")
        self.assertEqual(self.code(self.vk, self.proof, [str(bn.N), "1"]), "UOL-ZK-004")
        self.assertEqual(self.code(dict(self.vk, protocol="plonk"), self.proof, self.public), "UOL-ZK-003")
        self.assertEqual(self.code(dict(self.vk, curve="bls12381"), self.proof, self.public), "UOL-ZK-003")
        self.assertEqual(self.code(dict(self.vk, nPublic=3), self.proof, self.public), "UOL-ZK-001")
        self.assertEqual(self.code(self.vk, dict(self.proof, pi_a=["1", "3", "1"]), self.public), "UOL-ZK-002")
        self.assertEqual(self.code(self.vk, dict(self.proof, pi_a=["1", "2", "2"]), self.public), "UOL-ZK-001")
        self.assertEqual(self.code(self.vk, dict(self.proof, pi_b=["1", "2"]), self.public), "UOL-ZK-001")
        self.assertEqual(self.code(self.vk, self.proof, [True, "1"]), "UOL-ZK-001")
        self.assertEqual(self.code(self.vk, self.proof, ["1e5", "1"]), "UOL-ZK-001")
        self.assertEqual(self.code(dict(self.vk, IC=[]), self.proof, []), "UOL-ZK-001")
        self.assertEqual(self.code([], self.proof, self.public), "UOL-ZK-001")


class InTheLanguage(unittest.TestCase):
    def run_uol(self, src):
        binary = next((os.path.join(ROOT, "target", p, "uol") for p in ("release", "debug")
                       if os.path.exists(os.path.join(ROOT, "target", p, "uol"))), None)
        if binary is None:
            self.skipTest("build first: cargo build")
        with tempfile.NamedTemporaryFile("w", suffix=".uol", delete=False, encoding="utf-8") as fh:
            fh.write(src)
        try:
            return subprocess.run([binary, "run", fh.name], capture_output=True, text=True, timeout=120)
        finally:
            os.unlink(fh.name)

    def test_zk_verify_in_english_and_french_in_every_mode(self):
        vk, t = setup(1, seed=3)
        public = ["42"]
        proof = prove(t, public)
        for mode, word in (("audit", "zk_verify"), ("read", "vérifier_zk"), ("sign", "zk_verify")):
            src = ("mode %s\nlet vk = %s\nlet proof = %s\nlet r = %s(vk, proof, %s)\nprint(r[\"valid\"])\n"
                   "let w = %s(vk, proof, [\"43\"])\nprint(w[\"valid\"])\n"
                   % (mode, json.dumps(vk), json.dumps(proof), word, json.dumps(public), word))
            proc = self.run_uol(src)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertEqual(proc.stdout.split(), ["true", "false"], (mode, proc.stdout))

    def test_wrong_shapes_are_refused_before_the_sidecar(self):
        proc = self.run_uol('mode audit\nlet r = zk_verify({"a": 1}, {"b": 2}, 3)\n')
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("UOL-ZK-001", proc.stderr)


if __name__ == "__main__":
    unittest.main()
