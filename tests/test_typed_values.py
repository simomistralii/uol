"""An address bound to a chain, a signature, a chain key and a fee rate.

`Address[chain]`, `Signature`, `ChainId` and `FeeRate` are declared types whose
contents are checked where a value is bound, as `Hash` and `Amount` are
(docs/deviations.md section 136). This runs them through the `uol` binary: real
signatures from `sign`, refusals with what was wrong, the chain inside the
brackets checked when the program is, and the compiled targets either checking
the same way or refusing by code.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BIN = os.environ.get("UOL_BIN") or os.path.join(ROOT, "target", "debug", "uol")

PHRASE = "test test test test test test test test test test test junk"


@unittest.skipUnless(os.path.exists(BIN), "build first: cargo build")
class TypedValues(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()

    def write(self, name, body):
        path = os.path.join(self.dir, name)
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(body)
        return path

    def run_body(self, body, mode="audit", command="run"):
        path = self.write("t.uol", "mode %s\n%s\n" % (mode, body))
        return subprocess.run([BIN, command, path], capture_output=True, text=True, cwd=ROOT, timeout=120)

    def test_an_address_fits_its_chain_and_no_other(self):
        out = self.run_body('let a: Address[btc-regtest] = "bcrt1qcr8te4kr609gcawutmrza0j4xv80jy8zeqchgx"\n'
                            'let e: Address[eth-sepolia] = "0xf39fd6e51aad88f6f4ce6ab8827279cfffb92266"\n'
                            'print(e)')
        self.assertEqual(out.returncode, 0, out.stderr)
        for body, what in [
            ('let a: Address[btc-mainnet] = "bcrt1qcr8te4kr609gcawutmrza0j4xv80jy8zeqchgx"',
             "is not an address on btc-mainnet (UOL-ADDR-002"),
            ('let a: Address[eth-sepolia] = "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92267"', "(UOL-ADDR-004"),
            ('let a: Address[sol-devnet] = "bcrt1qcr8te4kr609gcawutmrza0j4xv80jy8zeqchgx"', "(UOL-ADDR-001"),
        ]:
            out = self.run_body(body)
            self.assertEqual(out.returncode, 1, body)
            self.assertIn("UOL-TYPE-003", out.stderr, body)
            self.assertIn(what, out.stderr, body)

    def test_the_chain_in_the_brackets_is_checked_before_the_program_runs(self):
        for chain, code in [("btc", "UOL-CHAIN-005"), ("eth-moon", "UOL-NODE-003"), ("beacon-devnet", "UOL-TYPE-004")]:
            out = self.run_body('let a: Address[%s] = "x"' % chain, command="check")
            self.assertEqual(out.returncode, 1, chain)
            self.assertEqual(re.findall(r"UOL-[A-Z]+-\d{3}", out.stderr)[:1], [code], (chain, out.stderr))

    def test_what_sign_returns_is_a_signature(self):
        out = self.run_body(
            "secure {\n  @secret let phrase = \"%s\"\n"
            "  let a: Signature = sign(phrase, \"eth-devnet\", \"deadbeef\")\n"
            "  let b: Signature = sign(phrase, \"sol-devnet\", \"68656c6c6f\")\n"
            "  let c: Signature = sign(phrase, \"btc-regtest\", \"68656c6c6f\")\n"
            "  let d: Signature = sign(phrase, \"btc-regtest\", \"68656c6c6f\", \"m/86'/1'/0'/0/0\")\n"
            "  print(a[\"scheme\"] + \" \" + b[\"scheme\"] + \" \" + c[\"scheme\"] + \" \" + d[\"scheme\"])\n}" % PHRASE,
            mode="sign")
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertEqual(out.stdout, "eip191-personal-sign solana-offchain-v0 bip137 bip322-simple\n")

    def test_values_of_the_wrong_shape_are_refused(self):
        for body, what in [
            ('let s: Signature = "0x' + "ab" * 65 + '"', "is given a Str"),
            ('let s: Signature = {"scheme": "bip137", "signature": "abc"}', "not in the form of scheme bip137"),
            ('let s: Signature = {"raw_tx": "deadbeef"}', "a Map that is not a signature"),
            ('let c: ChainId = "sepolia"', "not a chain this build knows"),
            ('let c: ChainId = 1', "is given an Int"),
            ("let f: FeeRate = 12", "a number with no unit"),
            ('let f: FeeRate = {"value": 5, "unit": "sat/byte"}', "unit is not one this build knows"),
            ('let f: FeeRate = {"value": "0.5", "unit": "microlamports/cu"}', "not a whole number of microlamports/cu"),
        ]:
            out = self.run_body(body)
            self.assertEqual(out.returncode, 1, body)
            self.assertIn("UOL-TYPE-003", out.stderr, body)
            self.assertIn(what, out.stderr, body)

    def test_the_rust_target_refuses_with_the_interpreters_text(self):
        rustc = shutil.which("rustc")
        if rustc is None:
            self.skipTest("no rustc")
        body = 'let f: FeeRate = {"value": 1.5, "unit": "wei/gas"}\nprint(f)'
        source = self.write("fee.uol", "mode audit\n" + body + "\n")
        interpreted = subprocess.run([BIN, "run", source], capture_output=True, text=True, cwd=ROOT, timeout=60)
        out = os.path.join(self.dir, "fee.rs")
        built = subprocess.run([BIN, "build", source, "--target", "rust", "--out", out],
                               capture_output=True, text=True, cwd=ROOT, timeout=60)
        self.assertEqual(built.returncode, 0, built.stderr)
        binary = os.path.join(self.dir, "fee-bin")
        compiled = subprocess.run([rustc, "--edition", "2021", "--crate-name", "uol_program", "-o", binary, out],
                                  capture_output=True, text=True, timeout=300)
        self.assertEqual(compiled.returncode, 0, compiled.stderr)
        ran = subprocess.run([binary], capture_output=True, text=True, timeout=60)
        self.assertEqual((ran.returncode, ran.stdout, ran.stderr),
                         (interpreted.returncode, interpreted.stdout, interpreted.stderr))
        self.assertIn("not a whole number of wei/gas", ran.stderr)

    def test_an_address_bound_to_a_chain_is_refused_by_the_compiled_targets(self):
        source = os.path.join(ROOT, "examples", "typed_addresses.uol")
        for target, code in [("js", "UOL-CODEGEN-036"), ("rust", "UOL-CODEGEN-036"), ("java", "UOL-CODEGEN-036"),
                             ("c", "UOL-CODEGEN-021"),
                             ("wasm", "UOL-CODEGEN-011")]:
            out = subprocess.run([BIN, "build", source, "--target", target, "--out", os.path.join(self.dir, "o")],
                                 capture_output=True, text=True, cwd=ROOT, timeout=60)
            self.assertEqual(out.returncode, 1, target)
            self.assertEqual(re.findall(r"UOL-[A-Z]+-\d{3}", out.stderr)[:1], [code], (target, out.stderr))
        ran = subprocess.run([BIN, "run", source], capture_output=True, text=True, cwd=ROOT, timeout=60)
        self.assertEqual(ran.returncode, 0, ran.stderr)
        self.assertTrue(ran.stdout.endswith("UOL-TYPE-003\nUOL-TYPE-003\n"), ran.stdout)


if __name__ == "__main__":
    unittest.main()
