"""Dotted constructors are sugar, and some declared types check their contents.

The specification writes `Node.rpc(url)`, `EntropySource.hardware()` and
`Wallet.from_mnemonic(...)`; the grammar has no method calls (issue #6). The
parser reads each dotted form as its canonical spelling, so the AST `uol ast`
prints is byte for byte the canonical one, in English, French and Arabic, and
`uol fmt` prints the canonical spelling. Any other `X.y(...)` is refused with a
code. `Hash`, `GenesisHash`, `Finality`, `Network` and `Amount` are declared
types whose contents are checked (docs/deviations.md section 132).
"""

from __future__ import annotations

import os
import re
import subprocess
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BIN = os.environ.get("UOL_BIN") or os.path.join(ROOT, "target", "debug", "uol")

CANONICAL = """mode sign
@test-only entropy deterministic("uol-example-seed")
node eth = rpc("http://127.0.0.1:8545") chain "eth-devnet" network "devnet"
secure {
  @secret let phrase = mnemonic(12)
  let account = derive(phrase, "eth-devnet")
  print(account["address"])
}
"""

FRENCH = """mode sign
@test-only SourceEntropie.deterministic("uol-example-seed")
soit eth = Nœud.rpc("http://127.0.0.1:8545") chaîne "eth-devnet" réseau "devnet"
sécurisé {
  @secret soit phrase = mnémonique(12)
  soit account = Portefeuille.depuis_mnémonique(phrase, "eth-devnet")
  afficher(account["address"])
}
"""

ARABIC = """mode sign
@test-only مصدر_العشوائية.deterministic("uol-example-seed")
عقدة eth = عقدة.rpc("http://127.0.0.1:8545") سلسلة "eth-devnet" شبكة "devnet"
آمن {
  @secret ليكن phrase = عبارة(12)
  ليكن account = محفظة.من_عبارة(phrase, "eth-devnet")
  اطبع(account["address"])
}
"""


@unittest.skipUnless(os.path.exists(BIN), "build first: cargo build")
class Dotted(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()

    def write(self, name, text):
        path = os.path.join(self.dir, name)
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(text)
        return path

    def uol(self, *args):
        return subprocess.run([BIN, *args], capture_output=True, text=True, cwd=ROOT, timeout=60)

    def ast(self, path):
        out = self.uol("ast", path)
        self.assertEqual(out.returncode, 0, out.stderr)
        return out.stdout

    def test_the_example_and_its_translations_print_the_canonical_ast(self):
        want = self.ast(self.write("canonical.uol", CANONICAL))
        example = os.path.join(ROOT, "examples", "dotted.uol")
        for path in (example, self.write("fr.uol", FRENCH), self.write("ar.uol", ARABIC)):
            self.assertEqual(self.ast(path), want, path)
            checked = self.uol("check", path)
            self.assertEqual(checked.returncode, 0, checked.stderr)

    def test_fmt_prints_the_canonical_spelling(self):
        out = self.uol("fmt", os.path.join(ROOT, "examples", "dotted.uol"))
        self.assertEqual(out.returncode, 0, out.stderr)
        code = [line for line in out.stdout.splitlines() if line and not line.startswith("//")]
        self.assertEqual("\n".join(code) + "\n", CANONICAL)
        # and the printed text is the same program
        again = self.write("again.uol", out.stdout)
        self.assertEqual(self.ast(again), self.ast(os.path.join(ROOT, "examples", "dotted.uol")))
        # a French file keeps its keywords, and loses only the sugar
        fr = self.uol("fmt", self.write("fr.uol", FRENCH)).stdout
        self.assertIn('nœud eth = rpc("http://127.0.0.1:8545") chaîne "eth-devnet" réseau "devnet"', fr)
        self.assertNotIn("Nœud.", fr)
        self.assertNotIn("Portefeuille", fr)

    def test_a_dotted_call_that_is_not_a_constructor_is_refused_by_code(self):
        for body, code in [
            ("let w = Wallet.generate(12)", "UOL-PARSE-014"),
            ('print(Node.rpc("http://127.0.0.1:8545"))', "UOL-PARSE-014"),
            ("let s = EntropySource.hardware()", "UOL-PARSE-014"),
            ("let a = AuditLog.export()", "UOL-PARSE-007"),
            ("let m = {f: 1}\nprint(m.f(2))", "UOL-PARSE-007"),
        ]:
            out = self.uol("check", self.write("bad.uol", "mode sign\n" + body + "\n"))
            self.assertEqual(out.returncode, 1, body)
            self.assertEqual(re.findall(r"UOL-[A-Z]+-\d{3}", out.stderr)[:1], [code], (body, out.stderr))

    def test_field_access_is_unchanged(self):
        path = self.write("field.uol", 'mode audit\nlet m = {f: 1}\nlet Wallet = {g: "x"}\nprint(m.f)\nprint(Wallet.g)\n')
        out = self.uol("run", path)
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertEqual(out.stdout, "1\nx\n")
        self.assertIn('"kind": "field"', self.ast(path))

    def test_the_keyword_listing_names_the_dotted_types(self):
        out = self.uol("keywords").stdout
        for word in ("EntropySource", "SourceEntropie", "مصدر_العشوائية", "Portefeuille", "من_عبارة"):
            self.assertIn(word, out)


@unittest.skipUnless(os.path.exists(BIN), "build first: cargo build")
class ShapedTypes(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()

    def run_body(self, body):
        path = os.path.join(self.dir, "t.uol")
        with open(path, "w", encoding="utf-8") as handle:
            handle.write("mode audit\n" + body + "\n")
        return subprocess.run([BIN, "run", path], capture_output=True, text=True, cwd=ROOT, timeout=60)

    def test_values_of_the_right_shape_are_accepted(self):
        out = self.run_body('let h: Hash = "0x' + "ab" * 32 + '"\nlet f: Finality = "safe"\n'
                            'let n: Network = "sepolia"\nlet a: Amount = "12.5"\nlet b: Amount = 7\n'
                            'print(f + " " + n + " " + a + " " + str(b))')
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertEqual(out.stdout, "safe sepolia 12.5 7\n")

    def test_values_of_the_wrong_shape_are_refused(self):
        for body, what in [
            ('let h: Hash = "' + "ab" * 31 + '"', "not 32 bytes of hex"),
            ('let f: Finality = "done"', "not a finality"),
            ('let n: Network = "btc-regtest"', "not a network"),
            ("let a: Amount = -5", "negative Int"),
            ("let a: Amount = 0.5", "a Float"),
        ]:
            out = self.run_body(body)
            self.assertEqual(out.returncode, 1, body)
            self.assertIn("UOL-TYPE-003", out.stderr, body)
            self.assertIn(what, out.stderr, body)

    def test_types_the_build_does_not_check_are_still_refused_as_spec_only(self):
        # ChainId and FeeRate are checked now (section 136, tests/test_typed_values.py)
        for ty in ("PSBT", "ZKProof", "EntropySource"):
            out = self.run_body("let x: %s = 1" % ty)
            self.assertIn("UOL-TYPE-002", out.stderr, ty)


if __name__ == "__main__":
    unittest.main()
