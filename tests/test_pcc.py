"""Tests for the PCC bridge: what it certifies and what it refuses.

The bridge is only honest if the refusals are as tested as the successes, so
half of this file feeds it programs it must reject. Tests that need pcc-lab skip
when it is not installed; CI installs requirements.lock, so they run there.
"""

import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "sidecar"))
import uol_pcc  # noqa: E402

BIN = os.environ.get("UOL_BIN") or os.path.join(ROOT, "target", "debug", "uol")
HAVE_PCC = uol_pcc.pcc is not None
HAVE_BIN = os.path.exists(BIN)


def ast_of(source):
    """Parse UOL source with the real parser, not a hand-written AST."""
    with tempfile.NamedTemporaryFile("w", suffix=".uol", delete=False) as fh:
        fh.write(source)
        path = fh.name
    try:
        out = subprocess.run([BIN, "ast", path], capture_output=True, text=True)
        if out.returncode != 0:
            raise RuntimeError(out.stderr or out.stdout)
        return json.loads(out.stdout)
    finally:
        os.unlink(path)


GOOD = """mode read
let base = 21
let doubled = base + base
assert doubled == 42
print(doubled)
"""


@unittest.skipUnless(HAVE_BIN, "the uol binary is not built")
class TranslationTests(unittest.TestCase):
    def test_arithmetic_lands_in_the_fragment(self):
        pcc_source = uol_pcc.to_pcc_source(ast_of(GOOD))
        self.assertIn("fn main()", pcc_source)
        self.assertIn("var base: int = 21;", pcc_source)
        self.assertIn("assert", pcc_source)
        self.assertNotIn("mode", pcc_source)

    def test_if_else_survives_translation(self):
        source = GOOD + "if base > 1 then\n  print(1)\nelse\n  print(0)\nend\n"
        pcc_source = uol_pcc.to_pcc_source(ast_of(source))
        self.assertIn("if", pcc_source)
        self.assertIn("} else {", pcc_source)

    def test_string_is_refused(self):
        with self.assertRaises(uol_pcc.Unsupported) as caught:
            uol_pcc.to_pcc_source(ast_of('mode read\nprint("hello")\n'))
        self.assertIn("UOL-PROOF-002", str(caught.exception))
        self.assertIn("string", str(caught.exception))

    def test_loop_is_refused_because_uol_has_no_invariant_syntax(self):
        source = "mode read\nlet i = 0\nwhile i < 3 do\n  i = i + 1\nend\n"
        with self.assertRaises(uol_pcc.Unsupported) as caught:
            uol_pcc.to_pcc_source(ast_of(source))
        self.assertIn("invariant", str(caught.exception))

    def test_node_declaration_is_refused(self):
        source = 'mode read\nnode eth = rpc("http://127.0.0.1:8545") chain "eth-devnet" network "devnet"\n'
        with self.assertRaises(uol_pcc.Unsupported):
            uol_pcc.to_pcc_source(ast_of(source))

    def test_secure_block_is_refused(self):
        source = 'mode sign\nsecure {\n  @secret let key = "0x00"\n}\n'
        with self.assertRaises(uol_pcc.Unsupported):
            uol_pcc.to_pcc_source(ast_of(source))


@unittest.skipUnless(HAVE_PCC, "pcc-lab is not installed")
@unittest.skipUnless(HAVE_BIN, "the uol binary is not built")
class CertifyTests(unittest.TestCase):
    def test_certify_then_verify(self):
        ast = ast_of(GOOD)
        proof = uol_pcc.certify(ast, GOOD, "good.uol")
        self.assertTrue(proof["ok"], proof["failures"])
        self.assertGreater(proof["claims"], 0)
        self.assertEqual(proof["source_sha256"], uol_pcc.hashlib.sha256(GOOD.encode()).hexdigest())
        report = uol_pcc.verify(GOOD, proof)
        self.assertTrue(report["ok"], report["reason"])

    def test_verify_rejects_a_different_program(self):
        proof = uol_pcc.certify(ast_of(GOOD), GOOD, "good.uol")
        report = uol_pcc.verify(GOOD + "\nprint(1)\n", proof)
        self.assertFalse(report["ok"])
        self.assertIn("sha256", report["reason"])

    def test_verify_rejects_a_tampered_certificate(self):
        proof = uol_pcc.certify(ast_of(GOOD), GOOD, "good.uol")
        broken = json.loads(json.dumps(proof))
        broken["certificate"] = {}
        report = uol_pcc.verify(GOOD, broken)
        self.assertFalse(report["ok"])

    def test_a_false_assert_does_not_certify(self):
        source = "mode read\nlet x = 2\nassert x == 3\n"
        proof = uol_pcc.certify(ast_of(source), source, "false.uol")
        self.assertFalse(proof["ok"])
        self.assertTrue(proof["failures"])


LOOP_GOOD = """mode read
let i = 0
let total = 0
while i < 3 invariant total == i * 2 and i <= 3 variant 3 - i do
  i = i + 1
  total = total + 2
end
assert total == 6
print(total)
"""


@unittest.skipUnless(HAVE_BIN, "the uol binary is not built")
class LoopTests(unittest.TestCase):
    def test_a_loop_with_invariant_and_variant_translates(self):
        pcc_source = uol_pcc.to_pcc_source(ast_of(LOOP_GOOD))
        self.assertIn("invariant", pcc_source)
        self.assertIn("variant", pcc_source)

    def test_a_loop_without_an_invariant_is_refused_with_a_hint(self):
        source = LOOP_GOOD.replace(" invariant total == i * 2 and i <= 3 variant 3 - i", "")
        with self.assertRaises(uol_pcc.Unsupported) as caught:
            uol_pcc.to_pcc_source(ast_of(source))
        self.assertIn("invariant", str(caught.exception))
        self.assertIn("variant", str(caught.exception))

    def test_a_loop_without_a_variant_is_refused(self):
        source = LOOP_GOOD.replace(" variant 3 - i", "")
        with self.assertRaises(uol_pcc.Unsupported) as caught:
            uol_pcc.to_pcc_source(ast_of(source))
        self.assertIn("variant", str(caught.exception))

    @unittest.skipUnless(HAVE_PCC, "pcc-lab is not installed")
    def test_a_correct_invariant_certifies(self):
        proof = uol_pcc.certify(ast_of(LOOP_GOOD), LOOP_GOOD, "loop.uol")
        self.assertTrue(proof["ok"], proof["failures"])

    @unittest.skipUnless(HAVE_PCC, "pcc-lab is not installed")
    def test_a_wrong_invariant_fails_and_names_the_vc(self):
        source = LOOP_GOOD.replace("total == i * 2 and i <= 3", "total == i and i <= 3")
        proof = uol_pcc.certify(ast_of(source), source, "loop-bad.uol")
        self.assertFalse(proof["ok"])
        self.assertTrue(any("invariant-preserved" in f for f in proof["failures"]), proof["failures"])


PURE = """mode read
fn double(n: int) -> int
  return n + n
end
let base = 21
let doubled = double(base)
assert doubled == 42
print(doubled)
"""


@unittest.skipUnless(HAVE_BIN, "the uol binary is not built")
class CallTests(unittest.TestCase):
    def test_a_pure_function_is_inlined(self):
        pcc_source = uol_pcc.to_pcc_source(ast_of(PURE))
        # the call site is replaced by the function's computation
        self.assertIn("var doubled: int = (base + base);", pcc_source)

    @unittest.skipUnless(HAVE_PCC, "pcc-lab is not installed")
    def test_an_assert_across_a_pure_call_certifies(self):
        proof = uol_pcc.certify(ast_of(PURE), PURE, "pure.uol")
        self.assertTrue(proof["ok"], proof["failures"])

    def test_a_function_that_does_more_than_compute_is_refused_by_name(self):
        source = PURE.replace("  return n + n", '  print(n)\n  return n + n')
        with self.assertRaises(uol_pcc.Unsupported) as caught:
            uol_pcc.to_pcc_source(ast_of(source))
        self.assertIn("double", str(caught.exception))

    def test_len_of_a_literal_list_is_a_constant(self):
        source = 'mode read\nlet n = len([1, 2, 3])\nassert n == 3\nprint(n)\n'
        self.assertIn("var n: int = 3;", uol_pcc.to_pcc_source(ast_of(source)))

    def test_str_is_refused_by_name(self):
        source = 'mode read\nlet s = str(1)\nprint(1)\n'
        with self.assertRaises(uol_pcc.Unsupported) as caught:
            uol_pcc.to_pcc_source(ast_of(source))
        self.assertIn("STR", str(caught.exception))


class MissingLabTests(unittest.TestCase):
    def test_without_pcc_it_refuses_instead_of_pretending(self):
        saved = uol_pcc.pcc
        uol_pcc.pcc = None
        try:
            with self.assertRaises(RuntimeError) as caught:
                uol_pcc.certify({"body": []}, "", "x.uol")
            self.assertIn("UOL-PROOF-001", str(caught.exception))
            with self.assertRaises(RuntimeError) as caught:
                uol_pcc.verify("", {})
            self.assertIn("UOL-PROOF-001", str(caught.exception))
        finally:
            uol_pcc.pcc = saved


if __name__ == "__main__":
    unittest.main()
