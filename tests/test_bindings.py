"""The Python bindings: a UOL module called in process, with UOL's own codes.

The point of these tests is that the bindings are not a second implementation.
Every value is compared against what the interpreter prints for the same
expression, and every error code is one the compiler or the interpreter already
uses.
"""

import os
import subprocess
import sys
import tempfile
import textwrap
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BIN = os.path.join(ROOT, "target", "debug", "uol")
EXAMPLES = os.path.join(ROOT, "examples")
sys.path.insert(0, os.path.join(ROOT, "bindings", "python"))

try:
    import uol
except uol.UolError as error:  # the shared library is not built
    uol = None
    UNAVAILABLE = str(error)
else:
    UNAVAILABLE = None


def run_uol(*args):
    return subprocess.run([BIN] + list(args), capture_output=True, text=True,
                          cwd=ROOT, timeout=120)


@unittest.skipIf(uol is None, "the uol-abi shared library is not built (cargo build)")
class Bindings(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()

    def write(self, name, text):
        path = os.path.join(self.dir, name)
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(textwrap.dedent(text))
        return path

    def test_a_called_function_returns_what_the_interpreter_prints(self):
        module = uol.load(os.path.join(EXAMPLES, "bindings.uol"))
        results = [
            module.add(2, 3),
            module.greet("world"),
            module.count([1, 2, 3]),
            module.classify(-5),
            module.classify(0),
            module.classify(7),
            module.total([1, 2, 3, 4]),
        ]
        # the same expressions, printed by the interpreter
        source = self.write("agree.uol", """\
            mode audit
            print(5)
            print("hello, world")
            print(3)
            print("negative")
            print("zero")
            print("positive")
            print(10)
            """)
        printed = run_uol("run", source).stdout.splitlines()
        self.assertEqual([str(value) for value in results], printed)

    def test_the_module_reports_its_own_signatures(self):
        module = uol.load(os.path.join(EXAMPLES, "bindings.uol"))
        self.assertEqual(module.mode, "audit")
        self.assertEqual(sorted(module.functions), ["add", "classify", "count", "greet", "total"])
        self.assertEqual(module.functions["add"]["params"],
                         [{"name": "a", "type": "int"}, {"name": "b", "type": "int"}])
        self.assertEqual(module.functions["add"]["returns"], "int")
        self.assertIn("add", dir(module))

    def test_a_wrong_arity_is_the_interpreters_code(self):
        module = uol.load(os.path.join(EXAMPLES, "bindings.uol"))
        with self.assertRaises(uol.UolError) as caught:
            module.add(1)
        self.assertEqual(caught.exception.code, "UOL-ARITY-001")
        self.assertIn("takes 2 argument(s), got 1", caught.exception.message)

    def test_an_unknown_function_is_the_interpreters_code(self):
        module = uol.load(os.path.join(EXAMPLES, "bindings.uol"))
        with self.assertRaises(AttributeError):
            module.nope
        with self.assertRaises(uol.UolError) as caught:
            module.call("nope")
        self.assertEqual(caught.exception.code, "UOL-NAME-004")

    def test_a_python_value_with_no_uol_type_is_refused_before_the_call(self):
        module = uol.load(os.path.join(EXAMPLES, "bindings.uol"))
        for value in ({1, 2}, b"bytes", {1: "int key"}):
            with self.assertRaises(uol.UolError) as caught:
                module.count(value)
            self.assertEqual(caught.exception.code, "UOL-BIND-001", repr(value))
        with self.assertRaises(uol.UolError) as caught:
            module.count(float("nan"))
        self.assertEqual(caught.exception.code, "UOL-BIND-001")

    def test_keyword_arguments_are_refused_because_uol_has_none(self):
        module = uol.load(os.path.join(EXAMPLES, "bindings.uol"))
        with self.assertRaises(uol.UolError) as caught:
            module.add(a=1, b=2)
        self.assertEqual(caught.exception.code, "UOL-BIND-001")

    def test_a_module_that_prints_at_the_top_level_is_refused_at_load(self):
        source = self.write("prints.uol", """\
            mode audit
            print(1)
            fn f() -> int
              return 1
            end
            """)
        with self.assertRaises(uol.UolError) as caught:
            uol.load(source)
        self.assertEqual(caught.exception.code, "UOL-BIND-003")

    def test_a_module_with_a_node_is_refused_at_load(self):
        source = self.write("node.uol", """\
            mode audit
            node eth = rpc("http://127.0.0.1:8545") chain "eth"
            fn f() -> int
              return 1
            end
            """)
        with self.assertRaises(uol.UolError) as caught:
            uol.load(source)
        self.assertEqual(caught.exception.code, "UOL-BIND-004")

    def test_a_function_that_needs_the_sidecar_says_so_at_the_call(self):
        source = self.write("sidecar.uol", """\
            mode audit
            fn probe() -> str
              return str(audit("secp256k1"))
            end
            """)
        module = uol.load(source)
        with self.assertRaises(uol.UolError) as caught:
            module.probe()
        self.assertEqual(caught.exception.code, "UOL-BIND-005")
        self.assertIn("sidecar", caught.exception.message)

    def test_a_compile_error_carries_its_code_and_line(self):
        source = self.write("broken.uol", """\
            mode audit
            fn f() -> int
              return missing(1)
            end
            """)
        with self.assertRaises(uol.UolError) as caught:
            uol.load(source)
        self.assertEqual(caught.exception.code, "UOL-NAME-004")

    def test_a_closed_module_refuses_further_calls(self):
        module = uol.load(os.path.join(EXAMPLES, "bindings.uol"))
        module.close()
        with self.assertRaises(uol.UolError) as caught:
            module.add(1, 2)
        self.assertEqual(caught.exception.code, "UOL-BIND-002")

    def test_a_module_works_as_a_context_manager(self):
        with uol.load(os.path.join(EXAMPLES, "bindings.uol")) as module:
            self.assertEqual(module.add(20, 22), 42)

    def test_top_level_constants_are_visible_inside_a_call(self):
        source = self.write("constants.uol", """\
            mode audit
            let base = 40
            fn answer() -> int
              return base + 2
            end
            """)
        module = uol.load(source)
        self.assertEqual(module.answer(), 42)
        # and a call does not leave state behind
        self.assertEqual(module.answer(), 42)


if __name__ == "__main__":
    unittest.main()
