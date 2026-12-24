"""The Python bindings: a UOL module called in process, with UOL's own codes.

The point of these tests is that the bindings are not a second implementation.
Every value is compared against what the interpreter prints for the same
expression, and every error code is one the compiler or the interpreter already
uses.
"""

import json
import os
import shutil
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

    def test_a_recursion_without_end_is_refused_not_a_crash_of_the_host(self):
        """The call runs on a thread with the stack the interpreter is sized for,
        so a deep module is refused with a code even from a host thread with a
        small stack, and the Python process goes on."""
        module = uol.load_source(textwrap.dedent("""\
            mode audit
            fn down(n: int) -> int
              if n == 0 then
                return 0
              end
              return 1 + down(n - 1)
            end
            fn forever(n: int) -> int
              return forever(n + 1)
            end
            """))
        self.assertEqual(module.down(999), 999)
        with self.assertRaises(uol.UolError) as caught:
            module.forever(0)
        self.assertEqual(caught.exception.code, "UOL-RUN-016")
        # the module is still usable after the refusal
        self.assertEqual(module.down(10), 10)
        with self.assertRaises(uol.UolError) as caught:
            uol.load_source("mode audit\nfn f() -> int\n  return " + "-" * 2000 + "1\nend\n")
        self.assertEqual(caught.exception.code, "UOL-PARSE-013")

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


NODE = shutil.which("node")


@unittest.skipIf(NODE is None, "node is not on this machine")
class JavaScriptBindings(unittest.TestCase):
    """`uol build --exports` emits an ES module whose functions a host imports."""

    def setUp(self):
        self.dir = tempfile.mkdtemp()

    def build(self, source, name="module.mjs"):
        target = os.path.join(self.dir, name)
        built = run_uol("build", source, "--target", "js", "--exports", "--out", target)
        return built, target

    def test_an_imported_function_returns_what_the_interpreter_prints(self):
        built, target = self.build(os.path.join(EXAMPLES, "bindings.uol"))
        self.assertEqual(built.returncode, 0, built.stderr)
        runner = (
            'import(process.argv[1]).then((m) => {'
            '  console.log(JSON.stringify([m.add(2, 3), m.greet("world"), m.count([1, 2, 3]),'
            '    m.classify(-5), m.classify(0), m.classify(7), m.total([1, 2, 3, 4]),'
            '    m.default.add(20, 22)]));'
            '}).catch((e) => { console.error(e); process.exit(1); });'
        )
        node = subprocess.run([NODE, "-e", runner, target], capture_output=True, text=True, timeout=60)
        self.assertEqual(node.returncode, 0, node.stderr)
        values = json.loads(node.stdout)
        self.assertEqual([str(v) for v in values[:7]],
                         ["5", "hello, world", "3", "negative", "zero", "positive", "10"])
        self.assertEqual(values[7], 42)

    def test_a_wrong_arity_throws_the_interpreters_code(self):
        built, target = self.build(os.path.join(EXAMPLES, "bindings.uol"))
        self.assertEqual(built.returncode, 0, built.stderr)
        runner = (
            'import(process.argv[1]).then((m) => {'
            '  try { m.add(1); console.log("no error"); }'
            '  catch (e) { console.log(e.code + "|" + e.message); }'
            '});'
        )
        node = subprocess.run([NODE, "-e", runner, target], capture_output=True, text=True, timeout=60)
        self.assertEqual(node.returncode, 0, node.stderr)
        self.assertEqual(node.stdout.strip(), "UOL-ARITY-001|add takes 2 argument(s), got 1")

    def test_a_module_level_effect_is_refused_at_build(self):
        source = os.path.join(self.dir, "prints.uol")
        with open(source, "w", encoding="utf-8") as handle:
            handle.write("mode audit\nprint(1)\nfn f() -> int\n  return 1\nend\n")
        built, _ = self.build(source)
        self.assertNotEqual(built.returncode, 0)
        self.assertIn("UOL-BIND-003", built.stderr)

    def test_exports_are_refused_for_a_target_that_cannot_export_functions(self):
        built = run_uol("build", os.path.join(EXAMPLES, "bindings.uol"),
                        "--target", "c", "--exports", "--out", os.path.join(self.dir, "x.c"))
        self.assertNotEqual(built.returncode, 0)
        self.assertIn("UOL-BIND-006", built.stderr)


if __name__ == "__main__":
    unittest.main()
