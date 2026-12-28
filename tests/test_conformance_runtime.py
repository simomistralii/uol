"""Every runtime refusal, run through every target, compared.

The interpreter is the definition. A compiled target may refuse a program when
it is built, and then it has to say so with a code; what it may not do is run the
program and answer differently. Four such divergences were found by hand (an
invariant that broke, a division by zero, an index outside a list, a conversion
that could not be made), so this table exists to find the next one without
anybody reading the code.

The cases that need a node, a key or the sidecar are not here: a compiled target
refuses those programs when it is built (UOL-CODEGEN-001/002/003/004/005), and
that is checked in tests/test_e2e.py.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BIN = os.environ.get("UOL_BIN") or os.path.join(ROOT, "target", "debug", "uol")

#: (code, program). Each one is the smallest program that makes the interpreter
#: stop with that code.
CASES = [
    ("UOL-RUN-001", "assert 1 == 2"),
    ("UOL-RUN-002", "for x in 5 do\n  print(x)\nend"),
    ("UOL-RUN-003", 'print(-"a")'),
    ("UOL-RUN-004", "let xs = [1, 2]\nprint(xs[5])"),
    ("UOL-RUN-005", 'let xs = [1, 2]\nprint(xs["a"])'),
    ("UOL-RUN-009", "print(len(5))"),
    ("UOL-RUN-010", 'print(int("abc"))'),
    ("UOL-RUN-011", "print(keys(5))"),
    ("UOL-RUN-013", "print(1 / 0)"),
    ("UOL-RUN-014", "print(true + 1)"),
    ("UOL-RUN-015", "let a = 3037000500\nprint(a * a)"),
    ("UOL-RUN-016", "fn f(n: int) -> int\n  return f(n + 1)\nend\nprint(f(0))"),
    ("UOL-RUN-017", "for i in range(0, 1000001) do\n  print(i)\nend"),
    ("UOL-TYPE-003", "fn f(n: int) -> int\n  if n > 0 then\n    return 1\n  end\nend\nprint(f(1))\nprint(f(-1))"),
    ("UOL-LOOP-001", "let i = 0\nwhile i < 3 invariant i < 2 do\n  i = i + 1\nend\nprint(i)"),
    ("UOL-LOOP-002", 'let i = 0\nwhile i < 3 variant "x" do\n  i = i + 1\nend\nprint(i)'),
    ("UOL-LOOP-003", "let i = 0\nwhile i < 3 variant 5 do\n  i = i + 1\nend\nprint(i)"),
    ("UOL-ARITY-001", "fn double(x: int) -> int\n  return x + x\nend\nprint(double(1, 2))"),
]

#: the file each compiled target writes
EXTENSIONS = {"c": "c", "js": "mjs", "rust": "rs", "java": "java"}
#: every compiled target the tables run, when its toolchain is on the machine
TARGETS = ("c", "js", "rust", "java")


def run_rust(test, out, name):
    """Build a generated Rust file with rustc, warning-free, and run it."""
    binary = os.path.join(test.dir, name + ".rust-bin")
    compiled = subprocess.run([test.rustc, "--edition", "2021", "-O", "--crate-name", "uol_program",
                               "-o", binary, out],
                              capture_output=True, text=True, timeout=300)
    test.assertEqual(compiled.returncode, 0, compiled.stderr)
    test.assertEqual(compiled.stderr, "", "%s: rustc warned" % name)
    return subprocess.run([binary], capture_output=True, text=True, timeout=60)


def java_env():
    """Without the JVM's option variables, whose "Picked up" line goes to stderr."""
    return {k: v for k, v in os.environ.items()
            if k not in ("JAVA_TOOL_OPTIONS", "_JAVA_OPTIONS", "JDK_JAVA_OPTIONS")}


def run_java(test, out, name):
    """Build a generated Java file with javac, lint-clean, and run it with java."""
    classes = os.path.join(test.dir, name + ".classes")
    compiled = subprocess.run([test.javac, "-Xlint:all", "-d", classes, out],
                              capture_output=True, text=True, timeout=300, env=java_env())
    test.assertEqual(compiled.returncode, 0, compiled.stderr)
    test.assertEqual(compiled.stderr, "", "%s: javac warned" % name)
    return subprocess.run([test.java, "-cp", classes, "UolProgram"], capture_output=True, text=True,
                          timeout=60, env=java_env())


def find_tools(test):
    test.compiler = shutil.which("cc") or shutil.which("gcc")
    test.node = shutil.which("node")
    test.rustc = shutil.which("rustc")
    test.javac = shutil.which("javac")
    test.java = shutil.which("java")


def has(test, target):
    if target == "java":
        return test.javac is not None and test.java is not None
    return {"c": test.compiler, "js": test.node, "rust": test.rustc}[target] is not None


@unittest.skipUnless(os.path.exists(BIN), "build first: cargo build")
class RuntimeRefusals(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        find_tools(self)

    def has(self, target):
        return has(self, target)

    def source(self, name, body):
        path = os.path.join(self.dir, name + ".uol")
        with open(path, "w", encoding="utf-8") as handle:
            handle.write("mode audit\n" + body + "\n")
        return path

    def target_outcome(self, source, name, target):
        """("refused", code) when it will not build, else ("ran", result)."""
        out = os.path.join(self.dir, "%s.%s" % (name, EXTENSIONS[target]))
        build = subprocess.run([BIN, "build", source, "--target", target, "--out", out],
                               capture_output=True, text=True, cwd=ROOT, timeout=120)
        if build.returncode != 0:
            found = sorted(set(__import__("re").findall(r"UOL-[A-Z]+-\d{3}", build.stderr)))
            return "refused", found
        if target == "js":
            return "ran", subprocess.run([self.node, out], capture_output=True, text=True, timeout=60)
        if target == "rust":
            return "ran", run_rust(self, out, name)
        if target == "java":
            return "ran", run_java(self, out, name)
        binary = os.path.join(self.dir, name)
        compiled = subprocess.run([self.compiler, "-std=c11", "-Wall", "-Wextra", "-Werror",
                                   "-o", binary, out], capture_output=True, text=True, timeout=120)
        self.assertEqual(compiled.returncode, 0, compiled.stderr)
        return "ran", subprocess.run([binary], capture_output=True, text=True, timeout=60)

    def test_every_runtime_refusal_is_the_same_in_every_target(self):
        for code, body in CASES:
            source = self.source(code.lower(), body)
            interpreted = subprocess.run([BIN, "run", source], capture_output=True, text=True,
                                         cwd=ROOT, timeout=120)
            self.assertNotEqual(interpreted.returncode, 0, "%s: the interpreter accepted it" % code)
            self.assertIn(code, interpreted.stderr, code)
            for target in TARGETS:
                if not self.has(target):
                    continue
                kind, outcome = self.target_outcome(source, code.lower(), target)
                if kind == "refused":
                    self.assertTrue(outcome, "%s/%s: refused with no code: %s" % (code, target, outcome))
                    continue
                self.assertNotEqual(outcome.returncode, 0,
                                    "%s/%s: ran a program the interpreter refuses" % (code, target))
                self.assertIn(code, outcome.stderr, "%s/%s: wrong code" % (code, target))
                self.assertEqual(outcome.stdout, interpreted.stdout,
                                 "%s/%s: printed something else before stopping" % (code, target))
                if target in ("rust", "java"):
                    # the Rust and Java targets print the refusal as uol run
                    # does: line, code, message and hint, byte for byte
                    self.assertEqual(outcome.stderr, interpreted.stderr,
                                     "%s/%s: another refusal text" % (code, target))


if __name__ == "__main__":
    unittest.main()


@unittest.skipUnless(os.path.exists(BIN), "build first: cargo build")
class RefusedProgramsAcrossTargets(unittest.TestCase):
    """Every program in examples/refused/ is refused wherever it is run.

    These are the programs that need a node, a key, a secure zone or the sidecar,
    plus the check-time refusals. The interpreter refuses them with a code; a
    compiled target has to refuse them when it is built and name a code. What it
    may not do is compile them and answer differently.
    """

    def setUp(self):
        self.dir = tempfile.mkdtemp()
        find_tools(self)
        self.examples = sorted(
            os.path.join(ROOT, "examples", "refused", name)
            for name in os.listdir(os.path.join(ROOT, "examples", "refused"))
            if name.endswith(".uol")
        )

    def has(self, target):
        return has(self, target)

    def test_every_refused_example_is_refused_by_every_target(self):
        import re
        self.assertTrue(self.examples, "no refused examples to check")
        for source in self.examples:
            name = os.path.basename(source)
            interpreted = subprocess.run([BIN, "run", source], capture_output=True, text=True,
                                         cwd=ROOT, timeout=120)
            self.assertEqual(interpreted.returncode, 1, name)
            found = re.findall(r"UOL-[A-Z]+-\d{3}", interpreted.stderr)
            self.assertTrue(found, "%s: refused with no code" % name)
            code = found[0]
            for target in TARGETS:
                if not self.has(target):
                    continue
                out = os.path.join(self.dir, "%s.%s" % (name, EXTENSIONS[target]))
                build = subprocess.run([BIN, "build", source, "--target", target, "--out", out],
                                       capture_output=True, text=True, cwd=ROOT, timeout=120)
                if build.returncode != 0:
                    named = re.findall(r"UOL-[A-Z]+-\d{3}", build.stderr)
                    self.assertTrue(named, "%s/%s: refused at build with no code" % (name, target))
                    continue
                # it compiled: then it has to fail at run time with the same code
                if target == "js":
                    ran = subprocess.run([self.node, out], capture_output=True, text=True, timeout=60)
                elif target == "rust":
                    ran = run_rust(self, out, name)
                elif target == "java":
                    ran = run_java(self, out, name)
                else:
                    binary = os.path.join(self.dir, name)
                    compiled = subprocess.run([self.compiler, "-std=c11", "-Wall", "-Wextra", "-Werror",
                                               "-o", binary, out], capture_output=True, text=True, timeout=120)
                    self.assertEqual(compiled.returncode, 0, compiled.stderr)
                    ran = subprocess.run([binary], capture_output=True, text=True, timeout=60)
                self.assertNotEqual(ran.returncode, 0,
                                    "%s/%s: compiled a program the interpreter refuses" % (name, target))
                self.assertIn(code, ran.stderr, "%s/%s: wrong code" % (name, target))


@unittest.skipUnless(os.path.exists(BIN), "build first: cargo build")
class NodeRefusals(unittest.TestCase):
    """A node that cannot answer is a refusal with a code, and no target hides it."""

    def setUp(self):
        self.dir = tempfile.mkdtemp()

    def test_a_node_that_cannot_answer_is_refused_by_code(self):
        source = os.path.join(self.dir, "dead.uol")
        with open(source, "w", encoding="utf-8") as handle:
            handle.write('mode read\nnode eth = rpc("http://127.0.0.1:1") chain "eth-devnet" '
                         'network "devnet"\n'
                         'print(balance(eth, "0x0000000000000000000000000000000000000000"))\n')
        interpreted = subprocess.run([BIN, "run", source], capture_output=True, text=True,
                                     cwd=ROOT, timeout=120)
        self.assertEqual(interpreted.returncode, 1)
        self.assertIn("UOL-RPC-007", interpreted.stderr)
        for target in TARGETS:
            build = subprocess.run([BIN, "build", source, "--target", target, "--out",
                                    os.path.join(self.dir, "dead." + target)],
                                   capture_output=True, text=True, cwd=ROOT, timeout=120)
            self.assertNotEqual(build.returncode, 0, target)
            self.assertIn("UOL-CODEGEN-001", build.stderr, target)


@unittest.skipUnless(os.path.exists(BIN), "build first: cargo build")
class ExamplesAcrossTargets(unittest.TestCase):
    """An example that a target can compile prints what the interpreter prints.

    The tables above cover programs that stop. This covers the ones that run: if a
    compiled target accepts an example, its output has to be the interpreter's,
    byte for byte, and its exit status too. An example a target cannot compile has
    to be refused with a named code, which the refused-examples table checks for
    the programs whose job is to be refused.
    """

    def setUp(self):
        self.dir = tempfile.mkdtemp()
        find_tools(self)
        self.examples = sorted(
            os.path.join(ROOT, "examples", name)
            for name in os.listdir(os.path.join(ROOT, "examples"))
            if name.endswith(".uol")
        )

    def has(self, target):
        return has(self, target)

    def test_every_compiled_example_prints_what_the_interpreter_prints(self):
        import re
        compiled_any = 0
        for source in self.examples:
            name = os.path.basename(source)
            interpreted = subprocess.run([BIN, "run", source], capture_output=True, text=True,
                                         cwd=ROOT, timeout=120)
            for target in TARGETS:
                if not self.has(target):
                    continue
                out = os.path.join(self.dir, "%s.%s" % (name, EXTENSIONS[target]))
                build = subprocess.run([BIN, "build", source, "--target", target, "--out", out],
                                       capture_output=True, text=True, cwd=ROOT, timeout=120)
                if build.returncode != 0:
                    self.assertTrue(re.findall(r"UOL-[A-Z]+-\d{3}", build.stderr),
                                    "%s/%s: refused at build with no code" % (name, target))
                    continue
                compiled_any += 1
                if target == "js":
                    ran = subprocess.run([self.node, out], capture_output=True, text=True, timeout=120)
                elif target == "rust":
                    ran = run_rust(self, out, name)
                elif target == "java":
                    ran = run_java(self, out, name)
                else:
                    binary = os.path.join(self.dir, name)
                    built = subprocess.run([self.compiler, "-std=c11", "-Wall", "-Wextra", "-Werror",
                                            "-O2", "-o", binary, out],
                                           capture_output=True, text=True, timeout=120)
                    self.assertEqual(built.returncode, 0, "%s/%s: %s" % (name, target, built.stderr))
                    ran = subprocess.run([binary], capture_output=True, text=True, timeout=120)
                self.assertEqual(ran.returncode, interpreted.returncode,
                                 "%s/%s: exit status differs" % (name, target))
                self.assertEqual(ran.stdout, interpreted.stdout,
                                 "%s/%s: output differs" % (name, target))
        self.assertGreater(compiled_any, 0, "no example compiled at all")
