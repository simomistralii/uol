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
    ("UOL-LOOP-001", "let i = 0\nwhile i < 3 invariant i < 2 do\n  i = i + 1\nend\nprint(i)"),
    ("UOL-LOOP-002", 'let i = 0\nwhile i < 3 variant "x" do\n  i = i + 1\nend\nprint(i)'),
    ("UOL-LOOP-003", "let i = 0\nwhile i < 3 variant 5 do\n  i = i + 1\nend\nprint(i)"),
    ("UOL-ARITY-001", "fn double(x: int) -> int\n  return x + x\nend\nprint(double(1, 2))"),
]


@unittest.skipUnless(os.path.exists(BIN), "build first: cargo build")
class RuntimeRefusals(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.compiler = shutil.which("cc") or shutil.which("gcc")
        self.node = shutil.which("node")

    def source(self, name, body):
        path = os.path.join(self.dir, name + ".uol")
        with open(path, "w", encoding="utf-8") as handle:
            handle.write("mode audit\n" + body + "\n")
        return path

    def target_outcome(self, source, name, target):
        """("refused", code) when it will not build, else ("ran", result)."""
        out = os.path.join(self.dir, "%s.%s" % (name, "mjs" if target == "js" else "c"))
        build = subprocess.run([BIN, "build", source, "--target", target, "--out", out],
                               capture_output=True, text=True, cwd=ROOT, timeout=120)
        if build.returncode != 0:
            found = sorted(set(__import__("re").findall(r"UOL-[A-Z]+-\d{3}", build.stderr)))
            return "refused", found
        if target == "js":
            return "ran", subprocess.run([self.node, out], capture_output=True, text=True, timeout=60)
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
            for target in ("c", "js"):
                if target == "c" and self.compiler is None:
                    continue
                if target == "js" and self.node is None:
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


if __name__ == "__main__":
    unittest.main()
