"""Generated programs, run through every target, compared with the interpreter.

The hand-written tables cover the refusals and the examples. They cannot cover the
combinations nobody thought to write down, and that is where the divergences found
so far were hiding: a loop invariant that compiled away, Infinity where the
interpreter refuses, a list printed as JavaScript's comma join.

This builds small programs from a fixed grammar with a fixed seed, so the set is
the same on every run and a failure can be reproduced exactly. Every program must
either be refused by a target with a code, or produce the interpreter's output and
exit status. A program the interpreter itself refuses is skipped, because the
refusal tables already cover those.
"""

from __future__ import annotations

import os
import random
import shutil
import subprocess
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BIN = os.environ.get("UOL_BIN") or os.path.join(ROOT, "target", "debug", "uol")

INTS = ["0", "1", "2", "3", "7", "-1", "10", "100"]
FLOATS = ["0.5", "1.5", "2.0", "-0.25", "3.75"]
STRS = ['"a"', '"bc"', '"hello"', '""']
WORDS = ["alpha", "beta", "gamma"]


def int_expr(rng: random.Random, names: list[str]) -> str:
    choices = [rng.choice(INTS)]
    if names:
        choices.append(rng.choice(names))
    left, right = rng.choice(choices), rng.choice(choices)
    op = rng.choice(["+", "-", "*", "/", "%"])
    if op in ("/", "%"):
        right = rng.choice(["1", "2", "3", "7"])  # keep the generator away from a documented refusal
    return "(%s %s %s)" % (left, op, right)


def program(rng: random.Random) -> str:
    lines = ["mode audit"]
    ints: list[str] = []
    for index in range(rng.randint(1, 3)):
        name = "n%d" % index
        lines.append("let %s = %s" % (name, rng.choice(INTS)))
        ints.append(name)
    for _ in range(rng.randint(1, 3)):
        shape = rng.choice(["print", "assign", "if", "while", "list", "str", "float"])
        if shape == "print":
            lines.append("print(%s)" % int_expr(rng, ints))
        elif shape == "assign":
            lines.append("%s = %s" % (rng.choice(ints), int_expr(rng, ints)))
        elif shape == "if":
            lines.append("if %s %s %s then" % (rng.choice(ints), rng.choice(["<", ">", "==", "!="]),
                                               rng.choice(INTS)))
            lines.append("  print(%s)" % int_expr(rng, ints))
            lines.append("else")
            lines.append("  print(%s)" % rng.choice(INTS))
            lines.append("end")
        elif shape == "while":
            name = "w%d" % rng.randint(0, 99)
            limit = rng.randint(1, 4)
            lines.append("let %s = 0" % name)
            lines.append("while %s < %d invariant %s <= %d variant %d - %s do"
                         % (name, limit, name, limit, limit, name))
            lines.append("  %s = %s + 1" % (name, name))
            if rng.random() < 0.4:
                lines.append("  if %s == 1 then" % name)
                lines.append("    continue")
                lines.append("  end")
            lines.append("end")
            lines.append("print(%s)" % name)
        elif shape == "list":
            items = ", ".join(rng.choice(INTS) for _ in range(rng.randint(1, 3)))
            name = "xs%d" % rng.randint(0, 99)
            lines.append("let %s = [%s]" % (name, items))
            lines.append("print(len(%s))" % name)
            lines.append("print(%s[%d])" % (name, rng.randrange(0, 2)))
        elif shape == "str":
            word = rng.choice(WORDS)
            lines.append('print("%s: " + %s)' % (word, rng.choice(STRS)))
            lines.append('print(len("%s"))' % word)
        else:
            lines.append("print(%s + %s)" % (rng.choice(FLOATS), rng.choice(FLOATS)))
            lines.append("print(%s * %s)" % (rng.choice(FLOATS), rng.choice(INTS)))
    return "\n".join(lines) + "\n"


@unittest.skipUnless(os.path.exists(BIN), "build first: cargo build")
class GeneratedPrograms(unittest.TestCase):
    SEEDS = range(40)

    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.compiler = shutil.which("cc") or shutil.which("gcc")
        self.node = shutil.which("node")

    def run_target(self, source, name, target):
        out = os.path.join(self.dir, "%s.%s" % (name, "mjs" if target == "js" else "c"))
        build = subprocess.run([BIN, "build", source, "--target", target, "--out", out],
                               capture_output=True, text=True, cwd=ROOT, timeout=120)
        if build.returncode != 0:
            return ("refused", build.stderr)
        if target == "js":
            return ("ran", subprocess.run([self.node, out], capture_output=True, text=True, timeout=120))
        binary = os.path.join(self.dir, name)
        compiled = subprocess.run([self.compiler, "-std=c11", "-Wall", "-Wextra", "-Werror", "-O2",
                                   "-o", binary, out], capture_output=True, text=True, timeout=120)
        self.assertEqual(compiled.returncode, 0, "%s: %s" % (name, compiled.stderr))
        return ("ran", subprocess.run([binary], capture_output=True, text=True, timeout=120))

    def test_generated_programs_agree_across_targets(self):
        import re
        for seed in self.SEEDS:
            text = program(random.Random(seed))
            source = os.path.join(self.dir, "gen%d.uol" % seed)
            with open(source, "w", encoding="utf-8") as handle:
                handle.write(text)
            interpreted = subprocess.run([BIN, "run", source], capture_output=True, text=True,
                                         cwd=ROOT, timeout=120)
            for target in ("c", "js"):
                if target == "c" and self.compiler is None:
                    continue
                if target == "js" and self.node is None:
                    continue
                kind, outcome = self.run_target(source, "gen%d" % seed, target)
                if kind == "refused":
                    self.assertTrue(re.findall(r"UOL-[A-Z]+-\d{3}", outcome),
                                    "seed %d/%s: refused with no code\n%s" % (seed, target, text))
                    continue
                self.assertEqual(outcome.returncode, interpreted.returncode,
                                 "seed %d/%s: exit %d, interpreter %d\n%s"
                                 % (seed, target, outcome.returncode, interpreted.returncode, text))
                self.assertEqual(outcome.stdout, interpreted.stdout,
                                 "seed %d/%s: output differs\n%s\ninterpreter:\n%s\ntarget:\n%s"
                                 % (seed, target, text, interpreted.stdout, outcome.stdout))


if __name__ == "__main__":
    unittest.main()
