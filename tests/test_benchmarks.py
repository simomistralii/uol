"""The benchmarks are the same computation in four forms, and they must agree.

The published numbers in docs/benchmarks.md are only worth something if the
hand-written programs compute what the UOL programs compute. This runs all four
forms of each benchmark and requires the same answer, so the comparison cannot
quietly become a comparison of two different things.
"""

import os
import shutil
import subprocess
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BENCH = os.path.join(ROOT, "benchmarks")
BIN = os.path.join(ROOT, "target", "debug", "uol")
CC = shutil.which("cc") or shutil.which("gcc")
NODE = shutil.which("node")
NAMES = ("collatz", "primes", "sqrt")


@unittest.skipIf(CC is None, "no C compiler on this machine")
class BenchmarksAgree(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.dir = os.path.join(BENCH, "build-test")
        os.makedirs(cls.dir, exist_ok=True)

    def build_c(self, source, name):
        target = os.path.join(self.dir, name + ".c")
        built = subprocess.run([BIN, "build", source, "--target", "c", "--out", target],
                               capture_output=True, text=True, cwd=ROOT, timeout=120)
        self.assertEqual(built.returncode, 0, built.stderr)
        binary = os.path.join(self.dir, name)
        compiled = subprocess.run([CC, "-O2", "-std=c11", "-Wall", "-Wextra", "-Werror",
                                   "-o", binary, target], capture_output=True, text=True, timeout=120)
        self.assertEqual(compiled.returncode, 0, compiled.stderr)
        return binary

    def run_binary(self, binary):
        ran = subprocess.run([binary], capture_output=True, text=True, timeout=120)
        self.assertEqual(ran.returncode, 0, ran.stderr)
        return ran.stdout.strip()

    def test_every_benchmark_computes_the_same_answer_in_all_its_forms(self):
        for name in NAMES:
            source = os.path.join(BENCH, name + ".uol")
            uol_c = self.run_binary(self.build_c(source, name + "-uol"))
            hand_c = os.path.join(self.dir, name + "-hand")
            subprocess.run([CC, "-O2", "-std=c11", "-o", hand_c,
                            os.path.join(BENCH, name + ".c")], check=True,
                           capture_output=True, text=True, timeout=120)
            hand_c_answer = self.run_binary(hand_c)
            self.assertEqual(uol_c, hand_c_answer, "%s: uol-c and hand-c disagree" % name)

            if NODE is not None:
                module = os.path.join(self.dir, name + "-uol.mjs")
                built = subprocess.run([BIN, "build", source, "--target", "js", "--out", module],
                                       capture_output=True, text=True, cwd=ROOT, timeout=120)
                self.assertEqual(built.returncode, 0, built.stderr)
                uol_js = subprocess.run([NODE, module], capture_output=True, text=True, timeout=180)
                self.assertEqual(uol_js.returncode, 0, uol_js.stderr)
                hand_js = subprocess.run([NODE, os.path.join(BENCH, name + ".js")],
                                         capture_output=True, text=True, timeout=180)
                self.assertEqual(hand_js.returncode, 0, hand_js.stderr)
                self.assertEqual(uol_js.stdout.strip(), hand_js.stdout.strip(),
                                 "%s: uol-js and hand-js disagree" % name)
                self.assertEqual(uol_js.stdout.strip(), uol_c, "%s: uol-js and uol-c disagree" % name)


if __name__ == "__main__":
    unittest.main()
