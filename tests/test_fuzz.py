"""The differential sweep runs on every push, small and seeded.

fuzz/run.py generates programs from a seed, runs each through the interpreter, the
C binary, node, the binary rustc builds from the Rust target and the classes javac
builds from the Java target, and shrinks anything that disagrees. This runs a bounded number
of cases so a divergence fails CI instead of waiting for the weekly campaign; the
weekly one is .github/workflows/fuzz.yml.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BIN = os.environ.get("UOL_BIN") or os.path.join(ROOT, "target", "debug", "uol")
REPORT = os.path.join(ROOT, "fuzz", "report.json")


@unittest.skipUnless(os.path.exists(BIN), "build first: cargo build")
class DifferentialSweep(unittest.TestCase):
    def test_the_bounded_sweep_finds_no_new_divergence(self):
        proc = subprocess.run([sys.executable, os.path.join(ROOT, "fuzz", "run.py"),
                               "--cases", "40", "--seed", "0"],
                              capture_output=True, text=True, cwd=ROOT, timeout=600)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        report = json.load(open(REPORT, encoding="utf-8"))
        self.assertEqual(report["cases"], 40)
        # the Java target runs where there is a JDK, and the run says when it is left out
        expected = ["c", "js", "rust"] + (["java"] if shutil.which("javac") and shutil.which("java") else [])
        self.assertEqual(report["targets"], expected)
        self.assertEqual(report["new"], 0, report["divergences"])

    def test_every_committed_counterexample_agrees_or_is_a_listed_finding(self):
        """A case in fuzz/cases/ is a permanent regression case.

        Either it still diverges and is listed in known.json with a reason, or it
        was fixed and now has to agree across the targets. What it may not do is
        quietly stop being either.
        """
        import re
        import shutil
        import tempfile
        cases = os.path.join(ROOT, "fuzz", "cases")
        known = json.load(open(os.path.join(ROOT, "fuzz", "known.json"), encoding="utf-8"))
        listed = {entry["signature"] for entry in known}
        if not os.path.isdir(cases):
            return
        compiler = shutil.which("cc") or shutil.which("gcc")
        node = shutil.which("node")
        rustc = shutil.which("rustc")
        workdir = tempfile.mkdtemp()
        checked = 0
        for name in sorted(os.listdir(cases)):
            if not name.endswith(".uol"):
                continue
            target = name.split("-")[0]
            source = os.path.join(cases, name)
            interpreted = subprocess.run([BIN, "run", source], capture_output=True, text=True,
                                         cwd=ROOT, timeout=120)
            out = os.path.join(workdir, name + {"js": ".mjs", "rust": ".rs"}.get(target, ".c"))
            build = subprocess.run([BIN, "build", source, "--target", target, "--out", out],
                                   capture_output=True, text=True, cwd=ROOT, timeout=120)
            signature = "%s:%s" % (target, name.split("-", 1)[1][:-4])
            if build.returncode != 0:
                self.assertIn(signature, listed, "%s: refused at build and not listed" % name)
                checked += 1
                continue
            if target == "js":
                ran = subprocess.run([node, out], capture_output=True, text=True, timeout=120)
            elif target == "rust":
                binary = os.path.join(workdir, name + ".bin")
                compiled = subprocess.run([rustc, "--edition", "2021", "-O", "-o", binary, out],
                                          capture_output=True, text=True, timeout=300)
                self.assertEqual(compiled.returncode, 0, "%s: %s" % (name, compiled.stderr))
                ran = subprocess.run([binary], capture_output=True, text=True, timeout=120)
            else:
                binary = os.path.join(workdir, name)
                compiled = subprocess.run([compiler, "-std=c11", "-Wall", "-Wextra", "-Werror", "-O2",
                                           "-o", binary, out], capture_output=True, text=True, timeout=120)
                self.assertEqual(compiled.returncode, 0, "%s: %s" % (name, compiled.stderr))
                ran = subprocess.run([binary], capture_output=True, text=True, timeout=120)
            if signature in listed:
                self.assertNotEqual((ran.returncode, ran.stdout),
                                    (interpreted.returncode, interpreted.stdout),
                                    "%s: listed as a known divergence but it agrees now" % name)
            else:
                self.assertEqual((ran.returncode, ran.stdout),
                                 (interpreted.returncode, interpreted.stdout),
                                 "%s: a fixed case has to keep agreeing" % name)
            checked += 1
        self.assertGreater(checked, 0, "no counterexample was checked")
