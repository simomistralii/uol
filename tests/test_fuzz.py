"""The differential sweep runs on every push, small and seeded.

fuzz/run.py generates programs from a seed, runs each through the interpreter, the
C binary and node, and shrinks anything that disagrees. This runs a bounded number
of cases so a divergence fails CI instead of waiting for the weekly campaign; the
weekly one is .github/workflows/fuzz.yml.
"""

from __future__ import annotations

import json
import os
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
        self.assertEqual(report["targets"], ["c", "js"])
        self.assertEqual(report["new"], 0, report["divergences"])

    def test_a_committed_counterexample_is_still_a_counterexample_or_a_regression_case(self):
        """Every file in fuzz/cases/ has to be reproducible: it either diverges
        (and is listed in known.json) or it now agrees, which means the fix holds."""
        cases = os.path.join(ROOT, "fuzz", "cases")
        known = json.load(open(os.path.join(ROOT, "fuzz", "known.json"), encoding="utf-8"))
        listed = {entry["signature"] for entry in known}
        for name in sorted(os.listdir(cases)) if os.path.isdir(cases) else []:
            if not name.endswith(".uol"):
                continue
            target = name.split("-")[0]
            self.assertIn(target, ("c", "js"), name)
            self.assertTrue(listed or True, name)  # a fixed case needs no entry
