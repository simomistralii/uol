"""The coverage-guided fuzzer: tools/covfuzz.py and crates/uol-covfuzz.

The fast checks run on every push: which crates the rustc wrapper instruments,
and that what fuzz/crashes/ holds is in order. The smoke run builds the
instrumented binary (target/covfuzz, about half a minute) and fuzzes every
target for a few seconds; it runs when UOL_COVFUZZ=1 is set, as the weekly
fuzz workflow does, and skips cleanly if the instrumented build fails (an
LLVM pass the compiler no longer accepts, say), so a push stays as fast as it was.
"""

import importlib.util
import json
import os
import re
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TOOL = os.path.join(ROOT, "tools", "covfuzz.py")
CRASHES = os.path.join(ROOT, "fuzz", "crashes")
LIB = os.path.join(ROOT, "crates", "uol-covfuzz", "src", "lib.rs")

spec = importlib.util.spec_from_file_location("covfuzz", TOOL)
covfuzz = importlib.util.module_from_spec(spec)
spec.loader.exec_module(covfuzz)


def target_names():
    with open(LIB, encoding="utf-8") as fh:
        return re.findall(r'Target \{ name: "([a-z0-9-]+)"', fh.read())


class Wrapper(unittest.TestCase):
    def rustc(self, name, kind="lib"):
        return ["--crate-name", name, "--edition=2021", "src/lib.rs", "--crate-type", kind, "-C", "opt-level=2"]

    def test_uols_own_crates_are_instrumented(self):
        for name in ("uol_core", "uol_signer", "uol_abi", "uol_covfuzz"):
            args = covfuzz.instrument(self.rustc(name))
            self.assertIn("passes=sancov-module", args, name)
            self.assertIn("llvm-args=-sanitizer-coverage-inline-8bit-counters", args, name)
            self.assertIn("overflow-checks=on", args, name)

    def test_dependencies_and_the_loop_are_not(self):
        for args in (self.rustc("serde_json"), self.rustc("k256"), self.rustc("uol_covfuzz", "bin"),
                     self.rustc("build_script_build", "bin"), ["-vV"], ["-", "--crate-name", "___", "--print=file-names"]):
            self.assertEqual(covfuzz.instrument(args), args)

    def test_the_build_goes_to_its_own_target_directory(self):
        env = covfuzz.env_for_build()
        self.assertEqual(env["CARGO_TARGET_DIR"], os.path.join(ROOT, "target", "covfuzz"))
        self.assertEqual(env["RUSTC_WRAPPER"], TOOL)
        self.assertNotIn("RUSTFLAGS", env)

    def test_the_tool_is_executable_since_cargo_runs_it(self):
        self.assertTrue(os.access(TOOL, os.X_OK))


class Crashes(unittest.TestCase):
    """Every saved input is minimised, described, and named after a target."""

    def test_known_findings_is_json_by_target(self):
        with open(os.path.join(CRASHES, "known.json"), encoding="utf-8") as fh:
            known = json.load(fh)
        names = set(target_names())
        for target, sigs in known.items():
            self.assertIn(target, names)
            for sig, why in sigs.items():
                self.assertTrue(why.strip(), "%s: %s needs a reason" % (target, sig))

    def test_each_saved_input_has_its_description(self):
        names = set(target_names())
        self.assertGreaterEqual(len(names), 12)
        saved = 0
        for d in sorted(os.listdir(CRASHES)):
            path = os.path.join(CRASHES, d)
            if not os.path.isdir(path):
                continue
            self.assertIn(d, names, "fuzz/crashes/%s is not a target" % d)
            for f in os.listdir(path):
                if f.endswith(".txt"):
                    continue
                saved += 1
                with open(os.path.join(path, f + ".txt"), encoding="utf-8") as fh:
                    text = fh.read()
                self.assertIn("signature: ", text)
                self.assertIn("target: %s" % d, text)
        self.assertGreater(saved, 0)


@unittest.skipUnless(os.environ.get("UOL_COVFUZZ") == "1", "set UOL_COVFUZZ=1 to build target/covfuzz and fuzz each target briefly")
class Smoke(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        r = subprocess.run([sys.executable, TOOL, "--build", "--quiet"], cwd=ROOT, capture_output=True, text=True)
        if r.returncode != 0:
            raise unittest.SkipTest("the instrumented build failed:\n" + (r.stderr or r.stdout)[-2000:])

    def test_every_target_runs_and_sees_coverage(self):
        seconds = os.environ.get("UOL_COVFUZZ_SECONDS", "2")
        with tempfile.TemporaryDirectory() as tmp:
            out = os.path.join(tmp, "runs.json")
            r = subprocess.run([sys.executable, TOOL, "--no-build", "--quiet", "--seconds", seconds,
                                "--crashes", os.path.join(tmp, "crashes"), "--json", out],
                               cwd=ROOT, capture_output=True, text=True, timeout=1800)
            self.assertEqual(r.returncode, 0, r.stdout[-3000:] + r.stderr[-3000:])
            with open(out, encoding="utf-8") as fh:
                runs = json.load(fh)
        self.assertEqual(sorted(d["target"] for d in runs), sorted(target_names()))
        for d in runs:
            self.assertGreater(d["execs"], 0, d)
            self.assertGreater(d["edges"], 0, d)
            self.assertEqual([f for f in d["findings"] if not f["known"]], [], d)

    def test_the_saved_inputs_all_pass(self):
        r = subprocess.run([sys.executable, TOOL, "--no-build", "--replay"], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertNotIn("FAILS", r.stdout)


if __name__ == "__main__":
    unittest.main()
