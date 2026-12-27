"""A secret is not repeated by a diagnostic, the debugger's trace or an agent's
report. print shows it, on purpose: a new wallet's phrase is shown once to be
written down, on the user's own screen."""

from __future__ import annotations

import json
import os
import subprocess
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BINARY = next((os.path.join(ROOT, "target", p, "uol") for p in ("release", "debug")
               if os.path.exists(os.path.join(ROOT, "target", p, "uol"))), None)

HEAD = 'mode sign\n@test-only entropy deterministic("scrub-test")\n'


@unittest.skipUnless(BINARY, "build first: cargo build --release")
class Scrub(unittest.TestCase):
    def run_uol(self, *args, src):
        d = tempfile.mkdtemp()
        path = os.path.join(d, "p.uol")
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(src)
        return subprocess.run([BINARY, args[0], path, *args[1:]], capture_output=True, text=True, cwd=ROOT, timeout=60)

    def phrase(self):
        out = self.run_uol("run", src=HEAD + "secure {\n  @secret let s = mnemonic()\n  print(s)\n}\n")
        self.assertEqual(out.returncode, 0, out.stderr)
        phrase = out.stdout.strip()
        self.assertEqual(len(phrase.split()), 12)
        return phrase

    def test_an_error_does_not_repeat_the_phrase(self):
        phrase = self.phrase()
        for args in (("run",), ("run", "--json")):
            out = self.run_uol(*args, src=HEAD + "secure {\n  @secret let s = mnemonic()\n  let n = int(s)\n}\n")
            self.assertNotEqual(out.returncode, 0)
            text = out.stdout + out.stderr
            self.assertIn("UOL-RUN-010", text)
            self.assertIn("[secret]", text)
            self.assertNotIn(phrase, text)
            self.assertNotIn(phrase.split()[0] + " " + phrase.split()[1], text)

    def test_the_trace_does_not_repeat_the_phrase_or_a_copy(self):
        phrase = self.phrase()
        out = self.run_uol("dbg", src=HEAD + "secure {\n  @secret let s = mnemonic()\n  let y = s + \"!\"\n}\n")
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertIn("let s = [secret]", out.stdout)
        self.assertIn("let y = [secret]!", out.stdout)
        self.assertNotIn(phrase, out.stdout + out.stderr)

    def test_the_debugger_shows_no_secret_at_a_stop(self):
        phrase = self.phrase()
        d = tempfile.mkdtemp()
        path = os.path.join(d, "p.uol")
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(HEAD + "secure {\n  @secret let s = mnemonic()\n  let y = s + \"!\"\n  print(y)\n  let z = 1\n}\n")
        out = subprocess.run([BINARY, "dbg", path, "--break", "5", "--break", "7"], input="locals\np s\nc\nlocals\nc\n",
                             capture_output=True, text=True, cwd=ROOT, timeout=60)
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertIn("s = [secret]", out.stdout)
        self.assertIn("y = [secret]!", out.stdout)
        # what the program printed is shown at the next stop, scrubbed as well
        self.assertIn("out: [secret]!", out.stdout)
        self.assertNotIn(phrase, out.stdout + out.stderr)
        self.assertNotIn(phrase.split()[0] + " " + phrase.split()[1], out.stdout + out.stderr)


if __name__ == "__main__":
    unittest.main()
