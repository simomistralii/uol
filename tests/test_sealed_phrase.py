"""A phrase the program holds stays in uol: the Python sidecar sees a seed handle.

The sidecar here is the real one, started through a wrapper that keeps a copy
of every line it reads: the requests uol sends and the signer's answers. The
phrase, and any run of its words, must be in none of them, while the program
still derives and signs with it.
"""

import os
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BIN = os.path.join(ROOT, "target", "debug", "uol")
sys.path.insert(0, os.path.join(ROOT, "sidecar"))

import uol_crypto  # noqa: E402

WRAPPER = '''
import os, sys
sys.path.insert(0, %(sidecar)r)
log = open(%(log)r, "a", encoding="utf-8")
class Tee:
    def __init__(self, inner):
        self.inner = inner
    def readline(self):
        line = self.inner.readline()
        log.write(line)
        log.flush()
        return line
    def __getattr__(self, name):
        return getattr(self.inner, name)
sys.stdin = Tee(sys.stdin)
import uol_sidecar
uol_sidecar.serve_stdio()
'''

PHRASE = "test test test test test test test test test test test junk"


@unittest.skipUnless(os.path.exists(BIN), "build first: cargo build")
class SealedPhrase(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.log = os.path.join(self.dir, "seen.log")
        self.wrapper = os.path.join(self.dir, "sidecar.py")
        with open(self.wrapper, "w", encoding="utf-8") as fh:
            fh.write(WRAPPER % {"sidecar": os.path.join(ROOT, "sidecar"), "log": self.log})

    def run_program(self, body, signer=None):
        src = os.path.join(self.dir, "p.uol")
        with open(src, "w", encoding="utf-8") as fh:
            fh.write(body)
        env = dict(os.environ)
        env.pop("UOL_SIGNER", None)
        if signer:
            env["UOL_SIGNER"] = signer
        proc = subprocess.run([BIN, "run", src, "--sidecar", self.wrapper], capture_output=True, text=True,
                              cwd=ROOT, env=env, timeout=120)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        with open(self.log, encoding="utf-8") as fh:
            seen = fh.read()
        os.remove(self.log)
        return proc.stdout, seen

    def assert_unseen(self, phrase, seen):
        words = phrase.split()
        for i in range(len(words) - 1):
            self.assertNotIn(" ".join(words[i:i + 2]), seen, "two words of the phrase reached the sidecar")

    def test_a_phrase_in_the_program_reaches_the_sidecar_as_a_handle(self):
        body = ('mode sign\nsecure {\n  @secret let phrase = "%s"\n'
                '  print(derive(phrase, "eth-devnet")["address"])\n'
                '  print(sign(phrase, "eth-devnet", "deadbeef")["signature"])\n}\n' % PHRASE)
        out, seen = self.run_program(body)
        address, signature = out.split()
        self.assertEqual(address, "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266")
        self.assert_unseen(PHRASE, seen)
        self.assertIn('"mnemonic":{"seed":"s', seen, "the sidecar was given the handle of the seed")
        self.assertIn('"recid"', seen, "the signer's answer came back to the sidecar on stdin")
        # the reference path, where Python computes the seed, signs the same bytes
        ref_out, ref_seen = self.run_program(body, signer="python")
        self.assertEqual(ref_out, out)
        self.assertIn("test test", ref_seen, "the reference path is the one that sees the phrase")

    def test_a_new_phrase_is_made_in_uol(self):
        body = ('mode sign\n@test-only entropy deterministic("sealed")\nsecure {\n'
                '  @secret let phrase = mnemonic(12)\n  print(derive(phrase, "eth-devnet")["address"])\n}\n')
        out, seen = self.run_program(body)
        phrase = uol_crypto.generate_mnemonic(12, {"kind": "deterministic", "arg": "sealed", "test_only": True})
        self.assertEqual(out.strip(), uol_crypto.derive_account(phrase, "eth-devnet")["address"])
        self.assert_unseen(phrase, seen)
        self.assertIn("crypto.generated", seen, "the audit log still records that a phrase was made")

    def test_the_entropy_example_runs(self):
        proc = subprocess.run([BIN, "run", os.path.join(ROOT, "examples", "entropy.uol")], capture_output=True,
                              text=True, cwd=ROOT, timeout=120)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        phrase = uol_crypto.generate_mnemonic(12, {"kind": "deterministic", "arg": "uol-example-seed", "test_only": True})
        self.assertEqual(proc.stdout.splitlines(), ["mnemonic generated, %d characters" % len(phrase),
                                                    uol_crypto.derive_account(phrase, "eth-devnet")["address"]])

    def test_shamir_shares_are_made_and_read_in_uol(self):
        body = ('mode sign\nsecure {\n  @secret let phrase = "%s"\n'
                '  @secret let backup = shamir_split(phrase, 2, 3)\n'
                '  @secret let plan = guardians(phrase, {"need": 2, "groups": [{"name": "a", "threshold": 1, "count": 1},'
                ' {"name": "b", "threshold": 2, "count": 3}, {"name": "c", "threshold": 1, "count": 1}]})\n'
                '  @secret let back = shamir_combine([backup["shares"][2], backup["shares"][0]])\n'
                '  print(back["phrase"] == phrase)\n  print(len(backup["shares"]))\n}\n' % PHRASE)
        out, seen = self.run_program(body)
        self.assertEqual(out.split(), ["true", "3"])
        self.assert_unseen(PHRASE, seen)
        self.assertNotIn("shamir.", seen, "no backup request reached the sidecar")

    def test_the_backup_rules_hold_in_uol(self):
        cases = [('shamir_split(phrase, 1, 3)', "UOL-SHARE-002"),
                 ('shamir_split(phrase, 4, 3)', "UOL-SHARE-002"),
                 ('guardians(phrase, {"need": 3, "groups": [{"name": "a", "threshold": 2, "count": 3}]})', "UOL-SHARE-004"),
                 ('guardians(phrase, {"need": 1, "groups": [{"name": "a", "threshold": 1, "count": 2}]})', "UOL-SHARE-004"),
                 ('shamir_combine(["not a share"])', "UOL-SHARE-002"),
                 ('shamir_split("test test test test test test test test test test test test", 2, 3)', "UOL-SHARE-001")]
        env = {k: v for k, v in os.environ.items() if k != "UOL_SIGNER"}
        for call, code in cases:
            src = os.path.join(self.dir, "rule.uol")
            with open(src, "w", encoding="utf-8") as fh:
                fh.write('mode sign\nsecure {\n  @secret let phrase = "%s"\n  @secret let x = %s\n}\n' % (PHRASE, call))
            proc = subprocess.run([BIN, "run", src], capture_output=True, text=True, cwd=ROOT, env=env, timeout=120)
            self.assertNotEqual(proc.returncode, 0, call)
            self.assertIn(code, proc.stderr, call)

    def test_a_wrong_phrase_is_refused_before_anything_is_sent(self):
        src = os.path.join(self.dir, "bad.uol")
        bad = "test test test test test test test test test test test test"
        with open(src, "w", encoding="utf-8") as fh:
            fh.write('mode sign\nsecure {\n  @secret let p = "%s"\n  print(derive(p, "eth-devnet"))\n}\n' % bad)
        env = {k: v for k, v in os.environ.items() if k != "UOL_SIGNER"}
        proc = subprocess.run([BIN, "run", src, "--sidecar", self.wrapper], capture_output=True, text=True,
                              cwd=ROOT, env=env, timeout=120)
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("invalid BIP-39 mnemonic", proc.stderr)
        with open(self.log, encoding="utf-8") as fh:
            self.assertNotIn("test test", fh.read())


if __name__ == "__main__":
    unittest.main()
