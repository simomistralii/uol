"""The ctgrind-style check: memcheck sees every branch and index on a secret.

`tools/ctgrind.py` runs each target of `uol-ctgrind` under Valgrind's
memcheck with the secret bytes marked undefined (crates/uol-signer/src/ctgrind.rs,
docs/deviations.md section 130). What is checked here:

- the whole run passes: the two leaky controls are reported, every real
  target is reported nothing beyond the suppressions of tools/ctgrind.supp,
  and ML-DSA's rejection sampling is reported inside the ml-dsa crate only;
- a leak is seen through the runner itself, not only by the controls: the
  control's report names the branch and the load;
- outside Valgrind, `--require-valgrind` refuses to run, so a run that checks
  nothing cannot pass.

The tests skip when valgrind is not installed or the machine is not x86-64
Linux, the only target the client requests are issued for.
"""

import json
import os
import platform
import shutil
import subprocess
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RUNNER = os.path.join(ROOT, "tools", "ctgrind.py")
BIN = os.path.join(ROOT, "target", "ctgrind", "release", "uol-ctgrind")

SUPPORTED = sys.platform.startswith("linux") and platform.machine() in ("x86_64", "AMD64")


@unittest.skipUnless(shutil.which("valgrind"), "valgrind is not installed")
@unittest.skipUnless(SUPPORTED, "the client requests are issued on x86-64 Linux only")
class Ctgrind(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        # one build and one run of every target for the whole class
        proc = subprocess.run([sys.executable, RUNNER, "--json"], capture_output=True, text=True,
                              cwd=ROOT, timeout=1800)
        cls.proc = proc
        cls.reports = {}
        for line in proc.stdout.splitlines():
            if line.startswith("{"):
                r = json.loads(line)
                cls.reports[r["target"]] = r

    def test_the_check_passes(self):
        self.assertEqual(self.proc.returncode, 0, self.proc.stdout[-4000:] + self.proc.stderr[-2000:])
        self.assertIn("ctgrind: pass", self.proc.stdout)

    def test_the_controls_show_the_leak(self):
        branch = self.reports["control-leaky-branch"]
        self.assertGreater(branch["branches"], 0, branch)
        self.assertEqual(branch["verdict"], "leak seen (control)")
        index = self.reports["control-leaky-index"]
        self.assertGreater(index["indexes"], 0, index)
        self.assertEqual(index["verdict"], "leak seen (control)")
        # and the constant-time compare beside them is not reported
        self.assertEqual(self.reports["control-ct-compare"]["verdict"], "nothing reported")

    def test_every_secret_operation_is_covered_and_clean(self):
        for name in ("ecdsa-secp256k1-sign", "schnorr-bip340-sign", "ed25519-sign", "bip32-derive",
                     "frost-commit", "frost-sign-share", "musig-sign", "ml-kem-768-decapsulate",
                     "chacha20poly1305-seal", "locked-copy-wipe"):
            r = self.reports[name]
            self.assertEqual(r["verdict"], "nothing reported", r)
            self.assertEqual(r["branches"] + r["indexes"], 0, r)

    def test_only_the_dependencies_are_suppressed(self):
        # our own code declassifies what it publishes; only ECDSA and BIP-340
        # signing in k256/ecdsa/rfc6979 have entries in the suppression file
        for name, r in self.reports.items():
            if name not in ("ecdsa-secp256k1-sign", "schnorr-bip340-sign"):
                self.assertEqual(r["suppressions"], {}, name)
        self.assertIn("uol-ecdsa-rfc6979-rejection-sampling", self.reports["ecdsa-secp256k1-sign"]["suppressions"])

    def test_ml_dsa_branches_inside_its_crate_only(self):
        r = self.reports["ml-dsa-65-sign"]
        self.assertEqual(r["verdict"], "branches by design", r)
        self.assertGreater(r["branches"], 0)

    def test_outside_valgrind_it_refuses_to_check_nothing(self):
        proc = subprocess.run([BIN, "--require-valgrind", "--target", "ed25519-sign"],
                              capture_output=True, text=True, timeout=120)
        self.assertEqual(proc.returncode, 3, proc.stderr)
        self.assertIn("not running under Valgrind", proc.stderr)
        # without the flag it only exercises the code
        proc = subprocess.run([BIN, "--target", "ed25519-sign"], capture_output=True, text=True, timeout=120)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("valgrind depth 0", proc.stdout)


if __name__ == "__main__":
    unittest.main()
