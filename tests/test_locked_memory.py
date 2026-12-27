"""The seeds and shares the signer keeps are in locked memory, or it says not.

uol-signer keeps each open seed and each FROST share in one small pool of
memory that is locked (mlock), so it is never written to swap, and left out of
core files (MADV_DONTDUMP). The Rust tests in crates/uol-signer/src/locked.rs
check the pages themselves. What is checked here, from outside, on the two
binaries that hold them (`uol` and `uol-signer`):

- a signing program runs with the pool locked, and `uol run --json`,
  `uol doctor` and the signer's `version` say so;
- under a locked-memory limit smaller than the pool, and without
  CAP_IPC_LOCK (which lets root lock past any limit), the same program still
  runs, with one warning on stderr and the pool reported as not locked;
- with `--require-locked-memory` (or UOL_REQUIRE_MLOCK=1) it is refused with
  UOL-KEY-017 before anything is signed, while a program that holds no secret
  still runs.

The limit is set in the child with setrlimit (what `prlimit` and `ulimit -l`
do); the tests skip when this machine lets the child lock anyway.
"""

import ctypes
import json
import os
import subprocess
import sys
import tempfile
import unittest

try:
    import resource
except ImportError:  # not a Unix
    resource = None

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
UOL = os.path.join(ROOT, "target", "debug", "uol")
SIGNER = os.path.join(ROOT, "target", "debug", "uol-signer")

PHRASE = "test test test test test test test test test test test junk"
SIGNING = ('mode sign\nsecure {\n  @secret let phrase = "%s"\n'
           '  print(derive(phrase, "eth-devnet")["address"])\n'
           '  print(sign(phrase, "eth-devnet", "deadbeef")["signature"])\n}\n' % PHRASE)
ADDRESS = "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266"
POOL = 40960  # 2 x 256 slots for seeds and shares, 128 spare, 64 bytes each
WARNING = "uol: warning: locked memory: no ("


def tiny_limit():
    """In the child, before it runs: a locked-memory limit of one page, and no
    CAP_IPC_LOCK in what the program it runs may hold."""
    resource.setrlimit(resource.RLIMIT_MEMLOCK, (4096, 4096))
    try:
        libc = ctypes.CDLL(None, use_errno=True)
        libc.prctl(24, ctypes.c_ulong(14), 0, 0, 0)  # PR_CAPBSET_DROP, CAP_IPC_LOCK
    except (OSError, AttributeError):
        pass


def limit_allows():
    soft, _hard = resource.getrlimit(resource.RLIMIT_MEMLOCK)
    return os.geteuid() == 0 or soft == resource.RLIM_INFINITY or soft >= POOL


@unittest.skipUnless(sys.platform.startswith("linux") and resource, "Linux only: mlock and RLIMIT_MEMLOCK")
@unittest.skipUnless(os.path.exists(UOL) and os.path.exists(SIGNER), "build first: cargo build")
class LockedMemory(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.env = {k: v for k, v in os.environ.items() if k not in ("UOL_SIGNER", "UOL_REQUIRE_MLOCK")}

    def program(self, src):
        path = os.path.join(self.dir, "p.uol")
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(src)
        return path

    def uol(self, *args, src=SIGNING, limited=False, env=None):
        return subprocess.run([UOL, "run", self.program(src), *args], capture_output=True, text=True, cwd=ROOT,
                              env=env or self.env, timeout=120, preexec_fn=tiny_limit if limited else None)

    def signer(self, *requests, limited=False, env=None):
        proc = subprocess.run([SIGNER], input="".join(json.dumps(r) + "\n" for r in requests), capture_output=True,
                              text=True, env=env or self.env, timeout=60, preexec_fn=tiny_limit if limited else None)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        return [json.loads(line) for line in proc.stdout.splitlines()], proc.stderr

    def limited_or_skip(self):
        """The pool's state under the tiny limit; skips where it still locks."""
        (version,), _ = self.signer({"op": "version"}, limited=True)
        state = version["locked_memory"]
        if state["locked"]:
            self.skipTest("this machine lets a process lock past a one-page limit")
        return state

    # -- where the limit allows it --------------------------------------------

    def test_a_signing_program_runs_with_its_secrets_locked(self):
        if not limit_allows():
            self.skipTest("RLIMIT_MEMLOCK is smaller than the pool")
        proc = self.uol("--json")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        payload = json.loads(proc.stdout)
        self.assertEqual(payload["output"][0], ADDRESS)
        state = payload["locked_memory"]
        self.assertTrue(state["locked"], state)
        self.assertTrue(state["no_dump"], state)
        self.assertGreaterEqual(state["bytes"], POOL)
        self.assertFalse(state["required"])
        self.assertNotIn(WARNING, proc.stderr)
        # and with the requirement, it runs the same
        strict = self.uol("--require-locked-memory")
        self.assertEqual(strict.returncode, 0, strict.stderr)
        self.assertEqual(strict.stdout.split()[0], ADDRESS)

    def test_the_signer_and_doctor_say_so(self):
        if not limit_allows():
            self.skipTest("RLIMIT_MEMLOCK is smaller than the pool")
        (version, opened), _ = self.signer({"op": "version"}, {"op": "open", "mnemonic": PHRASE, "passphrase": ""})
        self.assertTrue(version["locked_memory"]["locked"], version)
        self.assertIn("handle", opened)
        doctor = subprocess.run([UOL, "doctor"], capture_output=True, text=True, cwd=ROOT, env=self.env, timeout=60)
        self.assertTrue(doctor.stdout.startswith("locked memory: yes, "), doctor.stdout)

    # -- under a limit smaller than the pool ----------------------------------

    def test_a_failed_lock_is_reported_and_the_program_still_runs(self):
        state = self.limited_or_skip()
        self.assertIn("RLIMIT_MEMLOCK is 4096 bytes", state["detail"])
        proc = self.uol("--json", limited=True)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        payload = json.loads(proc.stdout)
        self.assertEqual(payload["output"][0], ADDRESS)
        self.assertFalse(payload["locked_memory"]["locked"])
        self.assertEqual(proc.stderr.count(WARNING), 1, proc.stderr)
        doctor = subprocess.run([UOL, "doctor"], capture_output=True, text=True, cwd=ROOT, env=self.env, timeout=60,
                                preexec_fn=tiny_limit)
        self.assertTrue(doctor.stdout.startswith("locked memory: no (mlock refused"), doctor.stdout)

    def test_strict_mode_refuses_to_sign(self):
        self.limited_or_skip()
        for args, env in ((("--require-locked-memory",), None), ((), dict(self.env, UOL_REQUIRE_MLOCK="1"))):
            proc = self.uol(*args, limited=True, env=env)
            self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
            self.assertIn("UOL-KEY-017: refusing to start signing", proc.stderr)
            self.assertNotIn(ADDRESS, proc.stdout, "nothing is derived or signed")
            self.assertNotIn(WARNING, proc.stderr)
        # the explanation comes in French and Arabic too
        fr = self.uol("--require-locked-memory", "--locale", "fr", limited=True)
        self.assertIn("en français (UOL-KEY-017)", fr.stderr)
        # a program that holds no secret is not affected
        read = self.uol("--require-locked-memory", src="mode read\nprint(1 + 1)\n", limited=True)
        self.assertEqual(read.returncode, 0, read.stderr)
        self.assertEqual(read.stdout.strip(), "2")

    def test_the_signer_alone_refuses_to_hold_a_seed(self):
        self.limited_or_skip()
        strict = dict(self.env, UOL_REQUIRE_MLOCK="1")
        (opened,), _ = self.signer({"op": "open", "mnemonic": PHRASE, "passphrase": ""}, limited=True, env=strict)
        self.assertTrue(opened.get("error", "").startswith("UOL-KEY-017: locked memory is required"), opened)
        (opened, version), stderr = self.signer({"op": "open", "mnemonic": PHRASE, "passphrase": ""},
                                                {"op": "version"}, limited=True)
        self.assertIn("handle", opened)
        self.assertFalse(version["locked_memory"]["locked"])
        self.assertEqual(stderr.count(WARNING), 1, stderr)


if __name__ == "__main__":
    unittest.main()
