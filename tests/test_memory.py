"""The uol process keeps its memory to itself.

Every freed block is wiped inside the process (the Rust unit tests in
crates/uol-signer/src/memory.rs prove that on the allocator itself). What is
checked here, from outside, on the two binaries that hold a phrase or a seed:
`uol` and `uol-signer`.

- No core file: the core-file limit of the running process is 0, so a crash
  cannot write its memory to disk.
- Not readable by another process of the same user: the parent that started
  it cannot open /proc/<pid>/mem, while it can open a plain child's. This part
  needs a non-root user (root may read any process) and Linux.
"""

import os
import subprocess
import sys
import time
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
UOL = os.path.join(ROOT, "target", "debug", "uol")
SIGNER = os.path.join(ROOT, "target", "debug", "uol-signer")


def core_limit(pid):
    with open("/proc/%d/limits" % pid, encoding="ascii") as fh:
        for line in fh:
            if line.startswith("Max core file size"):
                return line.split()[4:6]
    return None


def can_read_memory(pid):
    try:
        with open("/proc/%d/mem" % pid, "rb"):
            return True
    except PermissionError:
        return False


def started(argv):
    proc = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    # the process hardens itself as its first step; give it that moment
    for _ in range(50):
        limits = core_limit(proc.pid)
        if limits == ["0", "0"]:
            break
        time.sleep(0.02)
    return proc


def stop(proc):
    proc.stdin.close()
    proc.wait(timeout=10)
    proc.stdout.close()


@unittest.skipUnless(sys.platform.startswith("linux"), "Linux only: /proc and prctl")
@unittest.skipUnless(os.path.exists(UOL) and os.path.exists(SIGNER), "build first: cargo build")
class KeptToItself(unittest.TestCase):
    def check(self, argv):
        proc = started(argv)
        try:
            self.assertEqual(core_limit(proc.pid), ["0", "0"], "a crash would write a core file")
            if os.geteuid() != 0:
                control = subprocess.Popen(["sleep", "30"])
                try:
                    if not can_read_memory(control.pid):
                        self.skipTest("this machine lets no parent read a child's memory")
                    self.assertFalse(can_read_memory(proc.pid), "another process could read its memory")
                finally:
                    control.kill()
                    control.wait()
        finally:
            stop(proc)

    def test_the_signer(self):
        self.check([SIGNER])

    def test_the_uol_command(self):
        # the language server waits on its input: a uol process that stays up
        self.check([UOL, "lsp"])

    def test_the_signer_still_answers(self):
        proc = started([SIGNER])
        try:
            proc.stdin.write(b'{"op":"generate","words":12,"source":{"kind":"deterministic","arg":"memory","test_only":true}}\n')
            proc.stdin.flush()
            answer = proc.stdout.readline().decode()
            self.assertIn("mnemonic", answer)
        finally:
            stop(proc)


if __name__ == "__main__":
    unittest.main()
