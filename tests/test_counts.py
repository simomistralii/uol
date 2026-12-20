"""The counts in limits.md are generated, not typed.

A hand-typed "231 Python tests" is wrong the moment somebody adds a test, and a
stale number on the page that says what the tests prove undermines the page. This
counts the tests that exist and requires the page to agree.
"""

import os
import re
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LIMITS = os.path.join(ROOT, "docs", "limits.md")


def python_tests():
    loader = unittest.TestLoader()
    return loader.discover(os.path.join(ROOT, "tests")).countTestCases()


def rust_tests(relative):
    path = os.path.join(ROOT, relative)
    if not os.path.exists(path):
        return 0
    return open(path, encoding="utf-8").read().count("#[test]")


class CountsMatch(unittest.TestCase):
    def setUp(self):
        self.doc = open(LIMITS, encoding="utf-8").read()

    def test_the_rust_counts_are_the_real_ones(self):
        core = rust_tests(os.path.join("crates", "uol-core", "tests", "conformance.rs"))
        abi = rust_tests(os.path.join("crates", "uol-abi", "src", "lib.rs"))
        stated = re.search(r"- (\d+) Rust core tests and (\d+) ABI tests", self.doc)
        self.assertIsNotNone(stated, "limits.md no longer states the Rust counts")
        self.assertEqual(int(stated.group(1)), core,
                         "limits.md says %s core tests, the suite has %d" % (stated.group(1), core))
        self.assertEqual(int(stated.group(2)), abi,
                         "limits.md says %s ABI tests, the suite has %d" % (stated.group(2), abi))

    def test_the_page_agrees_with_the_tool(self):
        import subprocess
        import sys
        proc = subprocess.run([sys.executable, os.path.join(ROOT, "tools", "counts.py"), "--check"],
                              capture_output=True, text=True, cwd=ROOT)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)

    def test_the_python_count_is_the_real_one(self):
        stated = re.search(r"- (\d+) Python tests", self.doc)
        self.assertIsNotNone(stated, "limits.md no longer states the Python count")
        self.assertEqual(int(stated.group(1)), python_tests(),
                         "limits.md says %s python tests" % stated.group(1))


if __name__ == "__main__":
    unittest.main()
