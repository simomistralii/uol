#!/usr/bin/env python3
"""Rewrite the test counts in docs/limits.md from the tests that exist.

    python tools/counts.py            # rewrite
    python tools/counts.py --check    # exit 1 if the page disagrees with reality

A hand-typed count on the page that says what the tests prove is wrong the moment
somebody adds a test, and tests/test_counts.py fails the build when it is.
"""

from __future__ import annotations

import argparse
import os
import re
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LIMITS = os.path.join(ROOT, "docs", "limits.md")
#: the one-page summary quotes the same numbers
STATUS = os.path.join(ROOT, "docs", "status.md")


def counts() -> tuple[int, int, int]:
    loader = unittest.TestLoader()
    python = loader.discover(os.path.join(ROOT, "tests")).countTestCases()
    core_path = os.path.join(ROOT, "crates", "uol-core", "tests", "conformance.rs")
    abi_path = os.path.join(ROOT, "crates", "uol-abi", "src", "lib.rs")
    core = open(core_path, encoding="utf-8").read().count("#[test]")
    abi = open(abi_path, encoding="utf-8").read().count("#[test]")
    return core, abi, python


def rewrite(text: str, core: int, abi: int, python: int) -> str:
    text = re.sub(r"- \d+ Rust core tests and \d+ ABI tests", "- %d Rust core tests and %d ABI tests" % (core, abi), text)
    text = re.sub(r"- \d+ Python tests", "- %d Python tests" % python, text)
    # the sentence may wrap anywhere, so every gap is whitespace, newlines included;
    # a pattern that only matched one line let docs/status.md drift unnoticed
    def keep_breaks(match: re.Match) -> str:
        gaps = re.findall(r"\s+", match.group(0))
        words = ["%d" % core, "Rust", "tests,", "%d" % abi, "ABI", "tests", "and", "%d" % python, "Python", "tests"]
        return "".join(w + (gaps[i] if i < len(gaps) else "") for i, w in enumerate(words))
    text = re.sub(r"\d+\s+Rust\s+tests,\s+\d+\s+ABI\s+tests?\s+and\s+\d+\s+Python\s+tests",
                  keep_breaks, text)
    return text


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args(argv)
    core, abi, python = counts()
    current = open(LIMITS, encoding="utf-8").read()
    wanted = rewrite(current, core, abi, python)
    status_now = open(STATUS, encoding="utf-8").read() if os.path.exists(STATUS) else ""
    status_want = rewrite(status_now, core, abi, python) if status_now else ""
    if args.check:
        if status_now and status_now != status_want:
            print("docs/status.md quotes counts that are not the real ones; run python tools/counts.py",
                  file=sys.stderr)
            return 1
        if current != wanted:
            print("docs/limits.md states counts that are not the real ones; run python tools/counts.py",
                  file=sys.stderr)
            return 1
        print("limits.md counts are current: %d core, %d ABI, %d python" % (core, abi, python))
        return 0
    if current != wanted:
        open(LIMITS, "w", encoding="utf-8").write(wanted)
    if status_now and status_now != status_want:
        open(STATUS, "w", encoding="utf-8").write(status_want)
    print("limits.md counts: %d core, %d ABI, %d python" % (core, abi, python))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
