#!/usr/bin/env python3
"""Run the ctgrind-style check of uol-signer under Valgrind's memcheck.

Each target of `uol-ctgrind` (crates/uol-signer/src/ctgrind.rs) marks its
secret bytes undefined, runs one secret operation and marks the public results
defined; memcheck then reports every conditional jump and every memory address
that depended on the secret. This runs every target in its own memcheck
process, with the suppressions of tools/ctgrind.supp, and passes only when:

- the two leaky controls are reported (a branch and a table index on the
  secret), so the check is seen to see a leak;
- every other target is reported nothing, apart from ML-DSA signing, which
  branches on its rejection sampling by design: there every report must lie in
  the ml-dsa crate;
- every target ran under Valgrind and the secret reached its result.

    python3 tools/ctgrind.py                    # build, run every target
    python3 tools/ctgrind.py --target ed25519-sign --target bip32-derive
    python3 tools/ctgrind.py --no-build --json  # one JSON object per target

The binary is built in release mode, as shipped, with debug information for
the stack traces (CARGO_PROFILE_RELEASE_DEBUG=true), in target/ctgrind so the
shipped binaries in target/release stay as they are. Exit status: 0 pass,
1 fail, 2 valgrind or the build is missing. See docs/deviations.md section 130.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TARGET_DIR = os.path.join(ROOT, "target", "ctgrind")
BIN = os.path.join(TARGET_DIR, "release", "uol-ctgrind")
SUPP = os.path.join(ROOT, "tools", "ctgrind.supp")
#: memcheck's exit status when it reported an error
ERROR_EXIT = 99

BRANCH = "Conditional jump or move depends on uninitialised value(s)"
INDEX = re.compile(r"Use of uninitialised value of size \d+")


def build() -> None:
    env = dict(os.environ, CARGO_TARGET_DIR=TARGET_DIR, CARGO_PROFILE_RELEASE_DEBUG="true")
    proc = subprocess.run(["cargo", "build", "--locked", "--release", "-q", "-p", "uol-signer", "--bin", "uol-ctgrind"],
                          cwd=ROOT, env=env)
    if proc.returncode != 0:
        raise SystemExit(2)


def targets() -> list[tuple[str, str]]:
    out = subprocess.run([BIN, "--list"], capture_output=True, text=True, check=True).stdout
    return [tuple(line.split("\t", 1)) for line in out.splitlines() if line.strip()]  # type: ignore[misc]


def parse(log: str) -> tuple[list[dict], dict[str, int], int]:
    """The errors memcheck reported, the suppressions used and how many times,
    and the count of errors suppressed."""
    errors: list[dict] = []
    current = None
    for raw in log.splitlines():
        # with -v, memcheck lists every error again at the end: stop there
        if "ERROR SUMMARY" in raw or re.search(r"errors? in context \d+ of", raw):
            break
        if not raw.startswith("=="):
            continue
        line = re.sub(r"^==\d+== ?", "", raw)
        kind = line.strip()
        if kind == BRANCH or INDEX.fullmatch(kind):
            current = {"kind": kind, "frames": []}
            errors.append(current)
            continue
        m = re.match(r"\s+(?:at|by) 0x[0-9A-Fa-f]+: (.*?)(?: \((.*)\))?$", line)
        if m and current is not None:
            current["frames"].append({"function": m.group(1), "where": m.group(2) or ""})
        elif not m:
            current = None
    used: dict[str, int] = {}
    for m in re.finditer(r"used_suppression:\s+(\d+) (\S+) ", log):
        used[m.group(2)] = used.get(m.group(2), 0) + int(m.group(1))
    m = re.search(r"ERROR SUMMARY: \d+ errors? from \d+ contexts? \(suppressed: (\d+) from", log)
    suppressed = int(m.group(1)) if m else 0
    return errors, used, suppressed


def where(error: dict) -> str:
    """The first frame that names a file: where the branch or the load is."""
    for f in error["frames"]:
        if f["where"]:
            return "%s (%s)" % (f["function"][:80], f["where"])
    return error["frames"][0]["function"] if error["frames"] else "?"


def inside(error: dict, crate: str) -> bool:
    """Whether the report was made inside `crate`: one of its frames comes
    before the first frame of uol-signer (the branch itself may be in a
    helper of the standard library or of another crate that it called)."""
    for f in error["frames"]:
        if "uol_signer" in f["function"]:
            return False
        if crate in f["where"]:
            return True
    return False


def run(target: str, kind: str) -> dict:
    cmd = ["valgrind", "--tool=memcheck", "-v", "--error-exitcode=%d" % ERROR_EXIT, "--num-callers=40",
           "--fullpath-after=registry/src/", "--suppressions=%s" % SUPP,
           BIN, "--require-valgrind", "--target", target]
    start = time.time()
    proc = subprocess.run(cmd, capture_output=True, text=True, cwd=ROOT, timeout=600)
    seconds = round(time.time() - start, 2)
    errors, used, suppressed = parse(proc.stderr)
    ran = ("uol-ctgrind: ran %s" % target) in proc.stdout
    problems = []
    if not ran or proc.returncode not in (0, ERROR_EXIT):
        tail = [l for l in proc.stderr.splitlines() if l.startswith("uol-ctgrind:")]
        problems.append("did not run to the end (exit %d)%s" % (proc.returncode, ": " + tail[-1] if tail else ""))
    branches = sum(1 for e in errors if e["kind"] == BRANCH)
    indexes = sum(1 for e in errors if INDEX.fullmatch(e["kind"]))
    if kind == "must be reported":
        want = "branch" if "branch" in target else "index"
        if want == "branch" and branches == 0:
            problems.append("the leaky branch was not reported: the check sees nothing")
        if want == "index" and indexes == 0:
            problems.append("the secret-indexed load was not reported: the check sees nothing")
        verdict = "leak seen (control)" if not problems else "FAIL"
    elif kind == "branches by design":
        outside = [e for e in errors if not inside(e, "/ml-dsa-")]
        for e in outside:
            problems.append("reported outside the ml-dsa crate: %s at %s" % (e["kind"], where(e)))
        verdict = "branches by design" if not problems else "FAIL"
    else:
        for e in errors:
            # the whole stack, up to our own code: what a suppression would name
            stack = []
            for f in e["frames"]:
                stack.append("%s (%s)" % (f["function"][:90], f["where"].rsplit("/", 2)[-2:] and "/".join(f["where"].rsplit("/", 2)[-2:])))
                if "uol_signer::" in f["function"]:
                    break
            problems.append("%s at %s\n        %s" % (e["kind"], where(e), "\n        ".join(stack)))
        verdict = "nothing reported" if not problems else "FAIL"
    return {
        "target": target,
        "expected": kind,
        "verdict": verdict,
        "branches": branches,
        "indexes": indexes,
        "suppressed": suppressed,
        "suppressions": used,
        "seconds": seconds,
        "problems": problems,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--target", action="append", default=[], help="run only this target (repeatable)")
    parser.add_argument("--no-build", action="store_true", help="use the binary already built")
    parser.add_argument("--json", action="store_true", help="one JSON object per target")
    args = parser.parse_args(argv)
    if shutil.which("valgrind") is None:
        print("ctgrind: valgrind is not installed (apt install valgrind)", file=sys.stderr)
        return 2
    if not args.no_build:
        build()
    if not os.path.exists(BIN):
        print("ctgrind: build first (looking for %s)" % os.path.relpath(BIN, ROOT), file=sys.stderr)
        return 2
    known = targets()
    names = {n for n, _ in known}
    for t in args.target:
        if t not in names:
            print("ctgrind: unknown target %r (known: %s)" % (t, ", ".join(sorted(names))), file=sys.stderr)
            return 2
    chosen = [(n, k) for n, k in known if not args.target or n in args.target]
    failed = 0
    used_anywhere: set[str] = set()
    for name, kind in chosen:
        r = run(name, kind)
        used_anywhere.update(r["suppressions"])
        if r["problems"] and r["verdict"] == "FAIL":
            failed += 1
        if args.json:
            print(json.dumps(r, sort_keys=True))
        else:
            sup = ""
            if r["suppressions"]:
                sup = "; suppressed %d: %s" % (r["suppressed"], ", ".join(sorted(r["suppressions"])))
            print("%-26s %-20s branches %d, indexes %d%s (%.1f s)"
                  % (name, r["verdict"], r["branches"], r["indexes"], sup, r["seconds"]))
            for p in r["problems"]:
                print("    " + p)
    if not args.target:
        with open(SUPP, encoding="utf-8") as handle:
            declared = re.findall(r"^\{\n\s+(\S+)", handle.read(), re.M)
        stale = [d for d in declared if d not in used_anywhere]
        if stale:
            # a suppression that matches nothing hides nothing, but it is no
            # longer read against the code: say so, and fail, so it is removed
            print("ctgrind: suppressions that matched nothing: %s" % ", ".join(stale))
            failed += 1
    print("ctgrind: %s (%d targets, %d failed)" % ("pass" if failed == 0 else "FAIL", len(chosen), failed))
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
