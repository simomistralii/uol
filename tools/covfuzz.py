#!/usr/bin/env python3
"""Coverage-guided fuzzing of UOL's Rust readers of untrusted input.

    python3 tools/covfuzz.py --seconds 60            # build, replay, fuzz every target 60 s
    python3 tools/covfuzz.py --targets parse,lsp     # some of them
    python3 tools/covfuzz.py --compare --seconds 120 # each target guided, then blind, same seed and time
    python3 tools/covfuzz.py --replay                # only re-run fuzz/crashes/ (each must pass now)
    python3 tools/covfuzz.py --build                 # only build
    python3 tools/covfuzz.py --list

It builds crates/uol-covfuzz into target/covfuzz with LLVM's SanitizerCoverage,
on stable rustc and with no fuzzing library: this script is also the rustc
wrapper of that build (RUSTC_WRAPPER), and it adds the instrumentation flags to
UOL's own crates only (uol-core, uol-signer, uol-abi and the targets' library).
The dependencies and the fuzzing loop itself are compiled as usual, so the
coverage the loop reads is the targets'. target/release and target/debug are
never touched: the shipped binaries are not instrumented.

The exit status is non-zero when a run finds something not listed in
fuzz/crashes/known.json, or when an input saved in fuzz/crashes/ fails again.
How it works, what it found and what it cannot do: docs/deviations.md section
131 and docs/fuzz.md.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import json
import os
import shutil
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TARGET_DIR = os.path.join(ROOT, "target", "covfuzz")
BINARY = os.path.join(TARGET_DIR, "release", "uol-covfuzz")
CRASHES = os.path.join(ROOT, "fuzz", "crashes")
KNOWN = os.path.join(CRASHES, "known.json")

#: the crates whose code is instrumented: UOL's own readers, and the targets
INSTRUMENTED = {"uol_core", "uol_signer", "uol_abi", "uol_covfuzz"}

#: SanitizerCoverage through LLVM's own pass, which stable rustc accepts:
#: an 8-bit counter on every edge, and a callback on every integer comparison
SANCOV = [
    "-C", "passes=sancov-module",
    "-C", "llvm-args=-sanitizer-coverage-level=3",
    "-C", "llvm-args=-sanitizer-coverage-inline-8bit-counters",
    "-C", "llvm-args=-sanitizer-coverage-trace-compares",
]
#: an overflow or a debug assertion in UOL's code is a finding too, as it is
#: in target/debug/uol; a release build would wrap silently
CHECKS = ["-C", "overflow-checks=on", "-C", "debug-assertions=on"]

WRAP_ENV = "UOL_COVFUZZ_WRAP"


def instrument(args: list[str]) -> list[str]:
    """rustc's arguments with the flags added when the crate is one of ours.

    The fuzzing loop is the binary of the uol-covfuzz package: it is left
    alone, so that its own branches are not counted as coverage."""
    name = None
    types = []
    for i, a in enumerate(args[:-1]):
        if a == "--crate-name":
            name = args[i + 1]
        elif a == "--crate-type":
            types.append(args[i + 1])
    if name not in INSTRUMENTED:
        return list(args)
    if name == "uol_covfuzz" and "bin" in types:
        return list(args)
    return list(args) + SANCOV + CHECKS


def env_for_build() -> dict:
    env = dict(os.environ)
    env["CARGO_TARGET_DIR"] = TARGET_DIR
    env["RUSTC_WRAPPER"] = os.path.abspath(__file__)
    env[WRAP_ENV] = "1"
    # the build adds its own flags; any from outside would change every crate
    env.pop("RUSTFLAGS", None)
    env.pop("CARGO_ENCODED_RUSTFLAGS", None)
    return env


def build(quiet: bool = False) -> bool:
    if not os.access(os.path.abspath(__file__), os.X_OK):
        print("covfuzz: %s must be executable: cargo runs it as the rustc wrapper" % __file__, file=sys.stderr)
        return False
    cmd = ["cargo", "build", "--release", "--locked", "-p", "uol-covfuzz"]
    if quiet:
        cmd.append("-q")
    try:
        r = subprocess.run(cmd, cwd=ROOT, env=env_for_build())
    except OSError as e:  # no cargo on this machine
        print("covfuzz: %s" % e, file=sys.stderr)
        return False
    return r.returncode == 0 and os.path.exists(BINARY)


def targets() -> list[str]:
    out = subprocess.run([BINARY, "--list"], capture_output=True, text=True, check=True).stdout
    return [line.split()[0] for line in out.splitlines() if line.strip()]


def run(target: str, seconds: int, seed: int, blind: bool, crashes: str, quiet: bool, keep: bool,
        empty_seed: bool = False) -> tuple[int, dict]:
    mode = ("blind" if blind else "guided") + ("-empty" if empty_seed else "")
    corpus = os.path.join(TARGET_DIR, "corpus", "%s-%s" % (target, mode))
    if not keep:
        shutil.rmtree(corpus, ignore_errors=True)
    stats = os.path.join(TARGET_DIR, "stats", "%s-%s.json" % (target, mode))
    cmd = [BINARY, "--target", target, "--seconds", str(seconds), "--seed", str(seed), "--root", ROOT,
           "--corpus", corpus, "--crashes", crashes, "--known", KNOWN, "--stats", stats]
    if blind:
        cmd.append("--blind")
    if empty_seed:
        cmd.append("--empty-seed")
    if quiet:
        cmd.append("--quiet")
    r = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True)
    if not quiet and r.stderr:
        sys.stderr.write(r.stderr)
    sys.stdout.write(r.stdout)
    try:
        with open(stats, encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, ValueError):
        data = {"target": target, "mode": mode, "error": (r.stderr or r.stdout)[-400:]}
    return r.returncode, data


def replay(names: list[str], crashes: str) -> int:
    """Every input saved under fuzz/crashes/<target>/ must run cleanly now."""
    failed = 0
    for name in names:
        d = os.path.join(crashes, name)
        if not os.path.isdir(d):
            continue
        files = sorted(os.path.join(d, f) for f in os.listdir(d) if not f.endswith(".txt"))
        if not files:
            continue
        r = subprocess.run([BINARY, "--target", name, "--known", KNOWN, "--replay"] + files,
                           cwd=ROOT, capture_output=True, text=True)
        sys.stdout.write(r.stdout)
        if r.returncode != 0:
            failed += 1
    return failed


def main() -> int:
    if os.environ.get(WRAP_ENV) == "1" and len(sys.argv) > 1 and not sys.argv[1].startswith("-"):
        # cargo runs: RUSTC_WRAPPER <rustc> <args...>
        args = instrument(sys.argv[2:])
        os.execvp(sys.argv[1], [sys.argv[1]] + args)

    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--seconds", type=int, default=30, help="per target and mode")
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--targets", default="", help="comma-separated; all of them by default")
    ap.add_argument("--jobs", type=int, default=max(1, (os.cpu_count() or 2) - 1))
    ap.add_argument("--compare", action="store_true", help="run each target guided and blind")
    ap.add_argument("--blind", action="store_true", help="only the blind baseline")
    ap.add_argument("--build", action="store_true", help="only build")
    ap.add_argument("--replay", action="store_true", help="only replay fuzz/crashes/")
    ap.add_argument("--list", action="store_true")
    ap.add_argument("--no-build", action="store_true", help="use the binary already built")
    ap.add_argument("--keep-corpus", action="store_true", help="start from what the last run kept")
    ap.add_argument("--empty-seed", action="store_true",
                    help="start from one empty input and the grammar's tokens, not the repository's samples")
    ap.add_argument("--crashes", default=CRASHES, help="where new findings are written (default fuzz/crashes)")
    ap.add_argument("--json", help="write every run's statistics here")
    ap.add_argument("--quiet", action="store_true")
    a = ap.parse_args()

    if not a.no_build and not build(quiet=a.quiet):
        print("covfuzz: the instrumented build failed", file=sys.stderr)
        return 2
    if a.build:
        return 0
    names = targets()
    if a.list:
        print("\n".join(names))
        return 0
    if a.targets:
        wanted = [t.strip() for t in a.targets.split(",") if t.strip()]
        unknown = [t for t in wanted if t not in names]
        if unknown:
            print("covfuzz: unknown target(s): %s (known: %s)" % (", ".join(unknown), ", ".join(names)), file=sys.stderr)
            return 2
        names = wanted

    failed_replays = replay(names, CRASHES)
    if a.replay:
        return 1 if failed_replays else 0

    modes = [False, True] if a.compare else [a.blind]
    jobs = [(n, m) for n in names for m in modes]
    results = []
    worst = 0
    with concurrent.futures.ThreadPoolExecutor(max_workers=a.jobs) as pool:
        futs = [pool.submit(run, n, a.seconds, a.seed, m, a.crashes, a.quiet, a.keep_corpus, a.empty_seed) for n, m in jobs]
        for f in futs:
            code, data = f.result()
            results.append(data)
            worst = max(worst, code)

    print()
    print("%-12s %-12s %10s %9s %9s %8s %6s %s" % ("target", "mode", "execs", "seeds", "edges", "corpus", "found", "of counters"))
    for d in results:
        if "error" in d:
            print("%-12s %-12s failed: %s" % (d["target"], d["mode"], d["error"]))
            continue
        print("%-12s %-12s %10d %9d %9d %8d %6d %d" % (d["target"], d["mode"], d["execs"], d["seed_edges"], d["edges"],
                                                       d["corpus"], len(d["findings"]), d["counters"]))
    if a.compare:
        print()
        # what matters is what each mode reached beyond the seeds
        by = {(d["target"], d["mode"].split("-")[0]): d for d in results if "error" not in d}
        for n in names:
            g, b = by.get((n, "guided")), by.get((n, "blind"))
            if g and b:
                gn, bn = g["edges"] - g["seed_edges"], b["edges"] - b["seed_edges"]
                print("%-12s seeds %5d edges; beyond them guided %+5d, blind %+5d%s" % (
                    n, g["seed_edges"], gn, bn, "" if bn <= 0 else " (%.1fx)" % (gn / bn)))
    if a.json:
        with open(a.json, "w", encoding="utf-8") as fh:
            json.dump(results, fh, indent=1)
    if failed_replays:
        print("covfuzz: %d target(s) fail an input saved in fuzz/crashes/" % failed_replays, file=sys.stderr)
        return 1
    return 1 if worst else 0


if __name__ == "__main__":
    sys.exit(main())
