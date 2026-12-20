#!/usr/bin/env python3
"""Run the benchmarks and print a table.

    python3 benchmarks/run.py [--runs N]

Each benchmark is written three times: in UOL, compiled to C and to JavaScript,
and by hand in C and JavaScript. This script builds all of them, checks that they
print the same answer, times them, and prints a table with the ratio between UOL's
compiled output and the hand-written version of the same thing.

It measures the whole process, including start-up, because that is what a user
feels when they run a program. `--runs` sets how many times each binary runs; the
reported time is the median, so one scheduling hiccup does not decide the answer.
"""

from __future__ import annotations

import argparse
import os
import platform
import shutil
import statistics
import subprocess
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BENCH = os.path.join(ROOT, "benchmarks")
UOL = os.path.join(ROOT, "target", "release", "uol")
BUILD = os.path.join(BENCH, "build")
BENCHMARKS = ("collatz", "primes", "sqrt")
CC_FLAGS = ["-O2", "-std=c11"]


def run(command, **kwargs):
    return subprocess.run(command, capture_output=True, text=True, **kwargs)


def build(compiler, node):
    os.makedirs(BUILD, exist_ok=True)
    built = {}
    for name in BENCHMARKS:
        source = os.path.join(BENCH, name + ".uol")
        uol_c = os.path.join(BUILD, name + "-uol.c")
        result = run([UOL, "build", source, "--target", "c", "--out", uol_c], cwd=ROOT)
        if result.returncode != 0:
            sys.exit("uol build --target c failed for %s:\n%s" % (name, result.stderr))
        uol_bin = os.path.join(BUILD, name + "-uol")
        result = run([compiler] + CC_FLAGS + ["-o", uol_bin, uol_c])
        if result.returncode != 0:
            sys.exit("cc failed for %s:\n%s" % (name, result.stderr))

        hand_bin = os.path.join(BUILD, name + "-hand")
        result = run([compiler] + CC_FLAGS + ["-o", hand_bin, os.path.join(BENCH, name + ".c")])
        if result.returncode != 0:
            sys.exit("cc failed for hand-written %s:\n%s" % (name, result.stderr))

        uol_js = os.path.join(BUILD, name + "-uol.mjs")
        result = run([UOL, "build", source, "--target", "js", "--out", uol_js], cwd=ROOT)
        if result.returncode != 0:
            sys.exit("uol build --target js failed for %s:\n%s" % (name, result.stderr))

        built[name] = {
            "uol-c": [uol_bin],
            "hand-c": [hand_bin],
            "uol-js": [node, uol_js],
            "hand-js": [node, os.path.join(BENCH, name + ".js")],
        }
    return built


def time_it(command, runs):
    times = []
    answer = None
    for _ in range(runs):
        start = time.perf_counter()
        result = run(command)
        elapsed = time.perf_counter() - start
        if result.returncode != 0:
            sys.exit("%s failed:\n%s" % (" ".join(command), result.stderr))
        times.append(elapsed)
        answer = result.stdout.strip()
    return statistics.median(times), answer


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runs", type=int, default=5, help="runs per binary (median is reported)")
    args = parser.parse_args()

    compiler = shutil.which("cc") or shutil.which("gcc")
    node = shutil.which("node")
    if not compiler or not node:
        sys.exit("this needs a C compiler and node on PATH")
    if not os.path.exists(UOL):
        sys.exit("build the release binary first: cargo build --release")

    built = build(compiler, node)
    print("machine: %s %s, python %s" % (platform.platform(), platform.machine(), platform.python_version()))
    print("compiler: %s %s" % (os.path.basename(compiler), " ".join(CC_FLAGS)))
    print("runs: %d, median reported, whole process including start-up\n" % args.runs)
    header = "%-9s %-8s %10s %10s %8s" % ("benchmark", "target", "uol (s)", "hand (s)", "ratio")
    print(header)
    print("-" * len(header))

    worst = 0.0
    for name in BENCHMARKS:
        answers = {}
        for target in ("c", "js"):
            uol_time, uol_answer = time_it(built[name]["uol-" + target], args.runs)
            hand_time, hand_answer = time_it(built[name]["hand-" + target], args.runs)
            answers[target] = (uol_answer, hand_answer)
            if uol_answer != hand_answer:
                sys.exit("%s/%s: answers differ: uol %r hand %r" % (name, target, uol_answer, hand_answer))
            ratio = uol_time / hand_time if hand_time else float("inf")
            worst = max(worst, ratio)
            print("%-9s %-8s %10.3f %10.3f %7.2fx" % (name, target, uol_time, hand_time, ratio))
        print("%-9s answers agree: %s" % (name, answers["c"][0]))
    print("\nworst ratio: %.2fx (the spec's claim is 2x)" % worst)
    return 0


if __name__ == "__main__":
    sys.exit(main())
