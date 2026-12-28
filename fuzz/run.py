#!/usr/bin/env python3
"""Differential sweep: the same program through the interpreter, C, JavaScript, Rust and Java.

Every case is generated from a seed, so a failure reproduces exactly. A divergence
is one of:

  * a target that refuses to build a program and names no code;
  * a target whose exit status differs from the interpreter's;
  * a target whose output differs from the interpreter's;
  * a target that fails with a different code than the interpreter;
  * the Java target writing other bytes to stderr than the interpreter does.

The Java target needs a JDK (javac and java); without one it is left out of the
run, which says so, and the report lists the targets that ran.

When a case diverges it is shrunk by removing one line at a time for as long as the
divergence survives, and the smallest version is written to fuzz/cases/ so it
becomes a permanent regression case. Findings already understood go in
fuzz/known.json with a reason; anything not listed there fails the run.

    python3 fuzz/run.py --cases 60                # what every push runs
    python3 fuzz/run.py --cases 2000 --seed 1     # what the schedule runs
"""

from __future__ import annotations

import argparse
import json
import os
import random
import re
import shutil
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import generate  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FUZZ = os.path.join(ROOT, "fuzz")
CASES = os.path.join(FUZZ, "cases")
KNOWN = os.path.join(FUZZ, "known.json")
REPORT = os.path.join(FUZZ, "report.json")
BIN = os.environ.get("UOL_BIN") or os.path.join(ROOT, "target", "debug", "uol")
CODE = re.compile(r"UOL-[A-Z]+-\d{3}")
#: every compiled target the sweep runs against the interpreter
TARGETS = ("c", "js", "rust", "java")
#: the JVM writes a "Picked up ..." line to stderr when one of these is set
JAVA_OPTION_VARIABLES = ("JAVA_TOOL_OPTIONS", "_JAVA_OPTIONS", "JDK_JAVA_OPTIONS")


def run(command, **kwargs):
    return subprocess.run(command, capture_output=True, text=True, timeout=180, **kwargs)


class Harness:
    def __init__(self, compiler: str, node: str, rustc: str | None = None,
                 javac: str | None = None, java: str | None = None):
        self.compiler = compiler
        self.node = node
        self.rustc = rustc
        self.javac = javac
        self.java = java
        self.java_env = {k: v for k, v in os.environ.items() if k not in JAVA_OPTION_VARIABLES}
        self.dir = tempfile.mkdtemp()

    def interpreter(self, source: str):
        return run([BIN, "run", source], cwd=ROOT)

    def target(self, source: str, target: str):
        out = os.path.join(self.dir, "case.%s" % {"js": "mjs", "rust": "rs", "java": "java"}.get(target, "c"))
        built = run([BIN, "build", source, "--target", target, "--out", out], cwd=ROOT)
        if built.returncode != 0:
            codes = CODE.findall(built.stderr)
            return ("refused", codes, None, None, None)
        if target == "js":
            ran = run([self.node, out])
        elif target == "rust":
            # the generated file is meant to build without a warning, so one
            # is a divergence too
            binary = os.path.join(self.dir, "case-rs")
            compiled = run([self.rustc, "--edition", "2021", "-O", "-o", binary, out])
            if compiled.returncode != 0 or compiled.stderr.strip():
                return ("cc", [], None, compiled.stderr or "rustc failed", None)
            ran = run([binary])
        elif target == "java":
            # javac with every lint on: a warning is a divergence too
            classes = os.path.join(self.dir, "case-classes")
            compiled = run([self.javac, "-Xlint:all", "-d", classes, out], env=self.java_env)
            if compiled.returncode != 0 or compiled.stderr.strip():
                return ("cc", [], None, compiled.stderr or "javac failed", None)
            ran = run([self.java, "-cp", classes, "UolProgram"], env=self.java_env)
            return ("ran", CODE.findall(ran.stderr), ran.returncode, ran.stdout, ran.stderr)
        else:
            binary = os.path.join(self.dir, "case")
            compiled = run([self.compiler, "-std=c11", "-Wall", "-Wextra", "-Werror", "-O2",
                            "-o", binary, out])
            if compiled.returncode != 0:
                return ("cc", [], None, compiled.stderr, None)
            ran = run([binary])
        return ("ran", CODE.findall(ran.stderr), ran.returncode, ran.stdout, None)

    def divergence(self, text: str, target: str):
        """None when the target agrees with the interpreter, else a description."""
        source = os.path.join(self.dir, "case.uol")
        with open(source, "w", encoding="utf-8") as handle:
            handle.write(text)
        interpreted = self.interpreter(source)
        kind, codes, status, output, stderr = self.target(source, target)
        if kind == "cc":
            first = (output.strip().splitlines() or ["(no output)"])[0]
            language = {"rust": "Rust", "java": "Java"}.get(target, "C")
            return "the generated %s does not compile cleanly: %s" % (language, first)
        if kind == "refused":
            if not codes:
                return "refused at build with no code"
            return None
        if status != interpreted.returncode:
            return "exit %d, interpreter %d" % (status, interpreted.returncode)
        if output != interpreted.stdout:
            return "output %r, interpreter %r" % (output[:120], interpreted.stdout[:120])
        want = CODE.findall(interpreted.stderr)
        if want and codes and want[0] != codes[0]:
            return "code %s, interpreter %s" % (codes[0], want[0])
        if stderr is not None and stderr != interpreted.stderr:
            return "stderr %r, interpreter %r" % (stderr[:120], interpreted.stderr[:120])
        return None


def shrink(harness: Harness, text: str, target: str) -> str:
    """Remove one line at a time for as long as the divergence survives."""
    lines = text.splitlines()
    changed = True
    while changed:
        changed = False
        for index in range(1, len(lines)):  # never remove `mode audit`
            candidate = "\n".join(lines[:index] + lines[index + 1:]) + "\n"
            if harness.divergence(candidate, target):
                lines = candidate.splitlines()
                changed = True
                break
    return "\n".join(lines) + "\n"


def known() -> list[dict]:
    if not os.path.exists(KNOWN):
        return []
    return json.load(open(KNOWN, encoding="utf-8"))


def signature(target: str, text: str) -> str:
    import hashlib
    return "%s:%s" % (target, hashlib.sha256(text.encode()).hexdigest()[:16])


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cases", type=int, default=60)
    parser.add_argument("--seed", type=int, default=0)
    parser.add_argument("--quiet", action="store_true")
    args = parser.parse_args(argv)

    compiler = shutil.which("cc") or shutil.which("gcc")
    node = shutil.which("node")
    rustc = shutil.which("rustc")
    javac = shutil.which("javac")
    java = shutil.which("java")
    if not compiler or not node or not rustc:
        sys.exit("this needs a C compiler, node and rustc on PATH")
    if not os.path.exists(BIN):
        sys.exit("build first: cargo build")
    targets = TARGETS
    if not javac or not java:
        targets = tuple(t for t in TARGETS if t != "java")
        print("no JDK (javac and java) on PATH: the java target is skipped in this run", file=sys.stderr)

    harness = Harness(compiler, node, rustc, javac, java)
    accepted = {entry["signature"] for entry in known()}
    findings = []
    for case in range(args.cases):
        rng = random.Random((args.seed << 20) + case)
        text = generate.program(rng)
        for target in targets:
            reason = harness.divergence(text, target)
            if reason is None:
                continue
            small = shrink(harness, text, target)
            findings.append({
                "seed": args.seed,
                "case": case,
                "target": target,
                "reason": reason,
                "signature": signature(target, small),
                "program": small,
                "known": signature(target, small) in accepted,
            })
            if not args.quiet:
                print("divergence: seed %d case %d target %s: %s" % (args.seed, case, target, reason))
                print(small)
    new = [finding for finding in findings if not finding["known"]]
    os.makedirs(CASES, exist_ok=True)
    for finding in new:
        path = os.path.join(CASES, "%s-%s.uol" % (finding["target"], finding["signature"].split(":")[1]))
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(finding["program"])
    report = {
        "tool": "fuzz/run.py",
        "seed": args.seed,
        "cases": args.cases,
        "targets": list(targets),
        "divergences": findings,
        "new": len(new),
        "known": len(findings) - len(new),
    }
    with open(REPORT, "w", encoding="utf-8") as handle:
        json.dump(report, handle, indent=1, sort_keys=True)
        handle.write("\n")
    if not args.quiet:
        print("%d cases, %d divergences, %d new" % (args.cases, len(findings), len(new)))
    return 1 if new else 0


if __name__ == "__main__":
    raise SystemExit(main())
