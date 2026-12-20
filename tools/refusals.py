#!/usr/bin/env python3
"""Write docs/refusals.md from the code: every refusal code, its message, its file.

The point of UOL is what it refuses, so the list of refusals is a first-class
document rather than a by-product. Nothing here is typed by hand: each row is a
literal found in the compiler or the sidecar, so a new code appears the next time
this runs and a removed one disappears.

    python tools/refusals.py            # rewrite docs/refusals.md
    python tools/refusals.py --check    # exit 1 if the document is stale
"""

from __future__ import annotations

import argparse
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SOURCES = ("crates/uol-core/src", "crates/uol-cli/src", "crates/uol-abi/src", "sidecar")
TARGET = os.path.join(ROOT, "docs", "refusals.md")
#: the README quotes the count, and a hand-typed number drifts; this keeps it true
README = os.path.join(ROOT, "README.md")
#: the same count is quoted in the two "essentials" pages, in their own languages
ALSO = (
    (os.path.join(ROOT, "docs", "fr", "index.md"), re.compile(r"les \d+ codes de refus"), "les %d codes de refus"),
    (os.path.join(ROOT, "docs", "ar", "index.md"), re.compile(r"الـ\d+"), "الـ%d"),
)
COUNT = re.compile(r"all \d+ refusal codes")

CODE = re.compile(r"UOL-[A-Z]+-\d{3}")
#: "CODE", "message"  in Rust, and the same pair as arguments in Python
RUST = re.compile(r'"(UOL-[A-Z]+-\d{3})"\s*,\s*\n?\s*(?:&?format!\(\s*)?"([^"]{0,200})"')
PY_RAISE = re.compile(r'"(UOL-[A-Z]+-\d{3})"\s*,\s*\n?\s*(?:&?f)?"([^"]{0,200})"')


def rows() -> list[tuple[str, str, str]]:
    found: dict[str, tuple[str, str]] = {}
    for base in SOURCES:
        for directory, _, names in os.walk(os.path.join(ROOT, base)):
            for name in sorted(names):
                if not name.endswith((".rs", ".py")):
                    continue
                path = os.path.join(directory, name)
                text = open(path, encoding="utf-8").read()
                for pattern in (RUST, PY_RAISE):
                    for code, message in pattern.findall(text):
                        rel = os.path.relpath(path, ROOT)
                        if code not in found or len(message) > len(found[code][1]):
                            found[code] = (rel, message)
                for code in CODE.findall(text):
                    found.setdefault(code, (os.path.relpath(path, ROOT), ""))
    return sorted((code, rel, message) for code, (rel, message) in found.items())


def render(entries: list[tuple[str, str, str]]) -> str:
    groups: dict[str, list[tuple[str, str, str]]] = {}
    for code, rel, message in entries:
        groups.setdefault(code.split("-")[1], []).append((code, rel, message))
    out = [
        "# Refusal codes",
        "",
        "Every way UOL says no, with the message it prints and the file that raises it.",
        "The language's selling point is what it refuses, so this list is generated from the",
        "code (`python tools/refusals.py`) and a test fails if it is stale.",
        "",
        f"{len(entries)} codes in {len(groups)} groups.",
        "",
    ]
    for group in sorted(groups):
        out.append(f"## {group}")
        out.append("")
        out.append("| code | message | raised in |")
        out.append("| --- | --- | --- |")
        for code, rel, message in groups[group]:
            clean = message.replace("|", "\\|").strip() or "_(message assembled at run time)_"
            out.append(f"| `{code}` | {clean} | `{rel}` |")
        out.append("")
    return "\n".join(out)


def readme_with_count(text: str, count: int) -> str:
    return COUNT.sub("all %d refusal codes" % count, text)


def also_with_count(path: str, text: str, count: int) -> str:
    for target, pattern, replacement in ALSO:
        if target == path:
            return pattern.sub(replacement % count, text)
    return text


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="exit 1 if the document is stale")
    args = parser.parse_args(argv)
    entries = rows()
    document = render(entries)
    readme_now = open(README, encoding="utf-8").read()
    readme_want = readme_with_count(readme_now, len(entries))
    others = {path: (open(path, encoding="utf-8").read() if os.path.exists(path) else "")
              for path, _, _ in ALSO}
    if args.check:
        stale = False
        current = open(TARGET, encoding="utf-8").read() if os.path.exists(TARGET) else ""
        if current != document:
            print("docs/refusals.md is stale; run python tools/refusals.py", file=sys.stderr)
            stale = True
        if readme_now != readme_want:
            print("README.md quotes a refusal count that is not the index's; run python tools/refusals.py",
                  file=sys.stderr)
            stale = True
        for path, text in others.items():
            if text != also_with_count(path, text, len(entries)):
                print("%s quotes a refusal count that is not the index's" % os.path.relpath(path, ROOT),
                      file=sys.stderr)
                stale = True
        if stale:
            return 1
        print("docs/refusals.md is current, and the README count matches it")
        return 0
    with open(TARGET, "w", encoding="utf-8") as handle:
        handle.write(document)
    if readme_now != readme_want:
        with open(README, "w", encoding="utf-8") as handle:
            handle.write(readme_want)
    for path, text in others.items():
        want = also_with_count(path, text, len(entries))
        if want != text:
            with open(path, "w", encoding="utf-8") as handle:
                handle.write(want)
    print(f"wrote {TARGET} ({len(entries)} codes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
