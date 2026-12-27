"""What the README says must be what the code does.

The table is the report's own Markdown table, the console blocks are real output,
the command list is the CLI's command list, and the counts are counted.
"""

from __future__ import annotations

import contextlib
import io
import json
import os
import re
import shlex
import urllib.request
from pathlib import Path

from curvecheck import __version__, report, selftest
from curvecheck.cli import build_parser, main

ROOT = Path(__file__).resolve().parents[1]
README = (ROOT / "README.md").read_text(encoding="utf-8")


def _run(argv: list[str]) -> tuple[int, str]:
    buffer = io.StringIO()
    with contextlib.redirect_stdout(buffer):
        code = main(argv)
    return code, buffer.getvalue()


def _console_blocks() -> list[tuple[list[str], str]]:
    """Each ```console block: the command after `$ curvecheck`, and what follows it."""
    blocks = []
    for body in re.findall(r"```console\n(.*?)```", README, flags=re.S):
        first, _, rest = body.partition("\n")
        assert first.startswith("$ curvecheck "), first
        blocks.append((shlex.split(first.removeprefix("$ curvecheck ")), rest))
    return blocks


def _markdown_table() -> str:
    """The report's summary table as Markdown, failures in bold, as the README shows it."""
    built = report.build()
    rows = [line.split() for line in built.summary_table().splitlines()]
    header, body = rows[0], rows[2:]
    lines = ["| " + " | ".join(header) + " |", "| " + " | ".join("---" for _ in header) + " |"]
    for row in body:
        cells = [row[0], *(f"**{cell}**" if cell == "FAIL" else cell for cell in row[1:])]
        lines.append("| " + " | ".join(cells) + " |")
    return "\n".join(lines)


def test_the_summary_table_is_the_reports_own() -> None:
    match = re.search(
        r"<!-- generated from the report's summary table[^>]*-->\n(.*?)\n<!-- end generated -->", README, re.S
    )
    assert match, "the generated table markers are missing"
    assert match.group(1) == _markdown_table()


def test_console_blocks_are_real_output() -> None:
    blocks = _console_blocks()
    assert len(blocks) >= 2
    for argv, expected in blocks:
        code, out = _run(argv)
        assert code == 0, argv
        assert out == expected, argv


def test_every_listed_command_exists_and_runs() -> None:
    listed = re.findall(r"^curvecheck ([a-z]+)(.*?)\s+#", README, flags=re.M)
    assert listed
    commands = {name for name, _ in listed}
    parser = build_parser()
    subparsers = next(action for action in parser._actions if action.dest == "command")
    assert commands == set(subparsers.choices), "README lists a different set of commands from the CLI"
    for name, rest in listed:
        code, out = _run([name, *shlex.split(rest)])
        assert code == 0 and out.strip(), name


def test_the_selftest_count_is_counted() -> None:
    count = len(selftest.run())
    assert f"checks {count} published answers" in README
    assert f"selftest-{count}%20published%20answers" in README


def test_the_dependency_claim_holds() -> None:
    lines = sum(
        len((ROOT / "src" / "curvecheck" / name).read_text(encoding="utf-8").splitlines())
        for name in ("field.py", "points.py")
    )
    assert lines < 400
    assert "two modules of under 400 lines" in README
    pyproject = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    assert "dependencies = []" in pyproject


def test_the_install_line_matches_how_the_package_is_published() -> None:
    """The README may promise a PyPI install only while the package really is on PyPI.

    The earlier version of this test hardcoded "not on PyPI" and went stale the day
    curvecheck was published. What has to hold is the link between the two: a
    `pip install` line needs a release workflow that uploads to PyPI, and the name it
    installs has to be the name pyproject declares. Set CURVECHECK_CHECK_PYPI=1 to
    ask the index itself; the rest holds offline.
    """
    pyproject = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    name = re.search(r'^name = "([^"]+)"', pyproject, re.M)
    assert name is not None
    promises_pypi = re.search(rf"^pip install {re.escape(name.group(1))}$", README, re.M) is not None
    from_git = 'pip install "git+https://github.com/simomistralii/curvecheck"' in README
    assert promises_pypi != from_git, "the README shows one install line: PyPI or git, not both"
    if not promises_pypi:
        return
    workflow = ROOT / ".github" / "workflows" / "release.yml"
    assert workflow.exists(), "a PyPI install line needs a release workflow that uploads to PyPI"
    assert "twine upload" in workflow.read_text(encoding="utf-8")
    if os.environ.get("CURVECHECK_CHECK_PYPI") == "1":
        with urllib.request.urlopen(f"https://pypi.org/pypi/{name.group(1)}/json", timeout=10) as response:
            releases = json.load(response)["releases"]
        assert __version__ in releases, f"{name.group(1)} {__version__} is not on the index"


def test_relative_links_resolve() -> None:
    for target in re.findall(r"\]\(((?:docs|CONTRIBUTING|LICENSE)[^)#]*)\)", README):
        assert (ROOT / target).exists(), target
    for target in re.findall(r'src="(docs/[^"]+)"', README):
        assert (ROOT / target).exists(), target
