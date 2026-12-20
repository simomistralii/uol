"""The figures and numbers on the front page come from the code, and stay that way."""

from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
README = (ROOT / "README.md").read_text(encoding="utf-8")


def _run(*argv: str, cwd: Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run([sys.executable, *argv], cwd=cwd, capture_output=True, text=True, check=False, timeout=900)


def test_committed_figures_and_readme_blocks_match_the_code(tmp_path: Path) -> None:
    result = _run(str(ROOT / "tools" / "figures.py"), "--check", cwd=tmp_path)
    assert result.returncode == 0, result.stderr


def test_readme_images_exist() -> None:
    names = set(re.findall(r"docs/assets/([\w-]+\.svg)", README))
    assert names == {"banner.svg", "lies.svg", "reorg.svg", "history.svg", "families.svg"}
    for name in names:
        svg = (ROOT / "docs" / "assets" / name).read_text(encoding="utf-8")
        assert svg.startswith("<svg") and "prefers-reduced-motion" in svg, name


def test_the_test_count_in_the_readme_is_the_real_one() -> None:
    claimed = {int(n.replace(",", "")) for n in re.findall(r"\b([\d,]+) tests\b", README)}
    assert claimed, "the README should say how many tests there are"
    result = _run("-m", "pytest", "--collect-only", "-q", "-o", "addopts=", str(ROOT / "tests"), cwd=ROOT)
    match = re.search(r"(\d+) tests? collected", result.stdout)
    assert match, result.stdout[-500:]
    assert claimed == {int(match.group(1))}, f"README says {claimed}, pytest collects {match.group(1)}"


def test_the_readme_python_example_names_only_real_methods() -> None:
    from indexerlab import Store

    names = set(re.findall(r"store\.(\w+)\(", README))
    assert names
    for name in names:
        assert hasattr(Store, name), name


def test_the_readme_config_table_lists_every_setting() -> None:
    from dataclasses import fields

    from indexerlab.indexer import Settings

    for f in fields(Settings):
        assert f"| `{f.name}` |" in README, f.name


def test_the_api_routes_in_the_readme_exist() -> None:
    source = (ROOT / "src" / "indexerlab" / "server.py").read_text(encoding="utf-8")
    for route in re.findall(r"`/v1/([a-z]+)", README):
        assert f'"{route}"' in source, route
