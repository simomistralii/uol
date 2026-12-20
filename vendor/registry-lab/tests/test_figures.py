"""The README's figures, numbers and tables are what tools/figures.py makes from the data today."""

from __future__ import annotations

import re
import sys

from registrylab import load

from .conftest import ROOT

sys.path.insert(0, str(ROOT / "tools"))
import figures


def test_committed_figures_and_readme_are_current() -> None:
    assert figures.main(["--check"]) == 0, "run: python tools/figures.py"


def test_svgs_are_well_formed_and_respect_reduced_motion() -> None:
    import xml.etree.ElementTree as ET

    for name in ("banner", "chains", "provenance"):
        text = (ROOT / "docs" / "assets" / f"{name}.svg").read_text(encoding="utf-8")
        root = ET.fromstring(text)
        assert root.tag.endswith("svg") and root.get("role") == "img" and root.get("aria-label")
        assert "prefers-reduced-motion" in text
        assert "<script" not in text and "http://" not in text.replace("http://www.w3.org/2000/svg", "")


def test_every_chain_appears_in_the_map_and_the_table() -> None:
    reg = load()
    svg = (ROOT / "docs" / "assets" / "chains.svg").read_text(encoding="utf-8")
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    for chain in reg.chains():
        assert f">{chain.key}<" in svg
        assert f"| `{chain.key}` | `{chain.caip2}` |" in readme


def test_readme_numbers_are_the_registry_s() -> None:
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    found = dict(re.findall(r"<!-- n:(\w+) -->(\d+)<!-- /n -->", readme))
    assert {k: str(v) for k, v in figures.stats(load()).items()} == found


def test_render_refuses_a_readme_without_markers() -> None:
    import pytest

    with pytest.raises(SystemExit, match="no chains section"):
        figures.render_readme("# empty\n", load())


def test_readme_quick_start_output_is_real() -> None:
    """The `registry-lab show polygon` block in the README is what the CLI prints."""
    import io

    from registrylab.cli import main

    out = io.StringIO()
    main(["show", "polygon"], out=out)
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    block = readme.split("$ registry-lab show polygon\n", 1)[1].split("```", 1)[0]
    assert block == out.getvalue()
