"""The README's figures are drawn from the code, and must not drift from it."""

from __future__ import annotations

import importlib.util
import xml.dom.minidom
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def _figures_module():  # type: ignore[no-untyped-def]
    spec = importlib.util.spec_from_file_location("figures", ROOT / "tools" / "figures.py")
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_committed_figures_match_the_code() -> None:
    figures = _figures_module()
    stale = [
        name
        for name, draw in figures.FIGURES.items()
        if (figures.ASSETS / name).read_text(encoding="utf-8") != draw()
    ]
    assert not stale, f"run python tools/figures.py: stale {stale}"


def test_figures_are_well_formed_svg_with_a_title_and_reduced_motion() -> None:
    figures = _figures_module()
    for name in figures.FIGURES:
        text = (figures.ASSETS / name).read_text(encoding="utf-8")
        document = xml.dom.minidom.parseString(text)
        root = document.documentElement
        assert root.tagName == "svg" and root.getAttribute("role") == "img", name
        assert root.getAttribute("aria-label"), name
        assert document.getElementsByTagName("title"), name
        assert "prefers-reduced-motion" in text, name
        assert "<script" not in text.lower(), name  # GitHub strips scripts; keep figures static-safe


def test_every_figure_is_shown_in_the_readme() -> None:
    figures = _figures_module()
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    for name in figures.FIGURES:
        assert f"docs/assets/{name}" in readme, name


def test_the_check_mode_reports_up_to_date(capsys) -> None:  # type: ignore[no-untyped-def]
    figures = _figures_module()
    assert figures.main(["--check"]) == 0
    assert "up to date" in capsys.readouterr().out
