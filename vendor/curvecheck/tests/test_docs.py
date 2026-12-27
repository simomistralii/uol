"""The docs must name every source the code cites, and every command that exists."""

from __future__ import annotations

from pathlib import Path

from curvecheck.sources import SOURCES

ROOT = Path(__file__).resolve().parent.parent


def _text(relative: str) -> str:
    return (ROOT / relative).read_text(encoding="utf-8")


def test_every_source_appears_in_the_sources_doc() -> None:
    text = _text("docs/sources.md")
    missing = [key for key in SOURCES if key not in text]
    assert not missing, missing


def test_the_claim_page_names_the_post_and_the_reply() -> None:
    text = _text("docs/p521-claim.md")
    assert "MORFMOD" in text
    assert "benthecarman" in text
    assert "opposite" in text.lower()


def test_the_standards_page_covers_every_erratum() -> None:
    from curvecheck import standards

    text = _text("docs/standards-errata.md")
    for erratum in standards.verify_all():
        assert erratum.id in text, erratum.id


def test_readme_states_the_limits() -> None:
    text = _text("README.md")
    assert "cannot break" in text.lower() or "nothing here breaks" in text.lower()
    assert "reproduce" in text.lower()
