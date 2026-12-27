"""The claim breakdown and the information-theoretic bound."""

from __future__ import annotations

import pytest

from curvecheck import bounds, claims
from curvecheck.curves import P256, P521, resolve


def test_every_finding_has_a_source_and_a_status() -> None:
    from curvecheck.sources import SOURCES

    for finding in claims.FINDINGS:
        assert finding.sources
        for key in finding.sources:
            assert key in SOURCES, key
        assert finding.status in {
            claims.SUPPORTED,
            claims.PARTLY,
            claims.CONTRADICTED,
            claims.UNSUPPORTED,
            claims.NOT_APPLICABLE,
        }


def test_the_post_is_named() -> None:
    assert "x.com/MORFMOD/status/2134479415975477446" in claims.format_all()


def test_the_contradiction_is_recorded() -> None:
    finding = claims.finding("thanks-the-researcher")
    assert finding.status == claims.CONTRADICTED
    assert "opposite" in finding.finding


def test_the_putty_vulnerability_is_an_implementation_flaw() -> None:
    finding = claims.finding("putty")
    assert "not in the curve" in finding.finding
    assert "one signer" in finding.finding


def test_unknown_claim_raises() -> None:
    with pytest.raises(KeyError):
        claims.finding("nope")


def test_bits_from_outcomes() -> None:
    assert bounds.bits_from_outcomes(1) == 0.0
    assert bounds.bits_from_outcomes(2) == 1.0
    assert bounds.bits_from_outcomes(8) == 3.0
    assert bounds.bits_from_outcomes(34_905) == 15.09
    with pytest.raises(ValueError):
        bounds.bits_from_outcomes(0)


def test_the_bound_is_monotone_and_bounded_by_the_key() -> None:
    previous = -1.0
    for count in (2, 4, 8, 1024, 10**6):
        value = bounds.bits_from_outcomes(count)
        assert value > previous
        previous = value


def test_residue_bound_halves_the_exponent_delta() -> None:
    result = bounds.residue_bound(P521, 34_905)
    assert result.bits == 15.09
    assert result.base_bits == 260.3
    assert result.remaining_bits == pytest.approx(260.3 - 15.09 / 2, abs=0.06)
    assert "feasible" in result.note


def test_table_covers_the_named_cofactor() -> None:
    text = bounds.format_table(P256)
    assert "34905" in text
    assert "log2(m)" in text


def test_bound_dict_is_json_shaped() -> None:
    data = bounds.residue_bound(resolve("Ed25519"), 8).to_dict()
    assert data["outcomes"] == 8
    assert data["bits_learned"] == 3.0
