"""The criteria, and the verdict table they produce."""

from __future__ import annotations

from curvecheck import criteria
from curvecheck.curves import CURVE25519, ED25519, P256, P384, P521, SECP256K1


def _statuses(curve) -> dict[str, str]:
    return {check.key: check.status for check in criteria.run(curve)}


def test_the_expected_verdict_table() -> None:
    assert _statuses(P256) == {
        "field": "pass",
        "equation": "pass",
        "base": "pass",
        "rho": "pass",
        "transfer": "pass",
        "disc": "pass",
        "rigid": "fail",
        "ladder": "fail",
        "twist": "pass",
        "complete": "fail",
        "ind": "fail",
        "anomalous": "pass",
        "supersingular": "pass",
    }
    assert _statuses(P384)["rigid"] == "fail"
    p521 = _statuses(P521)
    assert p521["disc"] == "partial"
    assert p521["rigid"] == "fail"
    assert p521["twist"] == "pass"
    secp = _statuses(SECP256K1)
    assert secp["disc"] == "fail"
    assert secp["rigid"] == "pass"
    for curve in (CURVE25519, ED25519):
        assert set(_statuses(curve).values()) == {"pass"}, curve.name


def test_every_check_names_its_sources_and_its_method() -> None:
    for curve in (P256, P384, P521, SECP256K1, CURVE25519, ED25519):
        for check in criteria.run(curve):
            assert check.sources, (curve.name, check.key)
            assert check.how
            assert check.computed
            for key in check.sources:
                from curvecheck.sources import SOURCES

                assert key in SOURCES, key


def test_p521_twist_factorization_is_reconstructed() -> None:
    check = {c.key: c for c in criteria.run(P521)}["twist"]
    assert check.status == "pass"
    assert "461-bit prime" in check.computed


def test_secp256k1_discriminant_is_small() -> None:
    check = {c.key: c for c in criteria.run(SECP256K1)}["disc"]
    assert check.status == "fail"
    assert "D = 3" in check.computed


def test_ladder_fails_because_the_order_is_odd() -> None:
    check = {c.key: c for c in criteria.run(P256)}["ladder"]
    assert "mod 4" in check.computed
    assert check.status == "fail"


def test_ed25519_completeness_is_computed() -> None:
    check = {c.key: c for c in criteria.run(ED25519)}["complete"]
    assert "non-square" in check.computed
    assert check.status == "pass"


def test_rigidity_classification_says_which_curves_safecurves_lists() -> None:
    p521 = {c.key: c for c in criteria.run(P521)}["rigid"]
    assert "SafeCurves does not list this curve" in p521.how
    p256 = {c.key: c for c in criteria.run(P256)}["rigid"]
    assert "SafeCurves' own classification" in p256.how


def test_failures_helper() -> None:
    failing = criteria.failures(criteria.run(P256))
    assert {check.key for check in failing} == {"rigid", "ladder", "complete", "ind"}


def test_ladder_kills_the_curve25519_base_point() -> None:
    assert criteria.ladder_kills_base_point(CURVE25519) is True
    assert criteria.ladder_kills_base_point(P256) is None
