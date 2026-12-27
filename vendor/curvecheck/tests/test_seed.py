"""Seed rigidity: the derivation, the published vectors, and a tampered seed."""

from __future__ import annotations

from curvecheck import seed
from curvecheck.curves import CURVE25519, ED25519, P256, P384, P521, SECP256K1
from curvecheck.selftest import NIST_SEED_VECTORS


def test_derivation_reproduces_every_published_c() -> None:
    for name, seed_value, p, expected in NIST_SEED_VECTORS:
        derived, hashes, t, s, v = seed.derive_c(seed_value, p)
        assert derived == expected, name
        assert len(hashes) == s + 1
        assert v + 160 * s == t


def test_derivation_parameters_are_what_the_procedure_says() -> None:
    _, _, t, s, v = seed.derive_c(P256.seed or 0, P256.p)
    assert (t, s, v) == (256, 1, 96)
    _, _, t, s, v = seed.derive_c(P384.seed or 0, P384.p)
    assert (t, s, v) == (384, 2, 64)
    _, _, t, s, v = seed.derive_c(P521.seed or 0, P521.p)
    assert (t, s, v) == (521, 3, 41)


def test_a_tampered_seed_does_not_derive_the_published_curve() -> None:
    for curve in (P256, P384, P521):
        tampered = (curve.seed or 0) ^ 1
        derived, _, _, _, _ = seed.derive_c(tampered, curve.p)
        assert derived != curve.c_published


def test_the_published_b_is_a_root_of_the_derived_c() -> None:
    for curve in (P256, P384, P521):
        result = seed.check(curve)
        assert result.applicable
        assert result.derives is True
        assert result.c_matches is True
        assert result.b_is_a_root is True
        assert result.relation_holds is True
        assert result.root_choice in ("smaller root", "larger root")


def test_both_roots_are_returned_and_they_are_negatives() -> None:
    for curve in (P256, P384, P521):
        result = seed.check(curve)
        assert result.b_roots is not None
        low, high = result.b_roots
        assert (low + high) % curve.p == 0
        assert result.b_published in result.b_roots


def test_curves_without_a_seed_say_so() -> None:
    for curve in (SECP256K1, CURVE25519, ED25519):
        result = seed.check(curve)
        assert result.applicable is False
        assert result.derives is None
        assert "no published seed" in result.reason
        assert "no seed to check" in result.format()


def test_seed_must_be_160_bits() -> None:
    import pytest

    with pytest.raises(ValueError):
        seed.derive_c(1 << 160, P256.p)


def test_formatting_names_the_verdict() -> None:
    text = seed.check(P521).format()
    assert "the coefficients follow from the seed" in text
    assert P521.seed is not None and f"{P521.seed:040x}" in text


def test_flipping_one_bit_of_b_fails_derivation_and_invariant() -> None:
    from dataclasses import replace

    tampered = replace(P256, b=P256.b ^ 1)
    result = seed.check(tampered)
    assert result.applicable is True
    assert result.c_matches is True
    assert result.b_is_a_root is False
    assert result.relation_holds is False
    assert result.derives is False
    assert result.b_roots is not None
    assert tampered.b not in result.b_roots
    assert (tampered.b * tampered.b * (tampered.c_published or 0)) % tampered.p != (-27) % tampered.p
