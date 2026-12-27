"""Regression tests for the bugs the December 2026 review found.

Each test fails on the code as it was before the fix and passes after it. The
expected values are independent of this package wherever possible: OEIS A014233
for the strong pseudoprimes, a hand computation for the small-curve doubling,
and the published secp256k1 2G.
"""

from __future__ import annotations

import dataclasses
import math
import random

import pytest

from curvecheck import bounds, criteria, curves, ecdlp, field, points, seed, standards
from curvecheck.curves import CURVE25519, P256, P521, SECP256K1


def _strong_probable_prime(n: int, base: int) -> bool:
    """One Miller-Rabin round, written independently of curvecheck.field."""
    d, s = n - 1, 0
    while d % 2 == 0:
        d //= 2
        s += 1
    x = pow(base, d, n)
    if x in (1, n - 1):
        return True
    for _ in range(s - 1):
        x = x * x % n
        if x == n - 1:
            return True
    return False


# -- field.is_prime: twelve bases are not a proof below 3.3e24 -----------------


def test_psi_12_is_composite_and_fools_the_first_twelve_bases() -> None:
    psi_12 = 318665857834031151167461  # OEIS A014233(12)
    assert psi_12 == 399165290221 * 798330580441
    assert all(_strong_probable_prime(psi_12, b) for b in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37))
    assert psi_12 < field.DETERMINISTIC_LIMIT  # so the "proof" range used to cover it
    assert field.is_prime(psi_12) is False
    assert field.is_prime_deterministic(psi_12) is False


def test_composite_psi_12_is_not_folded_in_as_a_prime_factor() -> None:
    factors, remainder = field.factor_trial(318665857834031151167461, 1000)
    assert factors == {} and remainder == 318665857834031151167461


def test_deterministic_limit_is_psi_13_exactly() -> None:
    psi_13 = 3317044064679887385961981  # OEIS A014233(13)
    assert psi_13 == field.DETERMINISTIC_LIMIT
    thirteen = (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41)
    assert all(_strong_probable_prime(psi_13, b) for b in thirteen)
    assert field.is_prime(psi_13) is False  # at the limit, the derived bases catch it
    with pytest.raises(ValueError):
        field.is_prime_deterministic(psi_13)


def test_is_prime_agrees_with_a_sieve() -> None:
    limit = 20_000
    sieve = bytearray([1]) * (limit + 1)
    sieve[0] = sieve[1] = 0
    for i in range(2, math.isqrt(limit) + 1):
        if sieve[i]:
            sieve[i * i :: i] = bytearray(len(sieve[i * i :: i]))
    assert [n for n in range(limit + 1) if field.is_prime(n)] == [n for n in range(limit + 1) if sieve[n]]


def test_sqrt_mod_refuses_an_even_modulus_instead_of_looping() -> None:
    with pytest.raises(ValueError):
        field.sqrt_mod(1, 2)


# -- standards: the E.3 transcription must be right where E.3 is right ---------


@pytest.mark.parametrize("p", [17, 97, 193, 257, 641, 7681, 12289, 65537])
def test_e3_transcription_finds_every_root_it_should(p: int) -> None:
    for value in range(1, p):
        if field.legendre(value, p) == 1:
            root = standards.tonelli_shanks_as_printed(value, p)
            assert root is not None and root * root % p == value, (p, value)


def test_e3_transcription_still_reports_no_root_for_zero() -> None:
    for p in (17, 97, 257, 65537):
        assert standards.tonelli_shanks_as_printed(0, p) is None


def test_e3_transcription_returns_none_for_non_residues() -> None:
    p = 257
    for value in range(1, p):
        if field.legendre(value, p) == -1:
            assert standards.tonelli_shanks_as_printed(value, p) is None


def test_b571_counts_only_groups_after_the_leading_one() -> None:
    _, computed = standards.check_b571_hex_word()
    assert "1 of them after the leading group" in computed
    assert "'3fffff'" not in computed


def test_b2_4_states_the_probability_as_one_in_n() -> None:
    erratum = next(item for item in standards.verify_all() if item.id == "b2-4-strict-inequality")
    assert "2^-n" not in erratum.consequence
    assert "1/n" in erratum.consequence


# -- bounds: an observation cannot reveal more than the key -------------------


def test_bound_caps_the_bits_at_the_size_of_the_group() -> None:
    result = bounds.residue_bound(P256, 2**300)
    assert result.bits == round(math.log2(P256.n), 2)
    assert result.remaining_bits == 0
    assert result.fraction_of_key <= 1.0
    assert "pins the key down" in result.note


def test_bound_never_reports_a_negative_cost() -> None:
    for exponent in (1, 64, 200, 255, 256, 257, 600):
        assert bounds.residue_bound(P256, 2**exponent).remaining_bits >= 0


def test_bound_is_unchanged_for_realistic_cofactors() -> None:
    assert bounds.residue_bound(P521, 34_905).bits == 15.09
    assert bounds.residue_bound(P521, 34_905).remaining_bits == 252.8


# -- seed: the root label must not claim a root that is not one ---------------


def test_seed_report_does_not_call_a_non_root_the_larger_root() -> None:
    tampered = dataclasses.replace(P256, b=P256.b + 1)  # type: ignore[operator]
    text = seed.check(tampered).format()
    assert "(neither root)" in text
    assert "larger root" not in text and "smaller root" not in text


def test_seed_derivation_rejects_a_b_changed_by_one_bit() -> None:
    for curve in (curves.P256, curves.P384, curves.P521):
        assert curve.b is not None
        for bit in (0, 7, curve.b.bit_length() - 2):
            tampered = dataclasses.replace(curve, b=curve.b ^ (1 << bit))
            result = seed.check(tampered)
            assert result.c_matches is True
            assert result.b_is_a_root is False
            assert result.derives is False


# -- points: the ladder must not mistake (0, 0) for the identity --------------


def test_montgomery_identity_reads_z_not_x() -> None:
    p, a = CURVE25519.p, CURVE25519.A
    assert a is not None
    assert points.montgomery_is_identity(p, a, CURVE25519.n, 9)
    assert not points.montgomery_is_identity(p, a, CURVE25519.n - 1, 9)
    # x = 0 is the point (0, 0) of order two, not infinity, for every odd multiple.
    assert not points.montgomery_is_identity(p, a, CURVE25519.n, 0)
    assert not points.montgomery_is_identity(p, a, 1, 0)


def test_base_point_order_check_rejects_the_order_two_point() -> None:
    fake = dataclasses.replace(CURVE25519, base_x=0)
    assert curves.base_point_has_order(fake) is False
    assert criteria.check_base(fake).status == criteria.FAIL


def test_ladder_x_still_encodes_infinity_as_zero() -> None:
    p, a = CURVE25519.p, CURVE25519.A
    assert a is not None
    assert points.montgomery_ladder_x(p, a, CURVE25519.n, 9) == 0
    assert points.montgomery_ladder_x(p, a, 0, 9) == 0


@pytest.mark.parametrize(
    "call",
    [
        lambda: points.weierstrass_mul(97, 2, -1, (3, 6)),
        lambda: points.edwards_mul(CURVE25519.p, 5, -1, (0, 1)),
        lambda: points.montgomery_ladder_xz(CURVE25519.p, 486662, -1, 9),
    ],
)
def test_negative_scalars_are_refused_instead_of_looping(call) -> None:  # type: ignore[no-untyped-def]
    with pytest.raises(ValueError):
        call()


def test_weierstrass_mul_matches_repeated_addition() -> None:
    rng = random.Random(7)
    p, a, base = 97, 2, (3, 6)
    for _ in range(50):
        k = rng.randrange(0, 200)
        expected = None
        for _ in range(k):
            expected = points.weierstrass_add(p, a, expected, base)
        assert points.weierstrass_mul(p, a, k, base) == expected


# -- criteria: a failing row must not read as a passing one -------------------


def test_field_row_text_follows_the_status() -> None:
    composite = dataclasses.replace(P256, p=P256.p + 2)
    row = criteria.check_field(composite)
    assert row.status == criteria.FAIL
    assert "composite" in row.computed and "passes" not in row.computed


def test_transfer_is_partial_when_the_cited_degree_does_not_reproduce(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    monkeypatch.setitem(criteria.EMBEDDING_DIVISOR, "P-256", (5, "safecurves-transfer"))
    row = criteria.check_transfer(P256)
    assert row.status == criteria.PARTIAL
    assert "NOT reproduced" in row.cited


def test_cited_embedding_degrees_are_minimal_for_every_small_prime() -> None:
    for name, (divisor, _) in criteria.EMBEDDING_DIVISOR.items():
        curve = curves.CURVES[name]
        cited = ecdlp.check_cited_embedding_degree(curve.p, curve.n, divisor)
        assert cited.reproduced, name


def test_a_too_small_cited_divisor_is_caught_by_the_minimality_check() -> None:
    # The true degree for P-256 is (n-1)/3. Claiming (n-1)/6 would make p^k = 1
    # fail; claiming (n-1)/1 passes the divisibility half, and only minimality
    # catches it: p^((n-1)/3) = 1 already.
    claimed = ecdlp.check_cited_embedding_degree(P256.p, P256.n, 1)
    assert claimed.divides is True
    assert claimed.minimal_for_small_primes is False
    assert claimed.reproduced is False
    assert ecdlp.check_cited_embedding_degree(P256.p, P256.n, 6).divides is False


def test_cited_divisor_that_does_not_divide_n_minus_1_is_rejected() -> None:
    assert ecdlp.check_cited_embedding_degree(SECP256K1.p, SECP256K1.n, 7).reproduced is False
    assert ecdlp.check_cited_embedding_degree(SECP256K1.p, SECP256K1.n, 0).reproduced is False


# -- seed: which curves the cleared bit matters for -----------------------------


def _c_without_step_2(seed_value: int, p: int) -> int:
    import hashlib

    t = p.bit_length()
    s = (t - 1) // 160
    v = t - 160 * s
    value = (
        int.from_bytes(hashlib.sha1(seed_value.to_bytes(20, "big")).digest(), "big") & ((1 << v) - 1)
    ) << (160 * s)
    for i in range(1, s + 1):
        block = hashlib.sha1(((seed_value + i) % (1 << 160)).to_bytes(20, "big")).digest()
        value |= int.from_bytes(block, "big") << (160 * (s - i))
    return value


def test_step_2_matters_for_p192_p256_p384_and_not_for_p224_p521() -> None:
    from curvecheck import selftest

    skipping_breaks = {
        name: _c_without_step_2(seed_value, p) != published
        for name, seed_value, p, published in selftest.NIST_SEED_VECTORS
    }
    assert skipping_breaks == {"P-192": True, "P-224": False, "P-256": True, "P-384": True, "P-521": False}
