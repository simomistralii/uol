"""Field arithmetic, against values that are known independently."""

from __future__ import annotations

import pytest

from curvecheck.field import (
    DETERMINISTIC_LIMIT,
    factor_trial,
    inv,
    is_prime,
    is_prime_deterministic,
    isqrt,
    largest_prime_factor,
    legendre,
    sqrt_mod,
)


def test_is_prime_known_values() -> None:
    assert is_prime(2)
    assert is_prime(97)
    assert is_prime(2**127 - 1)  # Mersenne prime
    assert is_prime(2**521 - 1)  # the P-521 field prime
    assert not is_prime(1)
    assert not is_prime(0)
    assert not is_prime(2**256 - 2**32 - 977 + 2)  # even
    assert not is_prime(341550071728321)  # a strong pseudoprime to the first bases
    assert not is_prime(3825123056546413051)


def test_is_prime_is_reproducible_above_the_deterministic_bound() -> None:
    n = 2**521 - 1
    assert n > DETERMINISTIC_LIMIT
    assert is_prime(n) == is_prime(n)


def test_isqrt() -> None:
    for n in (0, 1, 2, 3, 4, 99, 100, 101, 10**40, 2**521):
        root = isqrt(n)
        assert root * root <= n < (root + 1) ** 2


def test_legendre() -> None:
    p = 101
    assert legendre(0, p) == 0
    assert legendre(4, p) == 1
    assert legendre(2, p) == -1


def test_sqrt_mod_returns_both_roots() -> None:
    for value in (4, 9, 16, 25, 36):
        roots = sqrt_mod(value, 101)
        assert roots is not None
        low, high = roots
        assert low * low % 101 == value
        assert high * high % 101 == value
        assert (low + high) % 101 == 0


def test_sqrt_mod_rejects_non_residues() -> None:
    assert sqrt_mod(2, 101) is None
    assert sqrt_mod(5, 97) is None


def test_sqrt_mod_zero() -> None:
    assert sqrt_mod(0, 101) == (0, 0)


def test_sqrt_mod_on_a_521_bit_prime() -> None:
    p = 2**521 - 1
    roots = sqrt_mod(4, p)
    assert roots is not None
    assert all(root * root % p == 4 for root in roots)


def test_factor_trial_and_largest_prime_factor() -> None:
    factors, remainder = factor_trial(2**20 - 1)
    assert remainder == 1
    assert factors == {3: 1, 5: 2, 11: 1, 31: 1, 41: 1}
    largest, complete = largest_prime_factor(2**20 - 1)
    assert complete and largest == 41


def test_factor_trial_leaves_a_composite_remainder_alone() -> None:
    big = (10**9 + 7) * (10**9 + 9) * (10**9 + 21)
    factors, remainder = factor_trial(big, limit=1000)
    assert factors == {}
    assert remainder == big


def test_inv() -> None:
    assert inv(3, 7) == 5
    with pytest.raises(ZeroDivisionError):
        inv(0, 7)
    with pytest.raises(ZeroDivisionError):
        inv(4, 8)


def test_deterministic_prime_check_refuses_large_inputs() -> None:
    assert is_prime_deterministic(97)
    with pytest.raises(ValueError):
        is_prime_deterministic(2**521 - 1)
