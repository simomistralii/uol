"""Point arithmetic: the exceptional cases are the point of the exercise."""

from __future__ import annotations

from curvecheck.field import legendre, sqrt_mod
from curvecheck.points import (
    edwards_add,
    edwards_mul,
    montgomery_ladder_x,
    montgomery_rhs,
    on_edwards,
    on_weierstrass,
    weierstrass_add,
    weierstrass_mul,
)

ED25519_D = -121665 * pow(121666, -1, 2**255 - 19) % (2**255 - 19)
ED25519_BASE = (
    15112221349535400772501151409588531511454012693041857206046113283949847762202,
    46316835694926478169428394003475163141307993866256225615783033603165251855960,
)


def _affine_montgomery_add(p: int, a: int, left, right):
    if left is None:
        return right
    if right is None:
        return left
    x1, y1 = left
    x2, y2 = right
    if x1 == x2 and (y1 + y2) % p == 0:
        return None
    if left == right:
        slope = (3 * x1 * x1 + 2 * a * x1 + 1) * pow(2 * y1, -1, p) % p
    else:
        slope = (y2 - y1) * pow(x2 - x1, -1, p) % p
    x3 = (slope * slope - a - x1 - x2) % p
    return (x3, (slope * (x1 - x3) - y1) % p)


def _montgomery_mul(p: int, a: int, k: int, point):
    result = None
    for _ in range(k):
        result = _affine_montgomery_add(p, a, result, point)
    return result


def test_weierstrass_addition_cases() -> None:
    p, a = 97, 2
    point = (3, 6)
    assert on_weierstrass(p, a, 3, point)
    assert weierstrass_add(p, a, None, point) == point
    assert weierstrass_add(p, a, point, None) == point
    assert weierstrass_add(p, a, point, (3, p - 6)) is None
    doubled = weierstrass_add(p, a, point, point)
    assert doubled is not None and on_weierstrass(p, a, 3, doubled)


def test_weierstrass_scalar_multiplication() -> None:
    p, a, b = 97, 2, 3
    point = (3, 6)
    total = weierstrass_mul(p, a, 5, point)
    step = None
    for _ in range(5):
        step = weierstrass_add(p, a, step, point)
    assert total == step
    assert on_weierstrass(p, a, b, total)


def test_montgomery_ladder_agrees_with_affine_arithmetic() -> None:
    p, a = 101, 4
    assert legendre(a * a - 4, p) == -1
    point = (10, 81)
    assert sqrt_mod(montgomery_rhs(p, a, 1, point[0]), p) is not None
    for k in (1, 2, 3, 4, 5, 7, 11, 95, 96):
        expected = _montgomery_mul(p, a, k, point)
        expected_x = 0 if expected is None else expected[0]
        assert montgomery_ladder_x(p, a, k, point[0]) == expected_x


def test_edwards_addition_is_complete() -> None:
    p = 2**255 - 19
    d = ED25519_D
    base = ED25519_BASE
    assert on_edwards(p, d, base)
    identity = (0, 1)
    negative = (p - base[0], base[1])
    # The pairs that break the Weierstrass formulas are ordinary here.
    assert edwards_add(p, d, base, negative) == identity
    assert edwards_add(p, d, base, identity) == base
    assert edwards_add(p, d, base, base) == edwards_mul(p, d, 2, base)
    assert edwards_mul(p, d, 0, base) == identity


def test_edwards_base_point_order() -> None:
    p = 2**255 - 19
    order = 2**252 + 27742317777372353535851937790883648493
    assert edwards_mul(p, ED25519_D, order, ED25519_BASE) == (0, 1)
