"""The six curves: parameters consistent, and consistent with the standards."""

from __future__ import annotations

import pytest

from curvecheck.curves import (
    CURVE25519,
    CURVES,
    ED25519,
    ORDER,
    P256,
    P384,
    P521,
    SECP256K1,
    base_point_has_order,
    base_point_on_curve,
    hasse_bound_holds,
    is_singular,
    order_is_prime,
    resolve,
)


def test_every_curve_is_well_formed() -> None:
    for name in ORDER:
        curve = resolve(name)
        assert base_point_on_curve(curve), name
        assert base_point_has_order(curve), name
        assert order_is_prime(curve), name
        assert hasse_bound_holds(curve), name
        assert not is_singular(curve), name


def test_hex_and_decimal_parameters_agree() -> None:
    # FIPS 186-4 D.1.2 prints these in decimal; the constants here are hexadecimal
    # from SEC 2. The two must be the same numbers.
    assert P256.p == 115792089210356248762697446949407573530086143415290314195533631308867097853951
    assert P256.n == 115792089210356248762697446949407573529996955224135760342422259061068512044369
    assert P384.p == int(
        "39402006196394479212279040100143613805079739270465446667948293404245721771496870329047266088258938001861606973112319"
    )
    assert P521.p == int(
        "6864797660130609714981900799081393217269435300143305409394463459185543183397656052122559640661454554977296311391480858037121987999716643812574028291115057151"
    )
    assert P521.n == int(
        "6864797660130609714981900799081393217269435300143305409394463459185543183397655394245057746333217197532963996371363321113864768612440380340372808892707005449"
    )


def test_cofactors_and_traces() -> None:
    assert P256.h == 1 and P384.h == 1 and P521.h == 1 and SECP256K1.h == 1
    assert CURVE25519.h == 8 and ED25519.h == 8
    assert CURVE25519.curve_order == 8 * CURVE25519.n
    assert ED25519.curve_order == 8 * ED25519.n


def test_twist_order_is_the_other_hasse_root() -> None:
    for name in ORDER:
        curve = resolve(name)
        assert curve.twist_order + curve.curve_order == 2 * curve.p + 2


def test_curve25519_twist_order_is_documented() -> None:
    assert CURVE25519.twist_order == 4 * (2**253 - 55484635554744707071703875581767296995)


def test_resolve_accepts_aliases() -> None:
    assert resolve("secp256r1") is P256
    assert resolve("P-256") is P256
    assert resolve("edwards25519") is ED25519
    assert resolve("SECP256K1") is SECP256K1
    with pytest.raises(KeyError):
        resolve("P-999")


def test_curve25519_and_ed25519_share_a_field() -> None:
    assert CURVE25519.p == ED25519.p
    assert CURVE25519.n == ED25519.n


def test_the_six_are_the_documented_six() -> None:
    assert set(CURVES) == {"P-256", "P-384", "P-521", "secp256k1", "Curve25519", "Ed25519"}
    assert ORDER == ("P-256", "P-384", "P-521", "secp256k1", "Curve25519", "Ed25519")
