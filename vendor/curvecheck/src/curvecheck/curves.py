"""The six curves this lab examines, with every constant traced to a standard.

The parameters here are transcribed from the published standards, not computed
from them: the point of the lab is to check the published values, so the values
have to be the published ones. Each field records where it came from, and the
test suite checks the parameters against a second source where one exists (the
decimal constants printed in FIPS 186-4 against the hexadecimal ones printed in
SEC 2, for example).

Three shapes appear. A short Weierstrass curve ``y^2 = x^3 + ax + b``; a
Montgomery curve ``B y^2 = x^3 + A x^2 + x``; and a twisted Edwards curve
``-x^2 + y^2 = 1 + d x^2 y^2``. Keeping the shape explicit matters because
several of the criteria below are properties of the shape, not of the field.
"""

from __future__ import annotations

from dataclasses import dataclass

from .field import inv, is_prime, sqrt_mod
from .points import (
    Point,
    edwards_mul,
    montgomery_is_identity,
    montgomery_rhs,
    on_edwards,
    on_weierstrass,
    weierstrass_mul,
)

SHORT_WEIERSTRASS = "short-weierstrass"
MONTGOMERY = "montgomery"
EDWARDS = "edwards"


@dataclass(frozen=True)
class Curve:
    """One named curve, as published, with the provenance of each constant."""

    name: str
    shape: str
    p: int
    n: int
    h: int
    standard: str
    sources: tuple[str, ...]
    aliases: tuple[str, ...] = ()
    a: int | None = None
    b: int | None = None
    base: Point = None
    A: int | None = None
    B: int | None = None
    base_x: int | None = None
    d: int | None = None
    seed: int | None = None
    c_published: int | None = None
    notes: str = ""
    #: Twist order when a standard prints it; computed from Hasse otherwise.
    twist_order_documented: int | None = None

    @property
    def field_bits(self) -> int:
        return self.p.bit_length()

    @property
    def order_bits(self) -> int:
        return self.n.bit_length()

    @property
    def curve_order(self) -> int:
        """Order of the whole group: the subgroup order times the cofactor."""
        return self.n * self.h

    @property
    def trace(self) -> int:
        """p + 1 - #E, the Frobenius trace."""
        return self.p + 1 - self.curve_order

    @property
    def twist_order(self) -> int:
        """Order of the quadratic twist: p + 1 + t."""
        return self.p + 1 + self.trace

    @property
    def cm_discriminant(self) -> int:
        """D = t^2 - 4p, the discriminant of the CM order (negative for ordinary curves)."""
        return self.trace * self.trace - 4 * self.p

    def equation(self) -> str:
        if self.shape == SHORT_WEIERSTRASS:
            return f"y^2 = x^3 + {self.a}x + {self.b} over F_p"
        if self.shape == MONTGOMERY:
            return f"{self.B}y^2 = x^3 + {self.A}x^2 + x over F_p"
        return f"-x^2 + y^2 = 1 + d*x^2*y^2 over F_p, d = {self.d}"


def _nist(name: str, p: int, b: int, n: int, gx: int, gy: int, seed: int, c: int, source: str) -> Curve:
    return Curve(
        name=name,
        shape=SHORT_WEIERSTRASS,
        p=p,
        a=p - 3,
        b=b,
        n=n,
        h=1,
        base=(gx, gy),
        seed=seed,
        c_published=c,
        standard="NIST FIPS 186-4 D.1.2, also SEC 2",
        sources=(source, "fips186-4", "sec2"),
        aliases=(f"secp{name[2:]}r1", name.replace("-", "").lower()),
    )


P256 = _nist(
    "P-256",
    p=0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF,
    b=0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B,
    n=0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551,
    gx=0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296,
    gy=0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5,
    seed=0xC49D360886E704936A6678E1139D26B7819F7E90,
    c=0x7EFBA1662985BE9403CB055C75D4F7E0CE8D84A9C5114ABCaf3177680104FA0D,
    source="sec2",
)

P384 = _nist(
    "P-384",
    p=int(
        "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffe"
        "ffffffff0000000000000000ffffffff",
        16,
    ),
    b=int(
        "b3312fa7e23ee7e4988e056be3f82d19181d9c6efe8141120314088f5013875a"
        "c656398d8a2ed19d2a85c8edd3ec2aef",
        16,
    ),
    n=int(
        "ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf"
        "581a0db248b0a77aecec196accc52973",
        16,
    ),
    gx=int(
        "aa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a38"
        "5502f25dbf55296c3a545e3872760ab7",
        16,
    ),
    gy=int(
        "3617de4a96262c6f5d9e98bf9292dc29f8f41dbd289a147ce9da3113b5f0b8c0"
        "0a60b1ce1d7e819d7a431d7c90ea0e5f",
        16,
    ),
    seed=0xA335926AA319A27A1D00896A6773A4827ACDAC73,
    c=int(
        "79d1e655f868f02fff48dcdee14151ddb80643c1406d0ca10dfe6fc52009540a"
        "495e8042ea5f744f6e184667cc722483",
        16,
    ),
    source="sec2",
)

P521 = _nist(
    "P-521",
    p=2**521 - 1,
    b=int(
        "0051953eb9618e1c9a1f929a21a0b68540eea2da725b99b315f3b8b489918ef1"
        "09e156193951ec7e937b1652c0bd3bb1bf073573df883d2c34f1ef451fd46b50"
        "3f00",
        16,
    ),
    n=int(
        "01ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
        "fffa51868783bf2f966b7fcc0148f709a5d03bb5c9b8899c47aebb6fb71e913"
        "86409",
        16,
    ),
    gx=int(
        "c6858e06b70404e9cd9e3ecb662395b4429c648139053fb521f828af606b4d3d"
        "baa14b5e77efe75928fe1dc127a2ffa8de3348b3c1856a429bf97e7e31c2e5bd"
        "66",
        16,
    ),
    gy=int(
        "11839296a789a3bc0045c8a5fb42c7d1bd998f54449579b446817afbd17273e6"
        "62c97ee72995ef42640c550b9013fad0761353c7086a272c24088be94769fd16"
        "650",
        16,
    ),
    seed=0xD09E8800291CB85396CC6717393284AAA0DA64BA,
    c=int(
        "0b48bfa5f420a34949539d2bdfc264eeeeb077688e44fbf0ad8f6d0edb37bd6b"
        "533281000518e19f1b9ffbe0fe9ed8a3c2200b8f875e523868c70c1e5bf55bad"
        "637",
        16,
    ),
    source="fips186-4",
)

SECP256K1 = Curve(
    name="secp256k1",
    shape=SHORT_WEIERSTRASS,
    p=2**256 - 2**32 - 977,
    a=0,
    b=7,
    n=0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141,
    h=1,
    base=(
        0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
        0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8,
    ),
    standard="SEC 2 v2 section 2.4.1, a Koblitz curve",
    sources=("sec2", "safecurves"),
    aliases=("secp256k1",),
    notes=(
        "A Koblitz curve: a = 0, b = 7, chosen so that the curve has an efficiently "
        "computable endomorphism (the GLV method). SEC 2 records no seed, because the "
        "parameters were not generated from one."
    ),
)

CURVE25519 = Curve(
    name="Curve25519",
    shape=MONTGOMERY,
    p=2**255 - 19,
    A=486662,
    B=1,
    base_x=9,
    n=2**252 + 27742317777372353535851937790883648493,
    h=8,
    standard="Bernstein 2006, 'Curve25519: new Diffie-Hellman speed records'",
    sources=("curve25519-paper", "safecurves", "rfc7748"),
    notes=(
        "p = 2^255 - 19, A = 486662, B = 1, base point x = 9. The whole group has "
        "order 8*l; l is the prime order of the subgroup a protocol uses."
    ),
)

ED25519 = Curve(
    name="Ed25519",
    shape=EDWARDS,
    p=2**255 - 19,
    d=-121665 * inv(121666, 2**255 - 19) % (2**255 - 19),
    base=(
        15112221349535400772501151409588531511454012693041857206046113283949847762202,
        46316835694926478169428394003475163141307993866256225615783033603165251855960,
    ),
    n=2**252 + 27742317777372353535851937790883648493,
    h=8,
    standard="RFC 8032 (Ed25519), Bernstein-Lange-Hisil 2011",
    sources=("rfc8032", "safecurves", "curve25519-paper"),
    aliases=("edwards25519",),
    notes=(
        "The twisted Edwards form of Curve25519: same field, same prime subgroup "
        "order l, cofactor 8. d = -121665/121666 is a non-square in F_p, which is "
        "what makes the addition law complete."
    ),
)

CURVES: dict[str, Curve] = {
    "P-256": P256,
    "P-384": P384,
    "P-521": P521,
    "secp256k1": SECP256K1,
    "Curve25519": CURVE25519,
    "Ed25519": ED25519,
}

ORDER = ("P-256", "P-384", "P-521", "secp256k1", "Curve25519", "Ed25519")


def resolve(name: str) -> Curve:
    """Look a curve up by name or alias, case-insensitively."""
    wanted = name.strip().lower()
    for key, curve in CURVES.items():
        if key.lower() == wanted:
            return curve
        if any(alias.lower() == wanted for alias in curve.aliases):
            return curve
    raise KeyError(f"unknown curve: {name} (known: {', '.join(ORDER)})")


# -- checks that need arithmetic ------------------------------------------------


def base_point_on_curve(curve: Curve) -> bool:
    if curve.shape == SHORT_WEIERSTRASS:
        assert curve.a is not None and curve.b is not None
        return on_weierstrass(curve.p, curve.a, curve.b, curve.base)
    if curve.shape == MONTGOMERY:
        assert curve.A is not None and curve.B is not None and curve.base_x is not None
        rhs = montgomery_rhs(curve.p, curve.A, curve.B, curve.base_x)
        roots = sqrt_mod(rhs, curve.p)
        return roots is not None
    assert curve.d is not None
    return on_edwards(curve.p, curve.d, curve.base)


def base_point_has_order(curve: Curve) -> bool:
    """True when n * base is the identity, which shows the order of the base divides n."""
    if curve.shape == SHORT_WEIERSTRASS:
        assert curve.a is not None
        return weierstrass_mul(curve.p, curve.a, curve.n, curve.base) is None
    if curve.shape == MONTGOMERY:
        assert curve.A is not None and curve.base_x is not None
        return montgomery_is_identity(curve.p, curve.A, curve.n, curve.base_x)
    assert curve.d is not None
    return edwards_mul(curve.p, curve.d, curve.n, curve.base) == (0, 1)


def is_singular(curve: Curve) -> bool:
    """True when the curve is singular, i.e. when 4a^3 + 27b^2 = 0 mod p."""
    if curve.shape != SHORT_WEIERSTRASS:
        return False
    assert curve.a is not None and curve.b is not None
    return (4 * pow(curve.a, 3, curve.p) + 27 * pow(curve.b, 2, curve.p)) % curve.p == 0


def hasse_bound_holds(curve: Curve) -> bool:
    from .field import isqrt

    return abs(curve.curve_order - (curve.p + 1)) <= 2 * isqrt(curve.p)


def field_is_prime(curve: Curve) -> bool:
    return is_prime(curve.p)


def order_is_prime(curve: Curve) -> bool:
    return is_prime(curve.n)
