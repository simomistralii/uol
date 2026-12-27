"""``curvecheck selftest``: the published answers, checked from inside the package.

This is the command to run when you want to know whether the arithmetic in this
package is right on your machine, without trusting the report. Every check names
the published value it is compared against and where that value comes from. It
runs offline and takes a few seconds.

If a check fails, the package is wrong about something, and the report it
produces should not be believed until it passes.
"""

from __future__ import annotations

import hashlib

from . import ecdlp, seed, standards
from .curves import CURVE25519, ED25519, P256, P384, P521, SECP256K1, base_point_has_order
from .field import PSI_12, is_prime, sqrt_mod
from .points import montgomery_is_identity, on_weierstrass, weierstrass_add, weierstrass_mul

#: 2G on secp256k1, as published with the curve's test vectors (and in every
#: Bitcoin library's tests): the x-coordinate is the public key of private key 2.
SECP256K1_2G = (
    0xC6047F9441ED7D6D3045406E95C07CD85C778E4B8CEF3CA7ABAC09B95C709EE5,
    0x1AE168FEA63DC339A3C58419466CEAEEF7F632653266D0E1236431A950CFE52A,
)

#: The five NIST prime curves: (name, seed, p, c as FIPS 186-4 prints it).
#: P-192 and P-224 are here only as derivation vectors; they are not in the lab.
NIST_SEED_VECTORS: tuple[tuple[str, int, int, int], ...] = (
    (
        "P-192",
        0x3045AE6FC8422F64ED579528D38120EAE12196D5,
        0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFFFFFFFFFFFF,
        0x3099D2BBBFCB2538542DCD5FB078B6EF5F3D6FE2C745DE65,
    ),
    (
        "P-224",
        0xBD71344799D5C7FCDC45B59FA3B9AB8F6A948BC5,
        0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF000000000000000000000001,
        int("5b056c7e11dd68f40469ee7f3c7a7d74f7d121116506d031218291fb", 16),
    ),
    (
        "P-256",
        0xC49D360886E704936A6678E1139D26B7819F7E90,
        P256.p,
        0x7EFBA1662985BE9403CB055C75D4F7E0CE8D84A9C5114ABCaf3177680104FA0D,
    ),
    (
        "P-384",
        0xA335926AA319A27A1D00896A6773A4827ACDAC73,
        P384.p,
        int(
            "79d1e655f868f02fff48dcdee14151ddb80643c1406d0ca10dfe6fc52009540a"
            "495e8042ea5f744f6e184667cc722483",
            16,
        ),
    ),
    (
        "P-521",
        0xD09E8800291CB85396CC6717393284AAA0DA64BA,
        P521.p,
        int(
            "0b48bfa5f420a34949539d2bdfc264eeeeb077688e44fbf0ad8f6d0edb37bd6b"
            "533281000518e19f1b9ffbe0fe9ed8a3c2200b8f875e523868c70c1e5bf55bad"
            "637",
            16,
        ),
    ),
)


def run() -> list[tuple[str, bool, str]]:
    results: list[tuple[str, bool, str]] = []

    def check(name: str, ok: bool, detail: str) -> None:
        results.append((name, ok, detail))

    # 1. The X9.62 derivation reproduces the c FIPS 186-4 prints, for all five curves.
    for name, seed_value, p, expected in NIST_SEED_VECTORS:
        derived, _, _, _, _ = seed.derive_c(seed_value, p)
        check(
            f"seed derivation reproduces the published c for {name}",
            derived == expected,
            f"derived {derived:x}"[:48] + "...",
        )

    # 2. b^2 c = -27 mod p for the three curves in scope.
    for curve in (P256, P384, P521):
        c, _, _, _, _ = seed.derive_c(curve.seed or 0, curve.p)
        check(
            f"b^2 c = -27 mod p for {curve.name}",
            curve.b is not None and (curve.b * curve.b * c + 27) % curve.p == 0,
            "the published b satisfies the printed relation",
        )

    # 3. Each base point has the stated order.
    for curve in (P256, P384, P521, SECP256K1, CURVE25519, ED25519):
        check(
            f"n * G is the identity on {curve.name}",
            base_point_has_order(curve),
            f"n has {curve.n.bit_length()} bits",
        )

    # 4. The rho costs match the numbers SafeCurves publishes, to a tenth of a bit.
    for curve, published in ((P256, 127.8), (P384, 191.8), (SECP256K1, 127.8), (CURVE25519, 125.8)):
        check(
            f"rho cost for {curve.name} matches SafeCurves",
            abs(ecdlp.rho_bits(curve.n) - published) < 0.06,
            f"{ecdlp.rho_bits(curve.n):g} against the published {published}",
        )

    # 5. The cited embedding degrees: p^k = 1 mod n, and no small prime r gives p^(k/r) = 1.
    for curve, divisor in ((P256, 3), (P384, 14), (P521, 4), (SECP256K1, 6), (CURVE25519, 6)):
        cited = ecdlp.check_cited_embedding_degree(curve.p, curve.n, divisor)
        check(
            f"cited embedding degree for {curve.name} is confirmed",
            cited.reproduced,
            f"k = (n-1)/{divisor}: p^k = 1 mod n, and not for k/r, r in {list(cited.small_primes)[:4]}...",
        )

    # 6. The P-521 twist factorization reproduces the twist order exactly.
    rest = P521.twist_order // (5 * 7 * 69697531 * 635884237)
    check(
        "P-521 twist order factors as 5 * 7 * 69697531 * 635884237 * a 461-bit prime",
        5 * 7 * 69697531 * 635884237 * rest == P521.twist_order and is_prime(rest),
        f"the remaining factor is {rest.bit_length()} bits and prime",
    )

    # 7. The Curve25519 ladder kills the base point, and agrees with affine arithmetic.
    check(
        "Curve25519 ladder sends n * P to the point at infinity (Z = 0)",
        montgomery_is_identity(CURVE25519.p, CURVE25519.A or 0, CURVE25519.n, CURVE25519.base_x or 0),
        "x-coordinate-only ladder, projective output",
    )
    check(
        "the ladder does not mistake the order-two point (0, 0) for the identity",
        not montgomery_is_identity(CURVE25519.p, CURVE25519.A or 0, CURVE25519.n, 0),
        "n * (0, 0) collapses to (0 : 0), which is not infinity",
    )
    double = weierstrass_add(97, 2, (3, 6), (3, 6))
    check(
        "short Weierstrass doubling agrees with a hand computation on y^2 = x^3 + 2x + 3 mod 97",
        double == (80, 10),
        f"2 * (3, 6) = {double}; by hand: slope 29/12 = 59, x = 59^2 - 6 = 80, y = 59(3 - 80) - 6 = 10",
    )
    check(
        "a point plus its negative is the identity",
        weierstrass_add(97, 2, (3, 6), (3, 91)) is None,
        "(3, 6) + (3, -6) = O",
    )
    two_g = weierstrass_mul(SECP256K1.p, 0, 2, SECP256K1.base)
    check(
        "secp256k1: 2G is the published point",
        two_g == SECP256K1_2G and on_weierstrass(SECP256K1.p, 0, 7, two_g),
        "x = c6047f94...709ee5, the public key of private key 2",
    )

    # 8. Square roots: both roots or none, and every root squares back.
    for value in (4, 9, 16, 25):
        roots = sqrt_mod(value, 101)
        check(
            f"sqrt_mod({value}, 101) returns roots that square back",
            roots is not None and all(root * root % 101 == value for root in roots),
            f"{roots}",
        )
    check(
        "sqrt_mod rejects a non-residue",
        sqrt_mod(2, 101) is None,
        "2 is a non-residue mod 101, which is 5 mod 8",
    )

    # 9. Primality does not trust the first twelve bases: psi_12 is composite and passes them all.
    check(
        "is_prime rejects psi_12, the strong pseudoprime to every base up to 37",
        not is_prime(PSI_12) and PSI_12 == 399165290221 * 798330580441,
        "318665857834031151167461 = 399165290221 * 798330580441 (OEIS A014233)",
    )
    check(
        "the SP 800-186 E.3 transcription finds a root of every nonzero square mod 257",
        all(
            (root := standards.tonelli_shanks_as_printed(value * value, 257)) is not None
            and root * root % 257 == value * value % 257
            for value in range(1, 257)
        ),
        "257 - 1 = 2^8: every pass of the inner loop is exercised",
    )

    # 10. Hash sanity, so a broken hash implementation cannot pass silently.
    check(
        "SHA-1 of the empty string is the published digest",
        hashlib.sha1(b"").hexdigest() == "da39a3ee5e6b4b0d3255bfef95601890afd80709",
        "hashlib",
    )

    # 11. The standards finding that arithmetic alone settles.
    check(
        "n for the 255-bit curves is 253 bits, not 252",
        standards.n_255_is_253_bits(),
        "FIPS 186-5 Table A.2 says 252",
    )
    return results


def main() -> int:
    results = run()
    width = max(len(name) for name, _, _ in results)
    failures = 0
    for name, ok, detail in results:
        print(f"{'ok  ' if ok else 'FAIL'} {name.ljust(width)}  {detail}")
        failures += 0 if ok else 1
    print()
    print(f"{len(results) - failures}/{len(results)} checks pass")
    return 0 if failures == 0 else 1
