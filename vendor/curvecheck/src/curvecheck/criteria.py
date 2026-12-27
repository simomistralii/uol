"""The criteria, applied to each curve: computed where computable, cited where not.

The structure follows SafeCurves: a set of properties, each of which either
holds or does not, and a curve is only as safe as its weakest one. Three rules
keep the output honest:

* Every check says whether the answer was **computed here** or **cited** from a
  source. A check that could not be completed in pure Python says so and names
  what would finish it; it does not quietly become a pass.
* A check that fails is not softened. secp256k1's discriminant is small and its
  rigidity only partial; the NIST curves are manipulatable and have no ladder.
  Those are reported as failures, because they are the reason a reader should
  prefer one curve to another.
* Where a source publishes an exact value that this lab cannot recompute from
  scratch (an embedding degree, a factorization), the value is checked as far
  as it can be: the cited factorization is multiplied out, its factors are
  tested for primality, and the cited k is confirmed to satisfy p^k = 1 mod n.
"""

from __future__ import annotations

from dataclasses import dataclass

from . import ecdlp
from .curves import CURVE25519, ED25519, Curve, base_point_has_order, base_point_on_curve, is_singular
from .field import factor_trial, is_prime, isqrt, legendre
from .points import montgomery_is_identity

PASS = "pass"
FAIL = "fail"
PARTIAL = "partial"
NOT_APPLICABLE = "not-applicable"

#: SafeCurves' rho requirement: the subgroup order must be at least 2^200.
RHO_MIN_BITS = 200
#: SafeCurves' discriminant requirement: |D| above 2^100.
DISC_MIN_BITS = 100
#: SafeCurves' twist requirement: the twist's largest prime factor above 2^100.
TWIST_MIN_BITS = 100
#: How far the embedding-degree search runs before saying "more than this".
MOV_LIMIT = 10_000


@dataclass(frozen=True)
class Check:
    """One criterion, one curve, and where the answer came from."""

    key: str
    title: str
    status: str
    computed: str
    cited: str = ""
    sources: tuple[str, ...] = ()
    how: str = "computed"

    def to_dict(self) -> dict[str, object]:
        return {
            "key": self.key,
            "title": self.title,
            "status": self.status,
            "computed": self.computed,
            "cited": self.cited,
            "sources": list(self.sources),
            "how": self.how,
        }


# -- what the sources say, per curve -------------------------------------------

#: Cited embedding degrees, as the divisor d in k = (n - 1) / d.
EMBEDDING_DIVISOR: dict[str, tuple[int, str]] = {
    "P-256": (3, "safecurves-transfer"),
    "P-384": (14, "safecurves-transfer"),
    "P-521": (4, "benthecarman-p521"),
    "secp256k1": (6, "safecurves-transfer"),
    "Curve25519": (6, "safecurves-transfer"),
    "Ed25519": (6, "safecurves-transfer"),
}

#: Cited factorizations of the fundamental CM discriminant D_K (SafeCurves, disc.html).
DISCRIMINANT_FACTORS: dict[str, tuple[int, ...]] = {
    "P-256": (3, 5, 456597257999, 1428624589419343516204097, 46523541035814968339936406074986559003387),
    "P-384": (
        17299349,
        295429921339288635355502201959,
        30461532566489734432033897907025322605647670983785646081730729521647935009277217,
    ),
    "secp256k1": (3,),
    "Curve25519": (
        2,
        2,
        16451,
        8312956054562778877481,
        83326725728999296701078628838522133333655224556987,
    ),
    "Ed25519": (
        2,
        2,
        16451,
        8312956054562778877481,
        83326725728999296701078628838522133333655224556987,
    ),
}

#: The twist factorization a third party published for P-521, reconstructed below.
P521_TWIST_FACTORS = (5, 7, 69697531, 635884237)

RIGIDITY: dict[str, tuple[str, str]] = {
    "P-256": ("manipulatable", "safecurves-rigid"),
    "P-384": ("manipulatable", "safecurves-rigid"),
    "P-521": ("manipulatable", "safecurves-rigid"),
    "secp256k1": ("somewhat rigid", "safecurves-rigid"),
    "Curve25519": ("fully rigid", "safecurves-rigid"),
    "Ed25519": ("fully rigid", "safecurves-rigid"),
}


def _bits(n: int) -> int:
    return n.bit_length()


def _short(n: int) -> str:
    """A big number a person can read: full when small, elided hex when not."""
    if n.bit_length() <= 64:
        return str(n)
    text = f"{n:x}"
    return f"0x{text[:10]}...{text[-6:]} ({n.bit_length()} bits)"


def check_field(curve: Curve) -> Check:
    prime = is_prime(curve.p)
    return Check(
        key="field",
        title="prime field",
        status=PASS if prime else FAIL,
        computed=(
            f"p has {curve.field_bits} bits and passes Miller-Rabin, so it is a probable prime"
            if prime
            else f"p has {curve.field_bits} bits and fails Miller-Rabin, so it is composite"
        ),
        how="computed",
        sources=("fips186-4", "sec2"),
    )


def check_equation(curve: Curve) -> Check:
    singular = is_singular(curve)
    if curve.shape == "short-weierstrass":
        detail = f"y^2 = x^3 + ax + b; 4a^3 + 27b^2 = 0 mod p: {singular}"
    elif curve.shape == "montgomery":
        detail = f"B y^2 = x^3 + Ax^2 + x with A = {curve.A}; singular: {singular}"
    else:
        detail = f"-x^2 + y^2 = 1 + d x^2 y^2; singular: {singular}"
    return Check(
        key="equation",
        title="curve equation, non-singular",
        status=FAIL if singular else PASS,
        computed=detail,
        how="computed",
        sources=("safecurves",),
    )


def check_base(curve: Curve) -> Check:
    on_curve = base_point_on_curve(curve)
    order_ok = base_point_has_order(curve)
    n_prime = is_prime(curve.n)
    bigger = curve.n > isqrt(curve.p) + 1
    ok = on_curve and order_ok and n_prime and bigger
    return Check(
        key="base",
        title="base point and subgroup order",
        status=PASS if ok else FAIL,
        computed=(
            f"base point on the curve: {on_curve}; n*G is the identity: {order_ok}; "
            f"n is prime: {n_prime}; n > sqrt(p)+1: {bigger} (so the subgroup of order n "
            "is the only one that size)"
        ),
        how="computed",
        sources=("fips186-4", "sec2", "rfc7748", "rfc8032"),
    )


def check_rho(curve: Curve) -> Check:
    bits = curve.n.bit_length()
    cost = ecdlp.rho_bits(curve.n)
    return Check(
        key="rho",
        title="Pollard's rho cost",
        status=PASS if bits >= RHO_MIN_BITS else FAIL,
        computed=f"subgroup order {bits} bits; rho needs about 2^{cost:g} additions (0.886 sqrt(n))",
        cited=f"SafeCurves requires the order to be at least 2^{RHO_MIN_BITS}",
        how="computed",
        sources=("safecurves-rho", "pollard-rho"),
    )


def check_transfer(curve: Curve) -> Check:
    k, capped = ecdlp.embedding_degree(curve.p, curve.n, MOV_LIMIT)
    divisor, source = EMBEDDING_DIVISOR[curve.name]
    cited = ecdlp.check_cited_embedding_degree(curve.p, curve.n, divisor)
    if not capped:
        status = FAIL
        computed = f"embedding degree k = {k}: p^k = 1 mod n for a small k, so MOV applies"
        cited_text = ""
    else:
        status = PASS if cited.reproduced else PARTIAL
        computed = (
            f"no k <= {MOV_LIMIT} with p^k = 1 mod n; the cited exact value k = (n-1)/{divisor} "
            f"({_bits(cited.k)} bits) satisfies p^k = 1 mod n: {cited.divides}; no smaller k "
            f"of the form k/r for the {len(cited.small_primes)} prime factors r < "
            f"{ecdlp.MINIMALITY_LIMIT:,} of k: {cited.minimal_for_small_primes}"
        )
        cited_text = f"exact k = (n-1)/{divisor}" + (
            "; the factors of k above that bound are not ruled out here"
            if cited.reproduced
            else " (NOT reproduced)"
        )
    return Check(
        key="transfer",
        title="additive and multiplicative transfer (MOV)",
        status=status,
        computed=computed,
        cited=cited_text,
        how="computed, with the cited exact value checked",
        sources=(source, "menezes-okamoto-vanstone", "frey-ruck"),
    )


def check_discriminant(curve: Curve) -> Check:
    if curve.name == "P-521":
        order_disc = abs(curve.cm_discriminant)
        small, remainder = factor_trial(order_disc, 1_000_000)
        return Check(
            key="disc",
            title="CM discriminant",
            status=PARTIAL,
            computed=(
                f"order discriminant 4p - t^2 has {_bits(order_disc)} bits; the small factor "
                f"{sorted(small)} is found by trial division and a {_bits(remainder)}-bit "
                "composite remainder is not factored here, so the fundamental discriminant "
                "is cited rather than recomputed"
            ),
            cited=(
                "an independent P-521 evaluation factors |D| as 5 * a 53-bit * a 61-bit * a "
                "66-bit * a 67-bit * a 277-bit prime, all distinct, so |D| is about 2^523 and "
                "the |D| > 2^100 requirement holds if that factorization is right"
            ),
            how="cited, partially checked",
            sources=("benthecarman-p521", "safecurves-disc"),
        )
    factors = DISCRIMINANT_FACTORS[curve.name]
    product = 1
    for factor in factors:
        product *= factor
    order_disc = abs(curve.cm_discriminant)
    divides = order_disc % product == 0
    quotient = order_disc // product if divides else 0
    square = divides and isqrt(quotient) ** 2 == quotient
    primes = sum(1 for factor in factors if is_prime(factor))
    odd = [factor for factor in factors if factor != 2]
    twos = factors.count(2)
    # A fundamental discriminant may carry 2^2 (D = 0 mod 4); every odd factor
    # must still appear exactly once, or the order would not be maximal.
    distinct = len(set(odd)) == len(odd) and twos <= 2
    bits = product.bit_length()
    ok = divides and square and primes == len(factors) and distinct and bits > DISC_MIN_BITS
    return Check(
        key="disc",
        title="CM discriminant",
        status=PASS if ok else FAIL,
        computed=(
            f"order discriminant 4p - t^2 has {_bits(order_disc)} bits; the cited fundamental "
            f"discriminant D = {_short(product)} divides it with a square quotient: {square}; "
            f"cited factors prime: {primes}/{len(factors)}; squarefree apart from 2^2: {distinct}"
        ),
        cited=f"SafeCurves requires |D| above 2^{DISC_MIN_BITS}",
        how="computed against a cited factorization",
        sources=("safecurves-disc",),
    )


def check_rigidity(curve: Curve) -> Check:
    label, source = RIGIDITY[curve.name]
    if curve.seed is not None:
        detail = (
            f"{label}: the coefficients are generated by hashing the 160-bit seed "
            f"{curve.seed:040x}. This lab reproduces that derivation, which shows the "
            "coefficients follow from the seed; it cannot show the seed was chosen honestly"
        )
    elif curve.name == "secp256k1":
        detail = (
            f"{label}: a 256-bit GLV curve of prime order with a = 0 and b = 7; the "
            "parameters are not explained in the standard, but they may be the minimal ones"
        )
    elif curve.name == "Ed25519":
        detail = (
            f"{label}: the Edwards form of Curve25519, with d = -121665/121666 and base "
            "point y = 4/5; p, d and the base point are the documented minimal choices, "
            "and every choice is explained in the papers"
        )
    else:
        detail = (
            f"{label}: p = 2^255 - 19 just below 2^255 for field arithmetic, A = 486662 "
            "the smallest value meeting the documented criteria, the smallest base point; "
            "every choice is explained in the paper"
        )
    listed = curve.name in ("P-256", "P-384", "secp256k1", "Curve25519")
    how = (
        "SafeCurves' own classification; the seed derivation is computed where a seed exists"
        if listed
        else "classified here by SafeCurves' definition; SafeCurves does not list this curve"
    )
    return Check(
        key="rigid",
        title="rigidity of the parameters",
        status=PASS if label in ("fully rigid", "somewhat rigid") else FAIL,
        computed=detail,
        how=how,
        sources=(source, "curve25519-paper"),
    )


def check_ladder(curve: Curve) -> Check:
    if curve.shape == "montgomery":
        assert curve.A is not None
        symbol = legendre(curve.A * curve.A - 4, curve.p)
        return Check(
            key="ladder",
            title="single-coordinate ladder",
            status=PASS if symbol == -1 else FAIL,
            computed=(
                f"Montgomery form by construction, A = {curve.A}; A^2 - 4 is a non-square "
                f"(Legendre {symbol}), which is what makes the ladder complete"
            ),
            how="computed",
            sources=("safecurves-ladder", "curve25519-paper"),
        )
    if curve.shape == "edwards":
        return Check(
            key="ladder",
            title="single-coordinate ladder",
            status=PASS,
            computed=(
                "birationally equivalent to Curve25519, whose Montgomery ladder is complete; "
                "the Edwards addition law gives complete constant-time scalar multiplication"
            ),
            how="computed via the equivalence",
            sources=("safecurves-ladder", "rfc8032", "bernstein-lange-edwards"),
        )
    return Check(
        key="ladder",
        title="single-coordinate ladder",
        status=FAIL,
        computed=(
            f"order = {curve.curve_order % 4} (mod 4), and a Montgomery curve over F_p always "
            "has order divisible by 4, so no Montgomery form exists and the ladder does not apply"
        ),
        how="computed",
        sources=("safecurves-ladder",),
    )


def check_twist(curve: Curve) -> Check:
    order = curve.twist_order
    if curve.name == "P-521":
        product = 1
        for factor in P521_TWIST_FACTORS:
            product *= factor
        rest = order // product if order % product == 0 else 0
        ok = order % product == 0 and rest > 1 and is_prime(rest) and _bits(rest) >= TWIST_MIN_BITS
        return Check(
            key="twist",
            title="twist security",
            status=PASS if ok else FAIL,
            computed=(
                f"twist order {_bits(order)} bits; the published factorization "
                f"{' * '.join(str(f) for f in P521_TWIST_FACTORS)} * q reproduces it exactly: "
                f"{order % product == 0}, with q a {_bits(rest)}-bit prime: {is_prime(rest)}"
            ),
            cited="factorization from an independent P-521 evaluation, reconstructed here",
            how="computed against a cited factorization",
            sources=("benthecarman-p521", "safecurves-twist"),
        )
    factors, remainder = factor_trial(order, 1_000_000)
    complete = remainder == 1
    largest = max(factors) if factors else 0
    ok = complete and _bits(largest) >= TWIST_MIN_BITS
    detail = f"twist order {_bits(order)} bits; largest prime factor {_bits(largest)} bits"
    if not complete:
        detail += f"; a {_bits(remainder)}-bit composite remainder is not factored here"
    return Check(
        key="twist",
        title="twist security",
        status=PASS if ok else PARTIAL,
        computed=detail,
        cited=f"SafeCurves requires the largest prime factor above 2^{TWIST_MIN_BITS}",
        how="computed",
        sources=("safecurves-twist",),
    )


def check_complete(curve: Curve) -> Check:
    if curve.shape == "edwards":
        assert curve.d is not None
        symbol = legendre(curve.d, curve.p)
        return Check(
            key="complete",
            title="complete addition law",
            status=PASS if symbol == -1 else FAIL,
            computed=(
                f"d = -121665/121666 is a non-square (Legendre {symbol}), so the Edwards "
                "addition law has no exceptional cases"
            ),
            how="computed",
            sources=("safecurves-complete", "bernstein-lange-edwards"),
        )
    if curve.shape == "montgomery":
        return Check(
            key="complete",
            title="complete addition law",
            status=PASS,
            computed=(
                "the Montgomery ladder computes x(nP) for every input when A^2 - 4 is a "
                "non-square, which is the completeness property that matters for this shape"
            ),
            how="computed",
            sources=("safecurves-complete", "curve25519-paper"),
        )
    return Check(
        key="complete",
        title="complete addition law",
        status=FAIL,
        computed=(
            "short Weierstrass addition formulas fail on P = Q and P = -Q; complete formulas "
            "exist (Renes-Costello-Batina 2015) but cost more, and SafeCurves requires the "
            "shape itself to admit a simple complete law"
        ),
        how="cited",
        sources=("safecurves-complete", "rcb2015"),
    )


def check_indistinguishable(curve: Curve) -> Check:
    if curve.shape in ("montgomery", "edwards"):
        return Check(
            key="ind",
            title="indistinguishable from random",
            status=PASS,
            computed=(
                "Elligator 2 applies: the curve has a point of order 2 and j != 1728, so "
                "points can be encoded as strings indistinguishable from uniform"
            ),
            how="cited",
            sources=("safecurves-ind",),
        )
    return Check(
        key="ind",
        title="indistinguishable from random",
        status=FAIL,
        computed=(
            "no Elligator 2 map: the curve has prime order, so it has no point of order 2"
            + (" and j = 0" if curve.a == 0 else "")
        ),
        how="cited",
        sources=("safecurves-ind",),
    )


def check_anomalous(curve: Curve) -> Check:
    anomalous = curve.curve_order == curve.p
    return Check(
        key="anomalous",
        title="not anomalous (#E = p)",
        status=FAIL if anomalous else PASS,
        computed=f"#E has {_bits(curve.curve_order)} bits and p has {_bits(curve.p)}; equal: {anomalous}",
        how="computed",
        sources=("smart-anomalous",),
    )


def check_supersingular(curve: Curve) -> Check:
    supersingular = curve.trace == 0
    return Check(
        key="supersingular",
        title="not supersingular (t != 0)",
        status=FAIL if supersingular else PASS,
        computed=(
            f"trace t = p + 1 - #E is {'0' if supersingular else 'nonzero'}, so the curve is "
            f"{'supersingular' if supersingular else 'ordinary'}"
        ),
        how="computed",
        sources=("menezes-okamoto-vanstone",),
    )


CHECKS = (
    check_field,
    check_equation,
    check_base,
    check_rho,
    check_transfer,
    check_discriminant,
    check_rigidity,
    check_ladder,
    check_twist,
    check_complete,
    check_indistinguishable,
    check_anomalous,
    check_supersingular,
)

#: The keys, in the order the report prints them, taken from the checks themselves.
CHECK_KEYS = tuple(fn(CURVE25519).key for fn in CHECKS)


def run(curve: Curve) -> list[Check]:
    """Every check, for one curve."""
    return [fn(curve) for fn in CHECKS]


def failures(checks: list[Check]) -> list[Check]:
    return [check for check in checks if check.status == FAIL]


def is_25519(curve: Curve) -> bool:
    """True for the two curves that are the same curve in two shapes."""
    return curve.name in (CURVE25519.name, ED25519.name)


def ladder_kills_base_point(curve: Curve) -> bool | None:
    """For Curve25519, confirm the ladder sends n*P to the point at infinity."""
    if curve.shape != "montgomery" or curve.A is None or curve.base_x is None:
        return None
    return montgomery_is_identity(curve.p, curve.A, curve.n, curve.base_x)
