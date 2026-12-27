"""What the best known attack on each curve costs.

This is the same model ecdlp-lab uses, and deliberately so: two labs by the same
author should not disagree about the cost of a discrete logarithm. The model,
in the order the reasoning goes:

1. Pohlig-Hellman reduces the problem to the largest prime factor of the order.
   Every curve here has a prime order (or a prime subgroup), so that factor is
   the order itself and there is nothing to gain.
2. Against a group of prime order q, Pollard's rho needs about sqrt(pi q / 2)
   group operations, which is about 0.886 sqrt(q). That is the number quoted.
3. Two structural shortcuts can beat it, and both are checked: if the order
   equals p the curve is anomalous and the discrete log is linear time; if the
   embedding degree is small the problem moves to a finite field where index
   calculus applies.

The result is a cost, not a proof of safety. A curve that comes out strong here
means no published attack in this model beats the generic bound; it does not
mean no such attack exists. Nothing in this lab recovers a key.
"""

from __future__ import annotations

import math
from dataclasses import dataclass

from .curves import Curve
from .field import factor_trial, isqrt

CAVEAT = (
    "This is the cost of the best known attack, not of the best possible attack. "
    "A curve that comes out strong here is not proven safe: nothing here rules out "
    "an attack nobody has published."
)

#: sqrt(pi/2), as an integer ratio, so the operation count stays exact.
_RHO_NUM, _RHO_DEN = 1570796, 1000000

#: How far the embedding-degree search runs before reporting "more than this".
DEFAULT_MOV_LIMIT = 10_000


def rho_ops(q: int) -> int:
    """Expected group operations for Pollard's rho on a group of prime order q."""
    if q < 2:
        raise ValueError("rho needs a group of order at least 2")
    return isqrt(q * _RHO_NUM // _RHO_DEN) + 1


def rho_additions(q: int) -> int:
    """Group additions for Pollard's rho, in the model SafeCurves quotes.

    SafeCurves reports 0.886 sqrt(l) additions, where 0.886 is sqrt(pi/4): the
    cost of finding a collision with batched affine additions. The two counts
    differ by a constant, so both are reported rather than picking one and
    calling the other wrong.
    """
    return isqrt(q * 886 * 886 // 1000000) + 1


def rho_bits(q: int) -> float:
    """log2 of the SafeCurves-style addition count, for comparison with its tables."""
    return round(math.log2(rho_additions(q)), 1)


def embedding_degree(p: int, q: int, limit: int = DEFAULT_MOV_LIMIT) -> tuple[int | None, bool]:
    """Smallest k with q | p^k - 1, searched up to `limit`.

    Returns (k, capped). ``capped`` is True when the search reached the limit
    without finding a k, which is reported as "more than limit" rather than as a
    value. A complete answer needs the factorization of q - 1, which for these
    curves is out of reach in pure Python; the cited exact values are checked
    separately with :func:`divides_p_pow_k_minus_1`.
    """
    if q <= 1:
        raise ValueError("embedding degree needs a group order above 1")
    if p % q == 0:
        return None, False
    value = p % q
    for k in range(1, limit + 1):
        if value == 1:
            return k, False
        value = value * p % q
    return None, True


def divides_p_pow_k_minus_1(p: int, q: int, k: int) -> bool:
    """True when q divides p^k - 1, which is what a cited embedding degree claims."""
    return k > 0 and pow(p, k, q) == 1


#: Trial-division bound for the minimality half of a cited embedding degree.
MINIMALITY_LIMIT = 1_000_000


@dataclass(frozen=True)
class CitedDegree:
    """How far a cited embedding degree k = (q - 1) / d is confirmed here.

    ``divides`` shows the true degree divides k. ``minimal_for_small_primes``
    shows it is not k / r for any prime r below the bound that divides k, which
    is as far as trial division reaches: k itself is too large to factor in pure
    Python, so a large prime factor r of k with p^(k/r) = 1 is not ruled out.
    """

    divisor: int
    k: int
    divides: bool
    small_primes: tuple[int, ...]
    minimal_for_small_primes: bool

    @property
    def reproduced(self) -> bool:
        return self.divides and self.minimal_for_small_primes


def check_cited_embedding_degree(
    p: int, q: int, divisor: int, limit: int = MINIMALITY_LIMIT
) -> CitedDegree:
    """Check a cited k = (q - 1) / divisor: that q | p^k - 1, and no small prime cuts it."""
    if divisor < 1 or (q - 1) % divisor:
        return CitedDegree(divisor, 0, False, (), False)
    k = (q - 1) // divisor
    divides = divides_p_pow_k_minus_1(p, q, k)
    found, _ = factor_trial(k, limit)
    small = tuple(sorted(r for r in found if r < limit))
    minimal = divides and all(pow(p, k // r, q) != 1 for r in small)
    return CitedDegree(divisor, k, divides, small, minimal)


@dataclass(frozen=True)
class Cost:
    """The cost of the best known attack on one curve, with its reasoning."""

    curve: str
    order_bits: int
    cofactor: int
    subgroup_bits: int
    security_bits: float
    rho_ops: int
    rho_additions: int
    rho_bits: float
    embedding_degree: int | None
    embedding_capped: bool
    anomalous: bool
    supersingular: bool
    notes: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, object]:
        return {
            "curve": self.curve,
            "order_bits": self.order_bits,
            "cofactor": self.cofactor,
            "subgroup_bits": self.subgroup_bits,
            "security_bits": self.security_bits,
            "rho_ops": self.rho_ops,
            "rho_additions": self.rho_additions,
            "rho_bits": self.rho_bits,
            "embedding_degree": self.embedding_degree,
            "embedding_capped": self.embedding_capped,
            "anomalous": self.anomalous,
            "supersingular": self.supersingular,
            "notes": list(self.notes),
            "caveat": CAVEAT,
        }

    def format(self) -> str:
        lines = [
            f"{self.curve}: subgroup order has {self.subgroup_bits} bits, cofactor {self.cofactor}",
            f"  rho: about 2^{self.rho_bits:g} additions, "
            f"or {self.rho_ops} group operations in ecdlp-lab's model",
            f"  security level: {self.security_bits:g} bits",
        ]
        if self.embedding_capped:
            lines.append(f"  embedding degree: more than {self.embedding_degree or 'the search limit'}")
        else:
            lines.append(f"  embedding degree: {self.embedding_degree}")
        lines.append(f"  anomalous (#E = p): {self.anomalous}")
        lines.append(f"  supersingular (t = 0): {self.supersingular}")
        lines.extend(f"  note: {note}" for note in self.notes)
        lines.append(f"  caveat: {CAVEAT}")
        return "\n".join(lines)


def cost(curve: Curve, mov_limit: int = DEFAULT_MOV_LIMIT) -> Cost:
    """The cost of the best known attack on `curve` in this model."""
    q = curve.n
    degree, capped = embedding_degree(curve.p, q, mov_limit)
    notes: list[str] = []
    if capped:
        notes.append(
            f"the embedding-degree search stopped at {mov_limit} without finding k; "
            "a complete answer needs the factorization of n - 1"
        )
    if curve.h > 1:
        notes.append(
            f"the cofactor {curve.h} means points outside the subgroup exist; a protocol "
            "must clear it or reject points not in the subgroup"
        )
    return Cost(
        curve=curve.name,
        order_bits=curve.curve_order.bit_length(),
        cofactor=curve.h,
        subgroup_bits=q.bit_length(),
        security_bits=round(math.log2(q) / 2, 1),
        rho_ops=rho_ops(q),
        rho_additions=rho_additions(q),
        rho_bits=rho_bits(q),
        embedding_degree=degree,
        embedding_capped=capped,
        anomalous=curve.curve_order == curve.p,
        supersingular=curve.trace == 0,
        notes=tuple(notes),
    )
