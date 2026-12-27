"""How many bits an observation can carry, and what that does to an attack.

One class of attack against elliptic-curve keys works by learning a residue: a
protocol leaks which of m possible outcomes occurred, and each outcome rules out
some fraction of the possible secret keys. The ceiling on that attack is
information theory, not implementation: an observation with m equally likely
outcomes carries at most log2(m) bits, and no amount of cleverness recovers more
from that observation.

That ceiling is the honest way to size the attack. If a cofactor gives 34,905
outcomes, the most any single observation can reveal is log2(34,905) = 15.09
bits. Against a 521-bit curve whose rho cost is 2^260, and remembering that the
rho cost is a square root (so a key space cut by 2^15 lowers the exponent by
7.5), that leaves about 2^253. This module computes that arithmetic instead of
asserting it, for any cofactor, and shows how the remaining cost compares with
the curve's own strength.
"""

from __future__ import annotations

import math
from dataclasses import dataclass

from . import ecdlp
from .curves import Curve


def bits_from_outcomes(m: int) -> float:
    """The most a single observation with m outcomes can reveal, in bits.

    This is the entropy of a uniform distribution over m outcomes: log2(m). It
    is a ceiling, not an estimate. Correlated or non-uniform outcomes carry
    less, never more.
    """
    if m < 1:
        raise ValueError("an observation needs at least one possible outcome")
    if m == 1:
        return 0.0
    return round(math.log2(m), 2)


@dataclass(frozen=True)
class Bound:
    """What one observation with m outcomes does to a curve's attack cost."""

    curve: str
    outcomes: int
    bits: float
    base_bits: float
    remaining_bits: float
    fraction_of_key: float
    note: str

    def to_dict(self) -> dict[str, object]:
        return {
            "curve": self.curve,
            "outcomes": self.outcomes,
            "bits_learned": self.bits,
            "rho_bits_before": self.base_bits,
            "rho_bits_after": self.remaining_bits,
            "bits_learned_as_fraction_of_order": self.fraction_of_key,
            "note": self.note,
        }

    def format(self) -> str:
        return (
            f"{self.curve}: {self.outcomes} outcomes reveal at most {self.bits:g} bits; "
            f"rho cost falls from 2^{self.base_bits:g} to 2^{self.remaining_bits:g} "
            f"({self.note})"
        )


def residue_bound(curve: Curve, outcomes: int) -> Bound:
    """The rho cost of `curve` after an observation with `outcomes` outcomes.

    The remaining work is the same square-root attack on a key space reduced by
    2^bits, so the exponent drops by bits/2: rho cost is a square root.

    The key lives in a group of n elements, so no observation can reveal more
    than log2(n) bits about it: with more outcomes than keys the extra outcomes
    carry nothing. The bits learned are capped there, and the remaining cost
    never goes below one operation (2^0), which is a key that is already known.
    """
    learned = min(bits_from_outcomes(outcomes), round(math.log2(curve.n), 2))
    base = ecdlp.rho_bits(curve.n)
    remaining = max(0.0, round(base - learned / 2, 1))
    order_bits = curve.n.bit_length()
    fraction = round(min(1.0, learned / order_bits), 6)
    if remaining == 0:
        note = "the observation pins the key down: nothing is left to search"
    elif remaining >= 100:
        note = "still far beyond any feasible computation"
    elif remaining >= 80:
        note = "still beyond any feasible computation, but closer than it was"
    else:
        note = "this would matter, and is why small curves are not used"
    return Bound(
        curve=curve.name,
        outcomes=outcomes,
        bits=learned,
        base_bits=base,
        remaining_bits=remaining,
        fraction_of_key=fraction,
        note=note,
    )


def table(curve: Curve, outcome_counts: tuple[int, ...] = (2, 8, 1000, 34_905)) -> list[Bound]:
    """The bound for a few plausible cofactors, including the one in circulation."""
    return [residue_bound(curve, count) for count in outcome_counts]


def format_table(curve: Curve, outcome_counts: tuple[int, ...] = (2, 8, 1000, 34_905)) -> str:
    lines = [
        f"{curve.name}: what an m-outcome observation can reveal, and what it buys",
        "  m outcomes   bits learned   rho before   rho after   note",
    ]
    for bound in table(curve, outcome_counts):
        lines.append(
            f"  {bound.outcomes:>10}   {bound.bits:>12.2f}   2^{bound.base_bits:<9g} "
            f"2^{bound.remaining_bits:<9g} {bound.note}"
        )
    lines.append(
        "  the ceiling is log2(m): no attack recovers more than that from one observation, "
        "and the rho cost only halves the exponent for every two bits"
    )
    return "\n".join(lines)
