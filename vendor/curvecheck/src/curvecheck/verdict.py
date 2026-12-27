"""One curve, one verdict: what holds, what does not, and what was not checked.

A verdict is deliberately blunt about three different things, which are easy to
run together and should not be:

* what the curve's own parameters guarantee (the criteria that pass);
* what they do not (the criteria that fail, and why that matters);
* what this lab did not examine at all (implementations, side channels,
  quantum attacks, the honesty of the seed's author).

The last list is the one that makes the other two usable. A reader who is told
only that a curve "passes" will over-read it.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from . import criteria, ecdlp
from .criteria import Check, failures
from .curves import Curve
from .seed import SeedResult
from .seed import check as check_seed

#: Things no parameter check can settle, stated once and repeated per curve.
NOT_CHECKED = (
    "implementations: this lab judges curves, not code. Timing, fault and side-channel "
    "behaviour of a particular library is outside it, and that is where real ECC breaks",
    "the group order: taken from the standard and checked against Hasse, the base point's "
    "order and primality of n, but not recomputed by point counting at this size",
    "the seed's honesty: the derivation proves the coefficients follow from the seed; "
    "nothing can prove the seed's author did not search many seeds",
    "post-quantum attacks: Shor's algorithm breaks every curve here, and that is a property "
    "of the problem, not of any of these parameter sets",
    "new attacks: a curve that passes is a curve no published attack in this model beats",
)

#: What a reader should take away, per curve.
CONCLUSION = {
    "P-256": (
        "A sound 128-bit curve: every security criterion that can be computed here passes. "
        "What it lacks is provenance and shape. The seed cannot be shown to have been chosen "
        "honestly, so the parameters are manipulatable in SafeCurves' sense; there is no "
        "ladder and no complete addition law, so implementations must work harder to be safe. "
        "Nothing found here is a weakness in the curve itself."
    ),
    "P-384": (
        "A sound 192-bit curve on the same terms as P-256: the security criteria pass, the "
        "provenance and the shape do not. If you need NIST curves at a higher security level, "
        "this is the one; if you need the strongest set of properties, Curve25519 has them."
    ),
    "P-521": (
        "The strongest of the six against a classical attacker: 521-bit order, rho cost about "
        "2^260, embedding degree (n-1)/4 and a 461-bit prime in the twist. Its weaknesses are "
        "the same shape and provenance weaknesses as the other NIST curves. The one real "
        "P-521 vulnerability in wide circulation, the PuTTY nonce bias, is a bug in one "
        "signer and was fixed in PuTTY 0.81; it is not a property of the curve."
    ),
    "secp256k1": (
        "128-bit security, prime order, and the only one of the six whose CM discriminant is "
        "small: |D| = 3, which is what makes the GLV endomorphism available and what SafeCurves "
        "counts as a failure. Its rigidity is partial, and it has no ladder, no complete law "
        "and no Elligator map. For Bitcoin's use, which is signing with carefully implemented "
        "libraries, that has been an acceptable trade since 2009; it is not the curve to "
        "choose for a new protocol that wants the simplest safe implementation."
    ),
    "Curve25519": (
        "The only one of the six that meets every criterion SafeCurves checks: prime field, "
        "rigid parameters, prime subgroup order, twist secure, ladder-friendly, complete, and "
        "with an Elligator map. That is the whole argument for it, and it is a strong one: "
        "the curve makes a simple implementation a safe one."
    ),
    "Ed25519": (
        "The Edwards form of Curve25519, and it inherits every property that matters: same "
        "field, same prime subgroup, same twist. It adds a complete addition law by "
        "construction (d is a non-square), which is why signature code can be written without "
        "exceptional cases. The one thing to know is that its cofactor is 8, so protocols must "
        "handle points outside the prime subgroup."
    ),
}


@dataclass(frozen=True)
class Verdict:
    """Everything this lab has to say about one curve."""

    curve: str
    shape: str
    standard: str
    field_bits: int
    subgroup_bits: int
    cofactor: int
    seed: SeedResult
    cost: ecdlp.Cost
    checks: list[Check] = field(default_factory=list)
    conclusion: str = ""
    not_checked: tuple[str, ...] = NOT_CHECKED

    @property
    def passes(self) -> list[Check]:
        return [check for check in self.checks if check.status == criteria.PASS]

    @property
    def fails(self) -> list[Check]:
        return failures(self.checks)

    @property
    def partials(self) -> list[Check]:
        return [check for check in self.checks if check.status == criteria.PARTIAL]

    def to_dict(self) -> dict[str, object]:
        return {
            "curve": self.curve,
            "shape": self.shape,
            "standard": self.standard,
            "field_bits": self.field_bits,
            "subgroup_bits": self.subgroup_bits,
            "cofactor": self.cofactor,
            "seed": self.seed.to_dict(),
            "cost": self.cost.to_dict(),
            "checks": [check.to_dict() for check in self.checks],
            "summary": {
                "passed": [check.key for check in self.passes],
                "failed": [check.key for check in self.fails],
                "partial": [check.key for check in self.partials],
            },
            "conclusion": self.conclusion,
            "not_checked": list(self.not_checked),
        }

    def format(self) -> str:
        lines = [
            f"{self.curve} ({self.shape}, {self.standard})",
            f"  field {self.field_bits} bits, subgroup {self.subgroup_bits} bits, cofactor {self.cofactor}",
            "",
        ]
        lines.append(self.seed.format())
        lines.append("")
        lines.append(self.cost.format())
        lines.append("")
        lines.append("criteria")
        for check in self.checks:
            lines.append(f"  {check.status.upper():<13} {check.title}: {check.computed}")
            if check.cited:
                lines.append(f"                cited: {check.cited}")
        lines.append("")
        lines.append("verdict")
        lines.append(f"  {self.conclusion}")
        lines.append("")
        lines.append("what this lab did not check")
        for item in self.not_checked:
            lines.append(f"  - {item}")
        return "\n".join(lines)


def build(curve: Curve) -> Verdict:
    """Assemble the verdict for one curve."""
    return Verdict(
        curve=curve.name,
        shape=curve.shape,
        standard=curve.standard,
        field_bits=curve.field_bits,
        subgroup_bits=curve.order_bits,
        cofactor=curve.h,
        seed=check_seed(curve),
        cost=ecdlp.cost(curve),
        checks=criteria.run(curve),
        conclusion=CONCLUSION[curve.name],
    )
