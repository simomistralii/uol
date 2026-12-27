"""Re-deriving a curve's coefficients from its published seed.

This is the check the whole 1997 argument turns on. FIPS 186-4 prints, for each
NIST prime curve, a 160-bit seed, an intermediate value c, and a coefficient b
satisfying ``b^2 c = -27 (mod p)``. The seed is an input to a procedure
published in ANSI X9.62; the procedure is deterministic; so either the published
b comes out of it or it does not. No trust is required, only arithmetic.

The procedure, as X9.62 states it and as implemented below:

1. ``h = SHA-1(SEED)`` and let ``c0`` be the ``v`` rightmost bits of h.
2. Let ``w0`` be the bit string of length v obtained by setting the leftmost bit
   of ``c0`` to 0.
3. Let z be the integer whose binary expansion is the seed.
4. For i from 1 to s: let ``s_i`` be the 160-bit expansion of
   ``(z + i) mod 2^160``, and let ``w_i = SHA-1(s_i)``.
5. Concatenate ``w = w0 || w1 || ... || ws``.
6. Let c be the integer whose binary expansion is w.

Here ``t`` is the bit length of p, ``s = floor((t-1)/160)`` and ``v = t - 160 s``.
A curve is accepted when ``b^2 c = a^3 (mod p)``, which for a = -3 is the
``b^2 c = -27`` relation FIPS prints.

Step 2 is the step that costs people a day: without clearing that one bit, the
derivation does not reproduce the published c for P-192, P-256 or P-384, whose
SHA-1 output has the bit set, and a checker that gets it wrong reports a false
"does not derive" for them (for P-224 and P-521 the bit is already 0). This
module is tested against the published c for all five, including the two curves
outside this lab's scope, so the implementation is pinned by more vectors than
the lab uses.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass

from .curves import Curve
from .field import sqrt_mod

HASH_BITS = 160


def derive_c(seed: int, p: int) -> tuple[int, list[bytes], int, int, int]:
    """Derive c from the seed, returning it with the working needed to show it.

    Returns ``(c, hashes, t, s, v)``: the integer c, the SHA-1 outputs w0..ws,
    and the three parameters that decide how the bit string is cut.
    """
    if seed < 0 or seed >= 1 << HASH_BITS:
        raise ValueError("the seed must be a 160-bit value")
    t = p.bit_length()
    s = (t - 1) // HASH_BITS
    v = t - HASH_BITS * s
    if v < 1:
        raise ValueError("degenerate field size for this procedure")

    hashes: list[bytes] = []
    first = hashlib.sha1(seed.to_bytes(20, "big")).digest()
    hashes.append(first)
    c0 = int.from_bytes(first, "big") & ((1 << v) - 1)
    w0 = c0 & ((1 << (v - 1)) - 1)  # step 2: clear the leftmost bit
    value = w0 << (HASH_BITS * s)
    for i in range(1, s + 1):
        z_i = (seed + i) % (1 << HASH_BITS)
        w_i = hashlib.sha1(z_i.to_bytes(20, "big")).digest()
        hashes.append(w_i)
        value |= int.from_bytes(w_i, "big") << (HASH_BITS * (s - i))
    return value, hashes, t, s, v


def derive_b_roots(c: int, p: int) -> tuple[int, int] | None:
    """The two roots of b^2 = -27 / c (mod p), or None when there are none.

    There are two roots whenever -27/c is a nonzero square, and choosing between
    them is a free bit the seed does not decide: the two curves they define are
    quadratic twists of each other. That is stated as a finding rather than
    hidden, and it is why the check below also reports which root the standard
    published.
    """
    if c % p == 0:
        return None
    target = -27 * pow(c % p, -1, p) % p
    return sqrt_mod(target, p)


@dataclass(frozen=True)
class SeedResult:
    """What the seed check found for one curve."""

    curve: str
    applicable: bool
    reason: str = ""
    seed: int | None = None
    c: int | None = None
    c_published: int | None = None
    c_matches: bool | None = None
    t: int = 0
    s: int = 0
    v: int = 0
    b_published: int | None = None
    b_roots: tuple[int, int] | None = None
    b_is_a_root: bool | None = None
    root_choice: str = ""
    relation_holds: bool | None = None

    @property
    def derives(self) -> bool | None:
        """True when the published coefficients come out of the published seed."""
        if not self.applicable:
            return None
        if self.c_matches is False or self.b_is_a_root is False:
            return False
        if self.c_matches and self.b_is_a_root:
            return True
        return None

    def to_dict(self) -> dict[str, object]:
        return {
            "curve": self.curve,
            "applicable": self.applicable,
            "reason": self.reason,
            "derives": self.derives,
            "seed": None if self.seed is None else f"{self.seed:040x}",
            "t": self.t,
            "s": self.s,
            "v": self.v,
            "c_derived": None if self.c is None else f"{self.c:x}",
            "c_published": None if self.c_published is None else f"{self.c_published:x}",
            "c_matches": self.c_matches,
            "b_published": None if self.b_published is None else f"{self.b_published:x}",
            "b_roots": None
            if self.b_roots is None
            else [f"{self.b_roots[0]:x}", f"{self.b_roots[1]:x}"],
            "b_is_a_root": self.b_is_a_root,
            "root_choice": self.root_choice,
            "relation_holds": self.relation_holds,
        }

    def format(self) -> str:
        if not self.applicable:
            return f"{self.curve}: no seed to check ({self.reason})"
        lines = [
            f"{self.curve}: seed {self.seed:040x}",
            f"  t = {self.t} bits, s = {self.s}, v = {self.v}",
            f"  c derived    = {self.c:0{(self.t + 3) // 4}x}" if self.c is not None else "",
        ]
        if self.c_published is not None:
            lines.append(f"  c published  = {self.c_published:0{(self.t + 3) // 4}x}")
        lines.append(f"  c matches    = {self.c_matches}")
        if self.b_roots is not None:
            which = self.root_choice or "neither root"
            lines.append(f"  b published  = {self.b_published:x} ({which})")
            lines.append(f"  b is a root  = {self.b_is_a_root}")
            lines.append(f"  b^2 c = -27  = {self.relation_holds}")
        verdict = {True: "the coefficients follow from the seed", False: "they do not", None: "undecided"}[
            self.derives
        ]
        lines.append(f"  verdict: {verdict}")
        return "\n".join(line for line in lines if line)


def check(curve: Curve) -> SeedResult:
    """Run the seed derivation for one curve."""
    if curve.seed is None:
        return SeedResult(
            curve=curve.name,
            applicable=False,
            reason="this curve has no published seed: its parameters were not generated from one",
        )
    if curve.b is None or curve.p is None:
        return SeedResult(curve=curve.name, applicable=False, reason="no short Weierstrass coefficient")
    c, _, t, s, v = derive_c(curve.seed, curve.p)
    roots = derive_b_roots(c, curve.p)
    is_root = None if roots is None else curve.b in roots
    relation = (curve.b * curve.b * c + 27) % curve.p == 0
    choice = ""
    if roots is not None and curve.b in roots:
        choice = "smaller root" if curve.b == min(roots) else "larger root"
    return SeedResult(
        curve=curve.name,
        applicable=True,
        seed=curve.seed,
        c=c,
        c_published=curve.c_published,
        c_matches=None if curve.c_published is None else c == curve.c_published,
        t=t,
        s=s,
        v=v,
        b_published=curve.b,
        b_roots=roots,
        b_is_a_root=is_root,
        root_choice=choice,
        relation_holds=relation,
    )
