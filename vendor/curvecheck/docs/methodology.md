# Methodology

## The rule

**Every number in the report is either computed in this package or cited with a URL.**

That rule is enforced by the shape of the code, not by discipline alone:

- each `Check` records `how`: "computed", "cited", or "computed against a cited factorization";
- each `Check` names its sources, and `tests/test_criteria.py` fails if a source key is missing
  from `sources.py`;
- `docs/sources.md` is generated from `sources.py`, so the page cannot drift from the code;
- `docs/results.md` is generated from the report, and CI fails if either file is stale.

## Computed versus cited

Some things are cheap to compute exactly at these sizes: primality, `n * G = O`, `p^k = 1 mod n`
for a single k, twist orders via `p + 1 + t` and trial division, the CM discriminant, the seed
derivation. Those are computed.

Some things are not cheap in pure Python: factoring a 521-bit `n - 1` to prove an embedding degree
minimal, or proving a factorization of a 523-bit discriminant. Those are cited, and then checked as
far as they can be:

- the cited embedding degree `k = (n-1)/d` is confirmed by computing `p^k mod n`, which must be 1,
  and then `p^(k/r) mod n`, which must not be 1, for every prime `r` below a million that divides
  `k`: so the true degree is either `k` or smaller than `k / 10^6`, and only the large factors of `k`
  are left to the citation;
- the cited discriminant factorization is multiplied out, every factor is tested for primality, and
  the quotient with the order discriminant is checked to be a perfect square;
- the P-521 twist factorization is reconstructed: the published small factors are divided out and
  the remainder is tested for primality (it is a 461-bit prime).

Where a check cannot be completed, it is marked `partial` and says what would finish it. It never
becomes a pass.

## The cost model

`ecdlp.py` is adapted from [ecdlp-lab](https://github.com/simomistralii/ecdlp-lab) by the same
author, so the two labs agree about what an attack costs:

1. Pohlig–Hellman reduces the problem to the largest prime factor of the order. Every curve here has
   a prime order or a prime subgroup, so there is nothing to gain.
2. Pollard's rho on a group of prime order `q` needs about `sqrt(pi q / 2)` group operations, which
   is what `curvecheck cost` prints.
3. Two structural shortcuts are checked rather than assumed: an anomalous curve (order equal to p)
   falls in linear time, and a small embedding degree moves the problem to a finite field.

For comparability with SafeCurves' published tables, the report also prints the `0.886 sqrt(n)`
addition count SafeCurves uses. The two differ by a constant and both are named, rather than
picking one and calling the other wrong.

## Determinism

Every check is deterministic. Below 3.3 * 10^24, Miller-Rabin with the thirteen primes 2 to 41 is a
proof (the bound is psi_13, OEIS A014233); twelve bases would not be, because psi_12 =
318665857834031151167461 is composite and passes all twelve, and the selftest checks that it is
rejected. Primality above the deterministic bound uses bases
derived from the number itself, so the same number gets the same answer on every machine. CI
generates the report twice and compares the bytes.

## What the lab does not do

- No key recovery, at any size.
- No implementation audit: timing, faults, side channels. That is where real ECC breaks, and it is
  a different discipline.
- No point counting at real sizes.
- No claim about post-quantum security.
- No attempt to prove a seed's author honest, which is not a computation.
