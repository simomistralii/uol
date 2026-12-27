<p align="center">
  <img src="docs/assets/banner.svg" alt="curvecheck: P-521's seed flows through SHA-1 into its coefficient, and six curves are scored against thirteen criteria" width="100%">
</p>

<p align="center">
  <a href="https://github.com/simomistralii/curvecheck/actions/workflows/ci.yml"><img alt="tests" src="https://github.com/simomistralii/curvecheck/actions/workflows/ci.yml/badge.svg"></a>
  <a href="https://github.com/simomistralii/curvecheck/actions/workflows/codeql.yml"><img alt="CodeQL" src="https://github.com/simomistralii/curvecheck/actions/workflows/codeql.yml/badge.svg"></a>
  <a href="LICENSE"><img alt="License: MIT" src="https://img.shields.io/badge/license-MIT-blue"></a>
  <img alt="Python 3.10 to 3.13" src="https://img.shields.io/badge/python-3.10%20%E2%80%93%203.13-2a6db2">
  <img alt="Dependencies: standard library only" src="https://img.shields.io/badge/dependencies-stdlib%20only-22c79a">
  <img alt="selftest: 38 published answers" src="https://img.shields.io/badge/selftest-38%20published%20answers-3ad1e6">
  <img alt="Typed" src="https://img.shields.io/badge/typing-mypy%20clean-2a6db2">
</p>

<p align="center">
  <a href="#what-it-finds">What it finds</a> ·
  <a href="#the-seed-in-four-hashes">The seed</a> ·
  <a href="#what-an-attack-costs">Attack cost</a> ·
  <a href="#install-and-run">Install and run</a> ·
  <a href="#reproducible-by-construction">Reproducible</a> ·
  <a href="#what-this-lab-does-not-do">Limits</a>
</p>

# curvecheck

Curve forensics for elliptic curves. For each curve it answers three questions with the
working shown:

1. **Do the parameters follow from the documented seed?** Re-derive them with the published
   SHA-1 procedure and compare against the constants the standard prints.
2. **Does the curve meet the criteria that make a discrete-log curve safe to implement?**
   Prime field, prime-order subgroup, Pollard's rho cost, embedding degree, twist security,
   CM discriminant, rigidity, ladder-friendliness, complete formulas, indistinguishability.
3. **What should a reader conclude?** A verdict in plain words, per curve, with what the lab
   did not check listed beside it.

```console
$ curvecheck seed P-256
P-256: seed c49d360886e704936a6678e1139d26b7819f7e90
  t = 256 bits, s = 1, v = 96
  c derived    = 7efba1662985be9403cb055c75d4f7e0ce8d84a9c5114abcaf3177680104fa0d
  c published  = 7efba1662985be9403cb055c75d4f7e0ce8d84a9c5114abcaf3177680104fa0d
  c matches    = True
  b published  = 5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b (smaller root)
  b is a root  = True
  b^2 c = -27  = True
  verdict: the coefficients follow from the seed
```

| | |
| --- | --- |
| **Curves** | NIST P-256, P-384 and P-521, secp256k1, Curve25519 and Ed25519 |
| **Criteria** | thirteen per curve, each marked *computed* or *cited*, after SafeCurves |
| **Referee** | the constants FIPS 186-4, SEC 2, RFC 7748 and RFC 8032 print, and SafeCurves' published invariants |
| **Dependencies** | none: primality, square roots, factoring and point arithmetic are written out in two modules of under 400 lines |
| **Runs on** | Python 3.10 to 3.13, offline; the full report takes about 1.3 s |

## Why this exists

In December 2026 a post went around claiming that an NSA backdoor in the NIST P-521 curve was
"confirmed", that it went back to 1997, and that P-curve cryptography was therefore unsafe. It
arrived as screenshots of terminal output, with no paper and no attack.

A claim like that is not settled by opinion, and it is not settled by dismissing the person who
made it. It is settled by arithmetic, which anyone can repeat: either the published coefficients
come out of the published seed, or they do not; either the embedding degree is small, or it is
not; either the twist has a large prime factor, or it does not.

So this lab does what SafeCurves did, on the curves the post names, and publishes the working.
It also checks the post's *other* claims, the ones about defects in FIPS 186-5 and SP 800-186,
because several of those are true — and separating the true errata from the unsupported backdoor
claim is the whole point. See [`docs/p521-claim.md`](docs/p521-claim.md) and
[`docs/standards-errata.md`](docs/standards-errata.md).

**This is a defensive evaluation in the tradition of SafeCurves.** It computes what can be
computed, cites what cannot, and says which is which. Nothing here breaks a curve, and nothing
here proves one safe.

**What it does, and does not do.** It re-derives each curve's parameters from its published seed,
scores them against the SafeCurves criteria, and prints what the best known attack on each curve
would cost in group operations (2^125 to 2^260 at these sizes). It ships no attack: no key is
recovered at any real size, and a strong verdict means no published attack in that cost model
beats the generic bound, not that the curve is proven safe.

## What it finds

<p align="center">
  <img src="docs/assets/verdict-matrix.svg" alt="Verdict matrix: thirteen criteria for six curves. Curve25519 and Ed25519 pass all thirteen; the NIST curves fail rigidity, ladder, completeness and indistinguishability; secp256k1 fails the discriminant, ladder, completeness and indistinguishability; P-521's discriminant is partial." width="100%">
</p>

<!-- generated from the report's summary table; tests/test_readme.py keeps it current -->
| curve | field | eqn | base | rho | mov | disc | rigid | ladder | twist | compl | ind | anom | super |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| P-256 | pass | pass | pass | pass | pass | pass | **FAIL** | **FAIL** | pass | **FAIL** | **FAIL** | pass | pass |
| P-384 | pass | pass | pass | pass | pass | pass | **FAIL** | **FAIL** | pass | **FAIL** | **FAIL** | pass | pass |
| P-521 | pass | pass | pass | pass | pass | part | **FAIL** | **FAIL** | pass | **FAIL** | **FAIL** | pass | pass |
| secp256k1 | pass | pass | pass | pass | pass | **FAIL** | pass | **FAIL** | pass | **FAIL** | **FAIL** | pass | pass |
| Curve25519 | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass |
| Ed25519 | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass |
<!-- end generated -->

`part` means partial: the value is cited, and checked here only as far as pure Python reaches.
For P-521's discriminant that is the small factor; the rest of the factorization is cited.

Read the failures as what they are. The NIST curves fail *rigidity* — their coefficients come
from an unexplained 160-bit seed, which this lab reproduces but cannot show was chosen honestly —
and they fail *ladder* and *completeness*, which are properties of the short-Weierstrass shape.
secp256k1 fails the discriminant check because its CM discriminant is -3, which is what gives it
the GLV speedup. Not one of those is a backdoor, and every one of them is a reason to prefer
Curve25519 for a new protocol rather than a reason to call P-521 broken.

## The seed in four hashes

<p align="center">
  <img src="docs/assets/seed-derivation.svg" alt="The X9.62 derivation for P-521: one 41-bit block from SHA-1 of the seed with its top bit cleared, and three 160-bit SHA-1 blocks of seed+1, seed+2 and seed+3, concatenate to the 521-bit c that FIPS 186-4 prints; the published b satisfies b squared times c equals minus 27 mod p." width="100%">
</p>

This is the check the 1997 argument turns on. FIPS 186-4 prints a seed, an intermediate value
`c`, and a coefficient `b` for each NIST curve. ANSI X9.62's procedure turns the seed into `c`
deterministically, and `b` must then satisfy `b^2 c = -27 (mod p)`. The lab runs the procedure
and gets the published `c` for all five NIST prime curves, P-192 and P-224 included as extra
vectors. Step 2 of the procedure clears one bit; a checker that skips it reports a false
"does not derive" for P-192, P-256 and P-384 (for P-224 and P-521 that bit is already 0), and
the test suite pins that step.

What it shows, and what it cannot: the coefficients follow from the seed. Nothing can show the
seed was not chosen from many.

## What an attack costs

<p align="center">
  <img src="docs/assets/attack-cost.svg" alt="Pollard's rho cost on a log2 scale: P-256 2^127.8, P-384 2^191.8, P-521 2^260.3, secp256k1 2^127.8, Curve25519 and Ed25519 2^125.8, all well past SafeCurves' floor of an order of at least 2^200." width="100%">
</p>

The same cost model as [ecdlp-lab](https://github.com/simomistralii/ecdlp-lab): Pohlig-Hellman to
the largest prime factor, then Pollard's rho at `0.886 sqrt(n)` additions, which is the figure
SafeCurves quotes. The structural shortcuts are checked separately: the embedding degree (no
`k <= 10,000`, and the cited exact `k` reproduced, including that no prime below a million
divides it down), anomalous curves, and supersingular ones.

`curvecheck bound` sizes a different attack, the one where a protocol leaks which of `m`
outcomes occurred. One observation carries at most `log2(m)` bits, and never more than the key
itself:

```console
$ curvecheck bound P-521 --outcomes 34905
P-521: 34905 outcomes reveal at most 15.09 bits; rho cost falls from 2^260.3 to 2^252.8 (still far beyond any feasible computation)
```

## Install and run

curvecheck is on PyPI:

```
pip install curvecheck
curvecheck report                 # the whole evaluation
curvecheck report --format markdown  # the verdict table as Markdown
curvecheck curve P-521            # one curve, in full
curvecheck seed P-521             # the seed derivation, step by step
curvecheck cost P-521             # what the best known attack costs
curvecheck claim                  # the P-521 claim, statement by statement
curvecheck errata                 # the cited standard defects, checked
curvecheck bound P-521            # what an m-outcome observation can reveal
curvecheck selftest               # published answers, checked offline
curvecheck sources                # every cited source, with its URL
curvecheck curves                 # the six curves, one line each
```

`report`, `curve`, `seed`, `cost`, `claim`, `errata` and `bound` also print JSON with `--json`, and `report` prints a Markdown table with `--format markdown`. Curves can be named by alias
(`secp256r1`, `p256`, `edwards25519`), in any case.

Or from a checkout, with no install:

```
python -m curvecheck report
```

Everything is offline, has no dependencies outside the standard library, and takes about a
second.

## Reproducible by construction

- `curvecheck selftest` checks 38 published answers from inside the package: the SHA-1
  derivation against the `c` values FIPS 186-4 prints for all five NIST prime curves, `b^2 c = -27`
  for the three in scope, `n * G = O` for all six, the rho costs SafeCurves publishes, the cited
  embedding degrees, the P-521 twist factorization, the published secp256k1 `2G`, a hand-worked
  small-curve doubling, and a known strong pseudoprime that primality must reject.
- `curvecheck report` is deterministic: CI generates it twice and compares the bytes.
- `docs/sources.md`, `docs/results.md`, `docs/standards-errata.md` and the four figures in
  `docs/assets/` are generated from the code (`python tools/generate_docs.py`,
  `python tools/figures.py`), and CI fails if any of them is stale. So does the table above.
- The test suite runs the package's own numbers against published values, and the errata
  reproductions against the standards' own procedures.
- The end-to-end tests run every command above as a separate process from outside the
  checkout, and CI runs them again against the built wheel, so a pass is a pass for what gets
  installed.

## What this lab does not do

- **It does not break anything.** No key is recovered at any real size, and the cost model says
  why: 2^125 to 2^260 group operations.
- **It does not audit implementations.** Timing, fault and side-channel behaviour of a library
  is outside it — and that is where real ECC breaks. The one documented P-521 vulnerability in
  circulation, PuTTY's nonce bias (CVE-2024-31497), is included as an implementation flaw, not a
  curve property.
- **It does not recompute group orders by point counting** at these sizes. It checks the
  published order against Hasse's bound, the base point's order, and primality.
- **It does not prove the seed's author honest.** It proves the coefficients follow from the
  seed. Nothing can prove the seed was not chosen from many.
- **It says nothing about post-quantum security.** Shor's algorithm breaks all six, and that is
  a property of the problem, not of any parameter set.

<details>
<summary><strong>Layout</strong></summary>

```
src/curvecheck/
  field.py       arithmetic in a prime field, primality, square roots, factoring
  points.py      short Weierstrass, Montgomery and Edwards point arithmetic
  curves.py      the six curves, every constant traced to a standard
  seed.py        the X9.62 seed procedure, and whether the coefficients follow from it
  ecdlp.py       the cost of the best known attack (the model from ecdlp-lab)
  criteria.py    the SafeCurves criteria, computed or cited, per curve
  verdict.py     one curve's verdict, in plain words
  report.py      the whole report, text and JSON
  claims.py      the P-521 claim, statement by statement
  standards.py   the cited defects in FIPS 186-5 and SP 800-186, checked
  bounds.py      what an m-outcome observation can reveal, and what it buys
  sources.py     every cited source, with its URL and its use
  selftest.py    published answers, checked offline
  cli.py         the command line
docs/            methodology, criteria, the seed procedure, the claim, the errata, sources
docs/assets/     the figures above, generated
tools/           the docs and figure generators
tests/           unit, regression, README and end-to-end tests
```

</details>

<details>
<summary><strong>Documentation</strong></summary>

- [`docs/methodology.md`](docs/methodology.md): what is computed, what is cited, and why
- [`docs/criteria.md`](docs/criteria.md): the thirteen criteria and their thresholds
- [`docs/seed-derivation.md`](docs/seed-derivation.md): the X9.62 procedure, step by step
- [`docs/p521-claim.md`](docs/p521-claim.md): the P-521 claim, statement by statement
- [`docs/standards-errata.md`](docs/standards-errata.md): the cited defects, checked (generated)
- [`docs/results.md`](docs/results.md): the full report (generated)
- [`docs/sources.md`](docs/sources.md): every source, with its URL (generated)

</details>

## Contributing

See [`CONTRIBUTING.md`](CONTRIBUTING.md). The short version: every number in the report must
either be computed in the package or cited with a URL, and the selftest must pass.

## Licence

MIT. The cost model in `ecdlp.py` is adapted from
[ecdlp-lab](https://github.com/simomistralii/ecdlp-lab) by the same author, so the two labs
agree about what an attack costs.
