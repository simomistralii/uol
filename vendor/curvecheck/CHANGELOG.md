# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.1] - 2026-12-20

### Fixed

- `is_prime` treated Miller-Rabin with the twelve primes 2 to 37 as a proof below 3.3e24, but that
  bound needs a thirteenth base, 41. The composite psi_12 = 318665857834031151167461 was reported
  prime, and `factor_trial` would fold it in as a prime factor. The limit constant was also one
  digit off psi_13.
- The SP 800-186 E.3 transcription in `standards.py` squared the exponent instead of t, so it
  returned wrong roots for almost every input it is meant to handle. The erratum it supports
  (no root reported for 0) still holds with the transcription fixed, and is now tested on every
  residue of eight primes.
- `curvecheck bound` with more outcomes than keys reported a negative rho cost; the bits learned
  are now capped at log2(n).
- The seed report labelled a `b` that is not a root as "larger root".
- The Curve25519 `n * G` check read x = 0 as the identity, which the order-two point (0, 0) also
  gives; it now reads Z.
- A negative scalar sent double-and-add into an endless loop; it is refused. `sqrt_mod` with an
  even modulus looped forever; it is refused.
- The `field` row said "passes Miller-Rabin" even when it failed, and the `transfer` row stayed a
  pass when the cited embedding degree did not reproduce.
- CLI: `--outcomes 0` or a negative value printed a traceback; unknown-curve errors were wrapped
  in quotes; `report P-256 p256` printed the curve twice; a closed pipe could raise.
- The selftest's "hand computation" and secp256k1 doubling checks now compare against the exact
  values instead of only checking the result is on the curve.
- Erratum wording: the B.2.4 probability is about 1/n, not 2^-n; the B-571 count no longer counts
  the leading group as malformed. The secp256k1 verdict said "15 years"; Bitcoin has used it since
  2009.
- The docs said that skipping step 2 of the X9.62 procedure breaks the derivation for all five NIST
  curves; it breaks it for P-192, P-256 and P-384 only, because for P-224 and P-521 the cleared bit is
  already 0. A test now pins which.
- The README said `pip install curvecheck`, but the package is not on PyPI; it now installs from
  GitHub. It also said CI checks the generated docs, which CI did not run; it does now.

### Added

- The cited embedding degrees are now checked for minimality as well: `p^(k/r) != 1 mod n` for
  every prime `r` below a million dividing `k`.
- `curvecheck --version`.
- `curvecheck report --format markdown` prints the verdict table as a Markdown table (contributed
  in #9 by HarshavardhanreddyR).
- A test that flipping one bit of `b` breaks the seed derivation and the `b^2 c = -27` invariant
  (contributed in #8 by Divyanshgupta2580).
- End-to-end tests that run every command from outside the checkout, as the module and as the
  console script, with bad input, and again in CI against the built wheel.
- Generated figures (`tools/figures.py`): an animated banner, the verdict matrix, the attack-cost
  chart and the P-521 seed derivation, each drawn from the code and checked for staleness.
- README tests: the summary table, the console blocks and the counts must match the code.
- CodeQL, Dependabot, issue and pull request templates.

### Changed

- The README's timing claim is the measured number, not a rounded one, and the banner figure is
  laid out so the P-521 chip and the curve caption are not clipped.

## [0.1.0] - 2026-12-20

First release.

### Added

- Six curves: NIST P-256, P-384, P-521, secp256k1, Curve25519, Ed25519, with every constant
  traced to the standard that publishes it.
- Seed rigidity: the ANSI X9.62 SHA-1 derivation, implemented from the procedure and checked
  against the `c` values FIPS 186-4 prints for all five NIST prime curves, including P-192 and
  P-224 as extra vectors. Reports whether the published coefficients follow from the published
  seed, both roots of `b^2 = -27/c`, and which root the standard published.
- Thirteen criteria per curve: prime field, non-singular equation, base point and subgroup
  order, Pollard's rho cost, embedding degree (with the cited exact value checked), CM
  discriminant (with the cited factorization multiplied out), rigidity, ladder-friendliness,
  twist security, complete formulas, indistinguishability, anomalous curves, supersingular
  curves. Each row says whether it was computed or cited.
- The ECDLP cost model from ecdlp-lab, reused rather than reinvented: Pohlig-Hellman to the
  largest prime factor, rho at `sqrt(pi q / 2)` group operations, plus the `0.886 sqrt(n)`
  addition count SafeCurves publishes so the numbers can be compared with its tables.
- A verdict per curve in plain words, with a per-curve list of what the lab did not check.
- `curvecheck claim`: the December 2026 P-521 backdoor claim broken into seven statements, each
  checked, with what would change the answer.
- `curvecheck errata`: eight cited defects in FIPS 186-5 and SP 800-186, checked against the
  documents. Five confirmed (four of them by running the printed procedure), two confirmed as
  formatting-only, one not found at the cited location.
- `curvecheck bound`: the information-theoretic ceiling on a residue-recovery attack, computed
  for any cofactor, including the 34,905-outcome case in circulation.
- `curvecheck selftest`: 34 published answers checked offline.
- A deterministic report, in text and JSON, and generated documentation that CI checks for
  staleness.

### Notes

- The lab is defensive. It recovers no keys and claims no breaks, and its README says so.
- P-521 is not in SafeCurves' own table; where the lab classifies it, it says the classification
  is its application of SafeCurves' definition rather than a published verdict.
