# Seed rigidity: does the curve follow from the seed?

This is the check the 1997 argument turns on, and it is the one that can be settled outright.

FIPS 186-4 prints, for each NIST prime curve, a 160-bit seed, an intermediate value `c`, and a
coefficient `b` satisfying `b^2 c = -27 (mod p)`. The seed is an input to a procedure published in
ANSI X9.62; the procedure is deterministic; so either the published `b` comes out of it or it does
not. No trust is required, only arithmetic.

## The procedure

With `t` the bit length of `p`, `s = floor((t-1)/160)` and `v = t - 160 s`:

1. Compute `h = SHA-1(SEED)` and let `c0` be the `v` rightmost bits of `h`.
2. Let `w0` be the bit string of length `v` obtained by setting the leftmost bit of `c0` to 0.
3. Let `z` be the integer whose binary expansion is the seed.
4. For `i` from 1 to `s`: let `s_i` be the 160-bit expansion of `(z + i) mod 2^160`, and let
   `w_i = SHA-1(s_i)`.
5. Concatenate `w = w0 || w1 || ... || ws`.
6. Let `c` be the integer whose binary expansion is `w`.

The curve is accepted when `b^2 c = a^3 (mod p)`, which for `a = -3` is the `b^2 c = -27` relation
FIPS prints.

**Step 2 is the step that costs people a day.** Without clearing that one bit, the derivation does
not reproduce the published `c` for P-192, P-256 or P-384, whose SHA-1 output has that bit set, and
a checker that gets it wrong reports a false "does not derive" for them. For P-224 and P-521 the
bit is already 0, so skipping the step changes nothing there; that is why a checker tested only on
P-521 can carry the bug unnoticed, and why the test suite checks all five. This lab's implementation is pinned by all five vectors,
including P-192 and P-224, which are outside the lab's scope and exist in the test suite only to
keep the procedure honest.

## What the lab reports

For each curve with a seed:

- the derived `c` beside the published one;
- both roots of `b^2 = -27/c`, which one the standard published, and that the published `b` is
  one of them;
- whether `b^2 c = -27 (mod p)` holds.

For each curve without one, it says so, and why: secp256k1's parameters were not generated from a
seed, and Curve25519 and Ed25519 are rigid by construction instead — every choice is the smallest
or simplest that meets a documented criterion.

## What this proves, and what it does not

It proves the coefficients follow from the seed. It does **not** prove the seed was chosen
honestly: a generator could have searched many seeds and kept one whose curve had a property only
they knew. That is exactly SafeCurves' distinction between *rigid* and *manipulatable*, and it is
why this lab marks the NIST curves as failing the rigidity criterion while confirming their
derivation.

The two findings are compatible, and both are true:

- the derivation reproduces: the constants are not arbitrary;
- the seed is unexplained: the constants could still have been selected.

## Try it

```
curvecheck seed P-521
curvecheck seed secp256k1
```

The second prints one line explaining that there is no seed to check, which is itself the answer.
