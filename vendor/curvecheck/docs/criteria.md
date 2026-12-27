# The criteria

Thirteen checks per curve. Each says whether the answer was **computed** here or **cited** from a
source, and each names its sources. The structure follows SafeCurves.

| key | what it asks | how |
| --- | --- | --- |
| `field` | is the field a prime field? | computed: Miller-Rabin on p |
| `equation` | is the curve non-singular? | computed: `4a^3 + 27b^2 != 0 mod p` |
| `base` | is the base point on the curve, of prime order, with n > sqrt(p)+1? | computed: `n * G = O`, primality of n, the inequality |
| `rho` | how much does Pollard's rho cost? | computed: `0.886 sqrt(n)` additions, and `sqrt(pi q / 2)` operations |
| `transfer` | is the embedding degree large? | computed: no k <= 10^4; the cited exact k is then checked with `p^k = 1 mod n`, and `p^(k/r) != 1 mod n` for every prime r < 10^6 dividing k |
| `disc` | is the CM discriminant large? | computed against the cited factorization: product, primality, square quotient |
| `rigid` | are the parameters rigid, or manipulatable? | cited classification; the seed derivation is computed where a seed exists |
| `ladder` | is there a single-coordinate ladder? | computed: Montgomery form exists, and `A^2 - 4` is a non-square |
| `twist` | is the twist's largest prime factor large? | computed: `p + 1 + t` factored by trial division, plus a primality test on the remainder |
| `complete` | is there a complete addition law? | computed for Edwards (d a non-square) and Montgomery; cited for short Weierstrass |
| `ind` | can points be encoded indistinguishably from random? | cited: Elligator 2 availability |
| `anomalous` | is #E = p? | computed: comparison |
| `supersingular` | is the trace zero? | computed: comparison |

## Thresholds

- `rho`: SafeCurves requires the subgroup order to be at least 2^200.
- `transfer`: SafeCurves takes the overkill route, requiring the embedding degree to be at least
  (n-1)/100. SEC 1 and X9.62 require only 20, which is where the risk lies.
- `disc`: SafeCurves requires |D| above 2^100.
- `twist`: SafeCurves requires the twist's largest prime factor to be above 2^100.

## What a failure means, per criterion

- **rigid**: the parameters are not provably the first that met the criteria. This is the NIST
  curves' real weakness, and it is the one the 1997 claim gestures at without proving.
- **ladder**: the curve cannot be put in Montgomery form over F_p, because Montgomery curves have
  order divisible by 4 and these have prime order. Implementations must use more complex scalar
  multiplication, and complexity is where bugs live.
- **complete**: the textbook short-Weierstrass addition formulas fail on `P = Q` and `P = -Q`.
  Complete formulas exist (Renes–Costello–Batina 2015) but cost more.
- **disc**: a small CM discriminant gives an efficiently computable endomorphism. secp256k1's
  `|D| = 3` is what makes the GLV method available, and it also makes the curve's security story
  less simple.
- **ind**: without an Elligator map, a point cannot be encoded as a string indistinguishable from
  random, which matters for protocols that need to hide that they are carrying ECC traffic.

## Why not just quote SafeCurves?

Because SafeCurves is a snapshot from 2014 that does not list P-521, Ed25519, or any curve added
later, and because a verdict is only as good as the reader's ability to check it. Where SafeCurves
evaluated a curve, this lab reproduces its numbers and says when they match; where it did not, the
lab says the classification is its own application of SafeCurves' definition. `curvecheck report`
prints which is which on every row.
