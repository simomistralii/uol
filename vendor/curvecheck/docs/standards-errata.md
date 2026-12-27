# Defects in FIPS 186-5 and SP 800-186

The posts that carry the P-521 backdoor claim also cite specific errors in the two
standards that specify these curves, by appendix. This page checks each of them
against the published document. It is generated from `curvecheck.standards`, so it
cannot drift from what the code checks.

Of the 8 cited defects: 5 confirmed, 2 confirmed as formatting only, and 1 not found at the cited location.

Three of the confirmed ones were settled by running the procedure the document prints:
the key-generation output length that makes A.4.1 return INVALID, the octet-string
conversion that keeps a value equal to the order, and the square-root routine that
reports no root for zero. One was settled by running the standard's own generation and
verification procedures against each other with a 256-bit hash.

**None of these is a backdoor.** Not one of them changes the security of any curve's
parameters, and none of them is a computation that recovers a key. They are recorded
here because they are real, and because attaching a handful of true errata to an
unsupported claim is the most effective way to make the claim travel.

| id | document | location | status | checked by |
| --- | --- | --- | --- | --- |
| `table-a2-p255` | FIPS 186-5 | Table A.2 (Appendix A.2.1) | **confirmed** | run |
| `b2-4-strict-inequality` | FIPS 186-5 | Appendix B.2.4, step 3 | **confirmed** | run |
| `g2-step7-order-vs-scalar` | NIST SP 800-186 | Appendix G.2, step 7 | **confirmed** | read from the document |
| `e3-zero-root` | NIST SP 800-186 | Appendix E.3 | **confirmed** | run |
| `appendix-i-formula` | NIST SP 800-186 | Appendix I | **not found** | read from the document |
| `c3-4-hardcoded-160` | NIST SP 800-186 | Appendix C.3.4, step 4.1 | **confirmed** | run |
| `b283-stray-0x` | NIST SP 800-186 | Section 3.3.2.3, curve B-283, polynomial basis, Gx | **confirmed, formatting only** | read from the document |
| `b571-hex-word` | NIST SP 800-186 | Section 3.3.2.5, curve B-571, the order n | **confirmed, formatting only** | read from the document |

## table-a2-p255

- **document**: FIPS 186-5, Table A.2 (Appendix A.2.1)
- **printed**: p255: minimum output size l = 252 (required) and 252 (recommended)
- **should be**: 253, the bit length of n for the 255-bit curves
- **status**: confirmed (checked by: run)
- **result**: n for the 255-bit curves is 2^252 + 27742317777372353535851937790883648493, which is 253 bits, so len(n) = 253; the table gives l = 252. Following A.4.1 with l = 252 sets N = 2^252 and then tests N < n, which is True, so the procedure returns INVALID and key generation fails
- **effect**: followed literally, A.4.1 sees N = 2^252 < n and returns INVALID, so key generation for the 255-bit curves fails rather than producing a biased key. A reader who pads by one byte gets a correct, unbiased key
- **sources**: fips186-5

## b2-4-strict-inequality

- **document**: FIPS 186-5, Appendix B.2.4, step 3
- **printed**: If C > N, then set C = C mod N.
- **should be**: If C >= N, then set C = C mod N, as RFC 6979's bits2octets does
- **status**: confirmed (checked by: run)
- **result**: with C = N = n: the printed step tests C > N, which is false, so C stays N (the converted value is unchanged); RFC 6979's bits2octets subtracts q once when the value is at least q, giving 0
- **effect**: a hash value exactly equal to n is passed through instead of being reduced to 0, so deterministic ECDSA derives a different nonce than RFC 6979 would for that message. A hash hits that one value with probability about 1/n (2^-255 or less for these curves) and the nonce stays secret, so this is an interoperability defect, not a key-recovery one
- **sources**: fips186-5

## g2-step7-order-vs-scalar

- **document**: NIST SP 800-186, Appendix G.2, step 7
- **printed**: r0 <- n - (s0 + mu s1) q0 - 2 s1 q1
- **should be**: r0 <- k - (s0 + mu s1) q0 - 2 s1 q1, with k the scalar being reduced
- **status**: confirmed (checked by: read from the document)
- **result**: the algorithm's input is the scalar k (step 1.1 divides k, and the loop at step 11 counts down the remainder), and step 7 as printed is 'r0 <- n - (s0 + mu s1) q0 - 2 s1 q1', which substitutes the curve order n for the scalar. The reduction then produces a representative of a different element of Z[tau], so the returned point is not kP. Not run here: demonstrating it needs a binary Koblitz curve and its order, and this lab does not implement GF(2^m) arithmetic
- **effect**: the partial reduction reduces the curve order instead of the scalar, so the returned point is not kP. Binary Koblitz curves are deprecated in SP 800-186 itself, which limits the practical reach; the defect is in the printed algorithm, not in the curves
- **sources**: sp800-186

## e3-zero-root

- **document**: NIST SP 800-186, Appendix E.3
- **printed**: Check to see if n^q = 1 ... While t != 1, repeat the following steps
- **should be**: an explicit case for n = 0 mod p, whose square root is 0
- **status**: confirmed (checked by: run)
- **result**: running E.3 as printed for p = 97 and n = 0: the procedure returns no solution, while 0^2 = 0 mod p, so 0 is a square root of 0: True. The first test is n^q = 1, false for n = 0, and the loop then looks for i with t^(2^i) = 1 starting from t = 0, which never becomes 1, so it exits with 'no solution'
- **effect**: a caller that feeds the procedure a value that is 0 mod p is told there is no square root, although 0 is one. In the curve-decoding routines that use E.3, a compressed point with x = 0 would be rejected as invalid rather than decoded; callers that check for zero first are unaffected
- **sources**: sp800-186

## appendix-i-formula

- **document**: NIST SP 800-186, Appendix I
- **printed**: c = a^2/b^3 (as the claim describes it)
- **should be**: no such formula at that location; the correct relation is b^2 c = -27 mod p
- **status**: not found (checked by: read from the document)
- **result**: SP 800-186 Appendix I is 'List of Symbols, Abbreviations, and Acronyms' and contains no generation formula; FIPS 186-5 has no Appendix I at all (its appendices run A to D). The relation the claim refers to appears in SP 800-186 C.3.2 step 7, 'Verify that b^2 c = -27 mod p', which is correct: with a = -3, a^3 = -27, so the relation is b^2 c = a^3, that is c = a^3/b^2
- **effect**: nothing to fix: the citation is wrong and the formula it describes is not in the document. The correct relation is printed in C.3.2 step 7 and in FIPS 186-4 D.1.2, and this lab's seed check confirms it against the published constants of all three NIST prime curves
- **sources**: sp800-186, fips186-4

## c3-4-hardcoded-160

- **document**: NIST SP 800-186, Appendix C.3.4, step 4.1
- **printed**: the binary expansion of the integer (z + i) mod (2^160)
- **should be**: (z + i) mod (2^hdigest), as C.3.3 step 5.1 and C.3.2 step 4.1 both print
- **status**: confirmed (checked by: run)
- **result**: with SHA-256 as the hash (hdigest = 256, so a 32-byte seed) on a 283-bit field, the generation procedure of C.3.3 produces one b; the verification procedure of C.3.4 as printed, which reduces the counter input mod 2^160, rejects it: False; with 2^hdigest instead of 2^160 it accepts it: True. The hardcoding is harmless for the standard's own vectors, which all use SHA-1, and wrong for every other hash
- **effect**: verification of a binary curve generated with any hash other than SHA-1 fails, even when the curve was generated correctly. The standard's own curves use SHA-1, so its vectors pass; a user with a 256-bit hash cannot verify their own curve
- **sources**: sp800-186

## b283-stray-0x

- **document**: NIST SP 800-186, Section 3.3.2.3, curve B-283, polynomial basis, Gx
- **printed**: 0x5f93925 ... f8cdbecd 0x86b12053
- **should be**: one hex string, with the second 0x removed
- **status**: confirmed, formatting only (checked by: read from the document)
- **result**: the printed Gx contains 1 stray 0x token(s) after the leading one (0x86b12053); removing it gives a 283-bit value, the right size for a 283-bit field, so the number is intact and only the formatting is wrong
- **effect**: a copy-paste or naive parser fails on the line; a reader who removes the stray prefix gets the correct 283-bit coordinate. B-283 is deprecated along with the other binary curves
- **sources**: sp800-186

## b571-hex-word

- **document**: NIST SP 800-186, Section 3.3.2.5, curve B-571, the order n
- **printed**: =0x3fffff ffffffff ffffffff fffffffff ...
- **should be**: groups of eight hex digits; the fourth group carries nine
- **status**: confirmed, formatting only (checked by: read from the document)
- **result**: the hex is printed in 18 groups and 1 of them after the leading group are not eight digits: ['fffffffff']; concatenated it is 143 digits and equals the decimal order printed beside it: True (570 bits). The value is right and the grouping is not
- **effect**: the value is correct when the groups are concatenated and compared with the decimal order printed beside it, so this is a typesetting defect only. B-571 is deprecated along with the other binary curves
- **sources**: sp800-186

