# The P-521 backdoor claim, examined

In December 2026 a post claiming that an NSA backdoor in the NIST P-521 curve was "confirmed"
was widely shared. This page takes it apart: what it says, what the checks show, where it fails,
what part of it is true, and what would change the answer.

The post: <https://x.com/MORFMOD/status/2134479415975477446>, 20 December 2026. It is a single
post, not a thread, with three screenshots of terminal output — a Python file and a JSON dump of
parameter checks — and no paper, no method and no attack.

## What it claims

1. That an NSA backdoor in P-521 and other P-curves is confirmed.
2. That it goes all the way back to 1997.
3. That two named researchers found and confirmed it.
4. That P-curve cryptography is therefore not safe.

## What the checks show

The lab's own evaluation of P-521, every number computed here:

| check | result |
| --- | --- |
| seed derivation | the published `b` comes out of the published seed (`b^2 c = -27 mod p` verified) |
| prime field | p = 2^521 - 1, a probable prime |
| subgroup order | n is prime, `n * G = O`, n > sqrt(p) + 1, cofactor 1 |
| Pollard's rho | about 2^260.3 additions; 260.5-bit security level |
| embedding degree (MOV) | no k <= 10^4; the cited exact value k = (n-1)/4, 519 bits, satisfies `p^k = 1 mod n` |
| CM discriminant | 4p - t^2 has 523 bits, divisible by 5; cited factorization gives |D| about 2^523 |
| twist | order factors as 5 · 7 · 69697531 · 635884237 · a 461-bit prime — reconstructed here exactly |
| anomalous | no: #E is not p |
| supersingular | no: the trace is nonzero |
| rigidity | **fails**: the seed is an unexplained 160-bit input |
| ladder | **fails**: prime order, so no Montgomery form exists |
| complete formulas | **fails**: the short-Weierstrass shape, as for every curve in that shape |
| indistinguishability | **fails**: no Elligator map |

So: every criterion that speaks to a *backdoor* — a structural weakness an attacker could use —
passes. The three that fail are shape and provenance properties, and they fail identically for
P-256 and P-384, which is a fact about the NIST curve family rather than about P-521 alone.

## Where the claim fails

**It shows no attack.** A curve backdoor means a computation that recovers keys faster than the
generic bound. The post shows a script and a JSON dump; a screenshot of a script is not a method,
and it is exactly what a language model produces when asked to produce one. Nothing in the post
computes anything about a key.

**It cites a researcher for the opposite result.** The post thanks benthecarman by name. His own
P-521 evaluation, published a week earlier, reports zero backdoors and zero exploitable classical
weaknesses across 28 attack tracks, and in the post's own thread he replied that they found the
opposite. The post is not merely unsupported: its own cited source contradicts it.

**Its date is right and its inference is wrong.** The seeds do date from 1997. In October 2026 the
origin of all five NIST prime-curve seeds was published: they are `lrand48` output seeded from
Unix timestamps in 1997–1998, not hashes of a passphrase, and that has been reproduced
independently. P-521's seed specifically is block 1,136 of `srand48(871002724)`, the only
prime-order curve in the first 1,136 blocks across both `b` and `-b`. That explains the 1997
provenance. It does not show a backdoor, and the analysis that produced it found no evidence of
seed selection.

**The one real P-521 vulnerability is not in the curve.** PuTTY 0.68–0.80 generated ECDSA nonces
by reducing a 512-bit random value modulo the 521-bit order, which leaves the top 9 bits of every
nonce zero; about 60 signatures then recover the private key (CVE-2024-31497). It affects only
keys used with PuTTY or Pageant, it is a bug in one signer's nonce generation, and it was fixed in
0.81 by moving to RFC 6979. Every other P-521 implementation that generates nonces correctly is
untouched. This is the strongest true statement available about P-521 and it is still not a
curve backdoor.

**It is not about Bitcoin.** Bitcoin uses secp256k1, not P-521. That curve is evaluated
separately here: it passes the security criteria and fails the shape and discriminant ones. The
thread's audience reads the post as being about their wallets, and it is not.

## What part of it is true

Three things, and they are worth stating plainly, because a dismissal that ignores them is not
honest:

1. **The NIST curves are manipulatable.** In SafeCurves' technical sense: the seed is a large
   unexplained input, so a generator could have searched many seeds for a curve with a property
   only they knew. This lab reproduces the derivation, which proves the coefficients follow from
   the seed; nothing can prove the seed's author did not search. That is a real argument for
   preferring Curve25519, which is rigid by construction.
2. **The seeds really are from 1997**, and for twenty-nine years nobody could say where they came
   from. That gap is why the claim is believable.
3. **The standards really do contain errors.** Eight cited defects were checked; five are
   confirmed, two are formatting-only, and one is not where the post says it is. See
   [`standards-errata.md`](standards-errata.md). One of them would make a key-generation
   procedure return INVALID if followed literally.

## What would change this verdict

A published attack with a cost below 2^260 group operations, or a demonstration that recovers a
real key. Either would be a major result, and this lab would check it the day it appeared. Until
then, "confirmed" is a word the post has not earned, and the arithmetic in this repository is the
thing to check it against.

## Sources

`morfmod-post`, `benthecarman-p521`, `anthropic-seeds`, `putty-p521`, `oss-security-p521`,
`fips186-4`, `safecurves`, `sec2`, `fips186-5`, `sp800-186`. Full citations, with URLs and what
each is used for, are in [`sources.md`](sources.md).
