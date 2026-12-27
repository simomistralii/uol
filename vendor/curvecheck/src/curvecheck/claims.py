"""The P-521 claim, taken apart into statements that can be checked.

The claim examined here is a post from December 2026 asserting that an NSA
backdoor in the NIST P-521 curve is "confirmed", that it goes back to 1997, and
that P-curve cryptography is therefore unsafe. It arrives as three screenshots
of terminal output, with no paper, no method and no attack.

That shape matters, and it is the first thing this module records: a claim of a
backdoor is a claim that a specific computation recovers keys, and a screenshot
of a script is not that computation. But the honest response is not "the
screenshots are not a paper". It is to take each statement the post makes,
separate the ones that are checkable from the ones that are not, and check them.

Three of the post's statements turn out to be partly right, which is why this
module does not simply dismiss it:

* the seeds really do date from 1997;
* the NIST curves really are manipulatable, in SafeCurves' technical sense: the
  seed is an unexplained 160-bit input, so a generator could have searched many
  seeds;
* real errors really do exist in the standards that specify these curves (see
  :mod:`curvecheck.standards`).

None of those is a backdoor, and the post's own cited source says the opposite
of what the post claims it says.
"""

from __future__ import annotations

from dataclasses import dataclass

SUPPORTED = "supported"
PARTLY = "partly supported"
CONTRADICTED = "contradicted"
UNSUPPORTED = "not supported"
NOT_APPLICABLE = "not applicable"


@dataclass(frozen=True)
class Finding:
    """One statement from the claim, and what checking it produced."""

    id: str
    statement: str
    status: str
    finding: str
    evidence: tuple[str, ...] = ()
    sources: tuple[str, ...] = ()
    what_would_change_it: str = ""

    def to_dict(self) -> dict[str, object]:
        return {
            "id": self.id,
            "statement": self.statement,
            "status": self.status,
            "finding": self.finding,
            "evidence": list(self.evidence),
            "sources": list(self.sources),
            "what_would_change_it": self.what_would_change_it,
        }


POST = "https://x.com/MORFMOD/status/2134479415975477446"

FINDINGS: tuple[Finding, ...] = (
    Finding(
        id="confirmed-backdoor",
        statement="A backdoor in the P-521 curve is confirmed.",
        status=UNSUPPORTED,
        finding=(
            "Nothing in the post is a confirmation of anything. It shows screenshots of a Python "
            "file and a JSON dump of parameter checks; there is no attack, no method, no recovered "
            "key, and no paper. A curve backdoor means an attack that recovers keys faster than the "
            "generic bound, and demonstrating one requires showing the attack. Every structural "
            "check this lab can compute comes out clean for P-521: prime order, no small embedding "
            "degree, twist secure, not anomalous, not supersingular, no small discriminant."
        ),
        evidence=(
            "curvecheck's own P-521 checks: 13 criteria, all passing except the three that fail "
            "for every short-Weierstrass curve here (rigidity, ladder, complete formulas)",
            "the post's own attached material is terminal output, not a method",
        ),
        sources=("morfmod-post", "safecurves", "benthecarman-p521"),
        what_would_change_it=(
            "a published attack with a cost below 2^260 group operations, or a demonstration "
            "recovering a real key. Either would be a major result and would be checked here "
            "immediately."
        ),
    ),
    Finding(
        id="1997",
        statement="It goes all the way back to 1997.",
        status=PARTLY,
        finding=(
            "The date is right and the inference is not. The P-521 seed was generated in 1997: an "
            "independent evaluation places it as block 1,136 of the C library's srand48 stream "
            "started from a Unix timestamp in August 1997. In October 2026 the origin of all five "
            "NIST prime-curve seeds was published: they are lrand48 output seeded from 1997-1998 "
            "timestamps, not hashes of a passphrase, and that has been reproduced independently. "
            "So the 1997 provenance is explained, and what it explains is how the seeds were made, "
            "not that they hide anything."
        ),
        evidence=(
            "seed provenance: lrand48 output from a Unix timestamp, published October 2026",
            "P-521 specifically: block 1,136 of srand48(871002724), the only prime-order curve in "
            "blocks 1..1,136 across both b and -b",
        ),
        sources=("anthropic-seeds", "benthecarman-p521", "fips186-4"),
        what_would_change_it=(
            "evidence that the generator searched many seeds and kept a weak one. The 1997 origin "
            "is consistent with both stories; what distinguishes them is whether the published "
            "curve is the first candidate or a selected one, and the independent evaluation found "
            "no evidence of selection."
        ),
    ),
    Finding(
        id="thanks-the-researcher",
        statement="benthecarman and future paul found and confirmed the backdoors.",
        status=CONTRADICTED,
        finding=(
            "The post thanks one of these people for a result he did not reach. His own evaluation "
            "of P-521, published a week before the post, reports zero backdoors and zero "
            "exploitable classical weaknesses across 28 attack tracks, and he replied in the "
            "post's own thread that they found the opposite. A post that cites a researcher as "
            "confirmation while that researcher says the reverse is not evidence; it is the "
            "clearest sign that the claim was assembled without reading its sources."
        ),
        evidence=(
            "the cited evaluation's own verdict: zero backdoors, zero exploitable classical "
            "weaknesses, 28 tracks",
            "the researcher's reply in the thread: they found the opposite",
        ),
        sources=("benthecarman-p521", "morfmod-post"),
        what_would_change_it="nothing in the post; the contradiction is in the post's own thread.",
    ),
    Finding(
        id="p-curves-unsafe",
        statement="P-curve cryptography is not safe.",
        status=UNSUPPORTED,
        finding=(
            "As a statement about the curves, this does not survive the checks. P-521's discrete "
            "log costs about 2^260 operations, its embedding degree is (n-1)/4, and its twist has "
            "a 461-bit prime factor; P-256 and P-384 pass the same checks at their sizes. What is "
            "true is narrower and worth saying: the NIST curves' parameters are manipulatable, "
            "because their seeds are unexplained, and their shape makes safe implementations "
            "harder. That is an argument for preferring Curve25519, which passes every criterion, "
            "not for calling P-521 broken."
        ),
        evidence=(
            "P-521 rho cost 2^260.3 additions; embedding degree (n-1)/4, verified; twist largest "
            "prime factor 461 bits, reconstructed from the published factorization",
            "P-256, P-384, secp256k1: same criteria, same outcome at their sizes",
        ),
        sources=("safecurves", "benthecarman-p521", "fips186-4"),
        what_would_change_it="an attack. The criteria are a filter for known weaknesses, not a proof.",
    ),
    Finding(
        id="putty",
        statement="(The one real P-521 vulnerability in circulation.)",
        status=PARTLY,
        finding=(
            "There is a genuine, serious P-521 vulnerability and it is not in the curve. PuTTY "
            "0.68 to 0.80 generated ECDSA nonces by reducing a 512-bit random value modulo the "
            "521-bit order, which leaves the top 9 bits of every nonce zero; about 60 signatures "
            "are then enough to recover the private key (CVE-2024-31497). The flaw is in one "
            "signer's nonce generation, it affects only keys used with PuTTY or Pageant, and it "
            "was fixed in 0.81 by switching to RFC 6979. Any other P-521 implementation that "
            "generates nonces correctly is untouched by it."
        ),
        evidence=(
            "the advisory: nonce bias of 9 bits, key recovery from about 60 signatures, fixed in "
            "0.81 by moving to RFC 6979",
            "scope: ecdsa-sha2-nistp521 keys used with PuTTY or Pageant; other curves and other "
            "signers unaffected",
        ),
        sources=("putty-p521", "oss-security-p521"),
        what_would_change_it=(
            "nothing; this is a fixed, documented implementation bug. It is included because it is "
            "the strongest true statement available about P-521 and it is still not a curve backdoor."
        ),
    ),
    Finding(
        id="bitcoin",
        statement="(Read as a claim about Bitcoin, which the thread's audience assumes.)",
        status=NOT_APPLICABLE,
        finding=(
            "Bitcoin does not use P-521. It uses secp256k1, a different curve with different "
            "parameters, and this lab evaluates that curve separately: it passes the security "
            "criteria and fails the shape and discriminant ones. Whatever is or is not true of "
            "P-521, it would not transfer to Bitcoin's keys."
        ),
        evidence=(
            "secp256k1: p = 2^256 - 2^32 - 977, prime order, |D| = 3, no seed",
        ),
        sources=("sec2", "safecurves"),
        what_would_change_it="a demonstrated attack on secp256k1, which no one has.",
    ),
    Finding(
        id="standards-errors",
        statement="(The posts also cite specific errors in FIPS 186-5 and SP 800-186.)",
        status=SUPPORTED,
        finding=(
            "Several of these are real, and this lab reproduces them: see the errata table in "
            "docs/standards-errata.md. They are documentation and specification defects, in one "
            "case one that would make a key-generation procedure return INVALID if followed "
            "literally. Not one of them is a backdoor, and none of them changes the security of "
            "the curves' parameters. It is worth separating the two kinds of claim precisely, "
            "because mixing real errata with an unsupported backdoor claim is what makes the "
            "whole thing persuasive to a reader who checks only the errata."
        ),
        evidence=(
            "eight cited defects checked against the published documents; the confirmed ones are "
            "reproduced by running the published procedure",
        ),
        sources=("fips186-5", "sp800-186"),
        what_would_change_it="",
    ),
)


def finding(claim_id: str) -> Finding:
    for item in FINDINGS:
        if item.id == claim_id:
            return item
    raise KeyError(f"unknown claim: {claim_id}")


def format_all() -> str:
    lines = [
        "The P-521 claim, statement by statement",
        f"the post: {POST}",
        "",
    ]
    for item in FINDINGS:
        lines.append(f"[{item.status.upper()}] {item.statement}")
        lines.append(f"  {item.finding}")
        for piece in item.evidence:
            lines.append(f"  - {piece}")
        lines.append(f"  sources: {', '.join(item.sources)}")
        if item.what_would_change_it:
            lines.append(f"  what would change this: {item.what_would_change_it}")
        lines.append("")
    return "\n".join(lines)
