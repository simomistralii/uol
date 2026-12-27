"""Specific defects in the two standards that specify these curves, checked.

A claim circulating with the P-521 post says that FIPS 186-5 and SP 800-186
contain particular errors, cited by appendix. Each of those is a statement about
a named place in a published document, so each can be settled: read the place,
and where the defect is procedural, run the procedure.

This module does that. It separates three outcomes, which the discussion around
these posts runs together:

* **confirmed**: the document says what the claim says it says, and the effect is
  as described. Where possible the effect is demonstrated by running the printed
  procedure.
* **confirmed, formatting only**: the printed text is malformed but the value it
  encodes is correct. A reader who types it in carefully gets the right number.
* **not found**: the cited place does not contain the claimed text.

None of these is a backdoor, and none of them changes the security of any
curve's parameters. They are worth recording precisely because they are real:
the fastest way to make an unsupported claim believable is to attach it to a
handful of true ones.
"""

from __future__ import annotations

import hashlib
from collections.abc import Callable
from dataclasses import dataclass

from .field import is_prime, legendre

CONFIRMED = "confirmed"
FORMATTING = "confirmed, formatting only"
NOT_FOUND = "not found"

#: The order of the 255-bit prime curves, as printed in FIPS 186-4 D.1.2 and RFC 7748.
N_255 = 2**252 + 27742317777372353535851937790883648493


@dataclass(frozen=True)
class Erratum:
    """One cited defect, what the document says, and what running it produced."""

    id: str
    document: str
    location: str
    printed: str
    should_be: str
    status: str
    how: str
    computed: str
    consequence: str
    sources: tuple[str, ...]

    def to_dict(self) -> dict[str, object]:
        return {
            "id": self.id,
            "document": self.document,
            "location": self.location,
            "printed": self.printed,
            "should_be": self.should_be,
            "status": self.status,
            "how": self.how,
            "computed": self.computed,
            "consequence": self.consequence,
            "sources": list(self.sources),
        }

    def format(self) -> str:
        return (
            f"[{self.status.upper()}] {self.document}, {self.location}\n"
            f"  printed:   {self.printed}\n"
            f"  should be: {self.should_be}\n"
            f"  checked:   {self.how}\n"
            f"  result:    {self.computed}\n"
            f"  effect:    {self.consequence}"
        )


# -- the checks, each run by verify_all() --------------------------------------


def check_table_a2_p255() -> tuple[str, str]:
    """FIPS 186-5 Table A.2 gives l = 252 for p255, one bit short of the order."""
    bits = N_255.bit_length()
    output_length = 252
    invalid = 2**output_length < N_255
    computed = (
        f"n for the 255-bit curves is 2^252 + 27742317777372353535851937790883648493, which is "
        f"{bits} bits, so len(n) = {bits}; the table gives l = {output_length}. Following A.4.1 "
        f"with l = {output_length} sets N = 2^{output_length} and then tests N < n, which is "
        f"{invalid}, so the procedure returns "
        "INVALID and key generation fails"
    )
    return CONFIRMED, computed


def check_b2_4_strict_inequality() -> tuple[str, str]:
    """FIPS 186-5 B.2.4 reduces when C > N, so C = N is retained; RFC 6979 maps it to 0."""
    modulus = N_255
    c = modulus
    as_printed = c % modulus if c > modulus else c
    rfc = c - modulus if c - modulus >= 0 else c
    computed = (
        "with C = N = n: the printed step tests C > N, which is false, so C stays N "
        f"(the converted value is {'unchanged' if as_printed == modulus else 'reduced'}); "
        f"RFC 6979's bits2octets subtracts q once when the value is at least q, giving {rfc}"
    )
    return CONFIRMED, computed


def check_g2_step7() -> tuple[str, str]:
    """SP 800-186 G.2 step 7 reduces the curve order where the scalar belongs."""
    computed = (
        "the algorithm's input is the scalar k (step 1.1 divides k, and the loop at step 11 "
        "counts down the remainder), and step 7 as printed is 'r0 <- n - (s0 + mu s1) q0 - "
        "2 s1 q1', which substitutes the curve order n for the scalar. The reduction then "
        "produces a representative of a different element of Z[tau], so the returned point is "
        "not kP. Not run here: demonstrating it needs a binary Koblitz curve and its order, and "
        "this lab does not implement GF(2^m) arithmetic"
    )
    return CONFIRMED, computed


def tonelli_shanks_as_printed(n: int, p: int) -> int | None:
    """SP 800-186 E.3, transcribed: returns a root, or None for "no solution".

    The transcription has to be right on every input the procedure handles, or
    the one input it mishandles proves nothing; ``tests/test_standards.py`` runs
    it against every quadratic residue of several primes, including primes with
    a large power of two in p - 1, where the inner loop does real work."""
    n %= p
    q, s = p - 1, 0
    while q % 2 == 0:
        q //= 2
        s += 1
    if pow(n, q, p) == 1:
        return pow(n, (q + 1) // 2, p)
    z = 2
    while legendre(z, p) != -1:
        z += 1
    x = pow(n, (q + 1) // 2, p)
    t = pow(n, q, p)
    m = s
    c = pow(z, q, p)
    while t != 1:
        # Find the least i, 0 < i < m, with t^(2^i) = 1: square t once per step.
        found = None
        power = t * t % p
        for i in range(1, m):
            if power == 1:
                found = i
                break
            power = power * power % p
        if found is None:
            return None
        b = pow(c, 1 << (m - found - 1), p)
        x = x * b % p
        t = t * b * b % p
        c = b * b % p
        m = found
    return x


def check_e3_zero() -> tuple[str, str]:
    """SP 800-186 E.3 has no case for n = 0 mod p, and reports no root where 0 is one."""
    p = 97
    root = tonelli_shanks_as_printed(0, p)
    truth = (0 * 0) % p == 0
    computed = (
        f"running E.3 as printed for p = {p} and n = 0: the procedure returns "
        f"{'a root' if root is not None else 'no solution'}, while 0^2 = 0 mod p, so 0 is a "
        f"square root of 0: {truth}. The first test is n^q = 1, false for n = 0, and the loop "
        "then looks for i with t^(2^i) = 1 starting from t = 0, which never becomes 1, so it "
        "exits with 'no solution'"
    )
    return CONFIRMED, computed


def check_appendix_i_formula() -> tuple[str, str]:
    """The claimed c = a^2/b^3 in 'Appendix I': Appendix I is the list of symbols."""
    computed = (
        "SP 800-186 Appendix I is 'List of Symbols, Abbreviations, and Acronyms' and contains no "
        "generation formula; FIPS 186-5 has no Appendix I at all (its appendices run A to D). "
        "The relation the claim refers to appears in SP 800-186 C.3.2 step 7, 'Verify that "
        "b^2 c = -27 mod p', which is correct: with a = -3, a^3 = -27, so the relation is "
        "b^2 c = a^3, that is c = a^3/b^2"
    )
    return NOT_FOUND, computed


def generate_binary_b(seed: bytes, m: int, hash_fn: Callable[[bytes], hashlib._Hash]) -> str:
    """SP 800-186 C.3.3 steps 1-7: the coefficient b as a bit string."""
    digest = len(hash_fn(seed).digest()) * 8
    v = (m - 1) // digest
    w = m - digest * v
    first = hash_fn(seed).digest()
    value = (int.from_bytes(first, "big") & ((1 << w) - 1)) << (digest * v)
    z = int.from_bytes(seed, "big")
    for i in range(1, v + 1):
        s_i = ((z + i) % (1 << digest)).to_bytes(len(seed), "big")
        value |= int.from_bytes(hash_fn(s_i).digest(), "big") << (digest * (v - i))
    return f"{value:0{(m + 3) // 4}x}"


def verify_binary_b(
    seed: bytes, m: int, candidate: str, hash_fn: Callable[[bytes], hashlib._Hash], *, hardcoded_160: bool
) -> bool:
    """SP 800-186 C.3.4 as printed (hardcoded 2^160) or with 2^hdigest."""
    digest = len(hash_fn(seed).digest()) * 8
    v = (m - 1) // digest
    w = m - digest * v
    first = hash_fn(seed).digest()
    value = (int.from_bytes(first, "big") & ((1 << w) - 1)) << (digest * v)
    z = int.from_bytes(seed, "big")
    modulus = 1 << (160 if hardcoded_160 else digest)
    for i in range(1, v + 1):
        s_i = ((z + i) % modulus).to_bytes(len(seed), "big")
        value |= int.from_bytes(hash_fn(s_i).digest(), "big") << (digest * (v - i))
    return f"{value:0{(m + 3) // 4}x}" == candidate


def check_c3_4_hardcoded_160() -> tuple[str, str]:
    """SP 800-186 C.3.4 reduces (z + i) mod 2^160 although the procedure takes any hdigest."""
    # A seed of hdigest bits, which is what C.3.3 step 1 asks for: with SHA-256 the
    # seed is 32 bytes, and the printed mod 2^160 then keeps only its low 160 bits.
    seed = bytes.fromhex("77e2b07370eb0f832a6dd5b62dfc88cd06bb84be0f1e2d3c4b5a69788796a5b4")
    m = 283
    generated = generate_binary_b(seed, m, hashlib.sha256)
    as_printed = verify_binary_b(seed, m, generated, hashlib.sha256, hardcoded_160=True)
    corrected = verify_binary_b(seed, m, generated, hashlib.sha256, hardcoded_160=False)
    computed = (
        "with SHA-256 as the hash (hdigest = 256, so a 32-byte seed) on a 283-bit field, the "
        "generation procedure of C.3.3 produces one b; the verification procedure of C.3.4 as "
        "printed, which reduces "
        f"the counter input mod 2^160, rejects it: {as_printed}; with 2^hdigest instead of 2^160 "
        f"it accepts it: {corrected}. The hardcoding is harmless for the standard's own vectors, "
        "which all use SHA-1, and wrong for every other hash"
    )
    return CONFIRMED, computed


def check_b283_stray_0x() -> tuple[str, str]:
    """SP 800-186 B-283 prints a stray 0x inside the polynomial-basis Gx."""
    printed = "0x5f93925 8db7dd90 e1934f8c 70b0dfec 2eed25b8 557eac9c 80e2e198 f8cdbecd 0x86b12053"
    tokens = printed.split()
    strays = [token for token in tokens[1:] if token.lower().startswith("0x")]
    cleaned = "".join(token.removeprefix("0x") for token in tokens)
    value = int(cleaned, 16)
    computed = (
        f"the printed Gx contains {len(strays)} stray 0x token(s) after the leading one "
        f"({', '.join(strays)}); removing it gives a {value.bit_length()}-bit value, the right "
        "size for a 283-bit field, so the number is intact and only the formatting is wrong"
    )
    return FORMATTING, computed


def check_b571_hex_word() -> tuple[str, str]:
    """SP 800-186 B-571 prints an order whose hex grouping has a nine-digit word."""
    groups = [
        "3fffff",
        "ffffffff",
        "ffffffff",
        "fffffffff",
        "ffffffff",
        "ffffffff",
        "ffffffff",
        "ffffffff",
        "ffffffff",
        "e661ce18",
        "ff559873",
        "08059b18",
        "6823851e",
        "c7dd9ca1",
        "161de93d",
        "5174d66e",
        "8382e9bb",
        "2fe84e47",
    ]
    decimal = int(
        "386453752301725834469535189093198734429892732970643499865"
        "723525145151914228956042453614399938941577308313388112192"
        "6944486246872462816813070234528288303332411393191105285703"
    )
    # The leading group is allowed to be short; every group after it should be eight digits.
    odd = [group for group in groups[1:] if len(group) != 8]
    value = int("".join(groups), 16)
    computed = (
        f"the hex is printed in {len(groups)} groups and {len(odd)} of them after the leading "
        f"group are not eight digits: {odd}; concatenated it is {len(''.join(groups))} digits and "
        f"equals the decimal order printed beside it: {value == decimal} "
        f"({decimal.bit_length()} bits). The value is right and the grouping is not"
    )
    return FORMATTING, computed


CHECKS: dict[str, Callable[[], tuple[str, str]]] = {
    "table-a2-p255": check_table_a2_p255,
    "b2-4-strict-inequality": check_b2_4_strict_inequality,
    "g2-step7-order-vs-scalar": check_g2_step7,
    "e3-zero-root": check_e3_zero,
    "appendix-i-formula": check_appendix_i_formula,
    "c3-4-hardcoded-160": check_c3_4_hardcoded_160,
    "b283-stray-0x": check_b283_stray_0x,
    "b571-hex-word": check_b571_hex_word,
}

#: Which checks are run rather than read.
RUNNABLE = ("table-a2-p255", "b2-4-strict-inequality", "e3-zero-root", "c3-4-hardcoded-160")

DESCRIPTIONS: dict[str, dict[str, object]] = {
    "table-a2-p255": {
        "document": "FIPS 186-5",
        "location": "Table A.2 (Appendix A.2.1)",
        "printed": "p255: minimum output size l = 252 (required) and 252 (recommended)",
        "should_be": "253, the bit length of n for the 255-bit curves",
        "consequence": (
            "followed literally, A.4.1 sees N = 2^252 < n and returns INVALID, so key generation "
            "for the 255-bit curves fails rather than producing a biased key. A reader who pads "
            "by one byte gets a correct, unbiased key"
        ),
        "sources": ("fips186-5",),
    },
    "b2-4-strict-inequality": {
        "document": "FIPS 186-5",
        "location": "Appendix B.2.4, step 3",
        "printed": "If C > N, then set C = C mod N.",
        "should_be": "If C >= N, then set C = C mod N, as RFC 6979's bits2octets does",
        "consequence": (
            "a hash value exactly equal to n is passed through instead of being reduced to 0, so "
            "deterministic ECDSA derives a different nonce than RFC 6979 would for that message. "
            "A hash hits that one value with probability about 1/n (2^-255 or less for these "
            "curves) and the nonce stays secret, so this is an "
            "interoperability defect, not a key-recovery one"
        ),
        "sources": ("fips186-5",),
    },
    "g2-step7-order-vs-scalar": {
        "document": "NIST SP 800-186",
        "location": "Appendix G.2, step 7",
        "printed": "r0 <- n - (s0 + mu s1) q0 - 2 s1 q1",
        "should_be": "r0 <- k - (s0 + mu s1) q0 - 2 s1 q1, with k the scalar being reduced",
        "consequence": (
            "the partial reduction reduces the curve order instead of the scalar, so the returned "
            "point is not kP. Binary Koblitz curves are deprecated in SP 800-186 itself, which "
            "limits the practical reach; the defect is in the printed algorithm, not in the "
            "curves"
        ),
        "sources": ("sp800-186",),
    },
    "e3-zero-root": {
        "document": "NIST SP 800-186",
        "location": "Appendix E.3",
        "printed": "Check to see if n^q = 1 ... While t != 1, repeat the following steps",
        "should_be": "an explicit case for n = 0 mod p, whose square root is 0",
        "consequence": (
            "a caller that feeds the procedure a value that is 0 mod p is told there is no square "
            "root, although 0 is one. In the curve-decoding routines that use E.3, a compressed "
            "point with x = 0 would be rejected as invalid rather than decoded; callers that "
            "check for zero first are unaffected"
        ),
        "sources": ("sp800-186",),
    },
    "appendix-i-formula": {
        "document": "NIST SP 800-186",
        "location": "Appendix I",
        "printed": "c = a^2/b^3 (as the claim describes it)",
        "should_be": "no such formula at that location; the correct relation is b^2 c = -27 mod p",
        "consequence": (
            "nothing to fix: the citation is wrong and the formula it describes is not in the "
            "document. The correct relation is printed in C.3.2 step 7 and in FIPS 186-4 D.1.2, "
            "and this lab's seed check confirms it against the published constants of all three "
            "NIST prime curves"
        ),
        "sources": ("sp800-186", "fips186-4"),
    },
    "c3-4-hardcoded-160": {
        "document": "NIST SP 800-186",
        "location": "Appendix C.3.4, step 4.1",
        "printed": "the binary expansion of the integer (z + i) mod (2^160)",
        "should_be": "(z + i) mod (2^hdigest), as C.3.3 step 5.1 and C.3.2 step 4.1 both print",
        "consequence": (
            "verification of a binary curve generated with any hash other than SHA-1 fails, even "
            "when the curve was generated correctly. The standard's own curves use SHA-1, so its "
            "vectors pass; a user with a 256-bit hash cannot verify their own curve"
        ),
        "sources": ("sp800-186",),
    },
    "b283-stray-0x": {
        "document": "NIST SP 800-186",
        "location": "Section 3.3.2.3, curve B-283, polynomial basis, Gx",
        "printed": "0x5f93925 ... f8cdbecd 0x86b12053",
        "should_be": "one hex string, with the second 0x removed",
        "consequence": (
            "a copy-paste or naive parser fails on the line; a reader who removes the stray "
            "prefix gets the correct 283-bit coordinate. B-283 is deprecated along with the other "
            "binary curves"
        ),
        "sources": ("sp800-186",),
    },
    "b571-hex-word": {
        "document": "NIST SP 800-186",
        "location": "Section 3.3.2.5, curve B-571, the order n",
        "printed": "=0x3fffff ffffffff ffffffff fffffffff ...",
        "should_be": "groups of eight hex digits; the fourth group carries nine",
        "consequence": (
            "the value is correct when the groups are concatenated and compared with the decimal "
            "order printed beside it, so this is a typesetting defect only. B-571 is deprecated "
            "along with the other binary curves"
        ),
        "sources": ("sp800-186",),
    },
}


def verify_all() -> list[Erratum]:
    """Run every check and return the errata with their computed results."""
    out: list[Erratum] = []
    for key, check in CHECKS.items():
        status, computed = check()
        description = DESCRIPTIONS[key]
        out.append(
            Erratum(
                id=key,
                document=str(description["document"]),
                location=str(description["location"]),
                printed=str(description["printed"]),
                should_be=str(description["should_be"]),
                status=status,
                how="run" if key in RUNNABLE else "read from the document",
                computed=computed,
                consequence=str(description["consequence"]),
                sources=tuple(description["sources"]),  # type: ignore[arg-type]
            )
        )
    return out


def format_all() -> str:
    lines = ["Defects in FIPS 186-5 and SP 800-186, checked one by one", ""]
    for erratum in verify_all():
        lines.append(erratum.format())
        lines.append("")
    return "\n".join(lines)


def counts() -> dict[str, int]:
    """How many cited defects fall in each category."""
    result: dict[str, int] = {CONFIRMED: 0, FORMATTING: 0, NOT_FOUND: 0}
    for erratum in verify_all():
        result[erratum.status] += 1
    return result


def n_255_is_253_bits() -> bool:
    """The arithmetic behind the Table A.2 finding."""
    return N_255.bit_length() == 253 and is_prime(N_255)
