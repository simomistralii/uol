"""Curve audit for UOL's `audit(curve)`.

This is deliberately narrow: it reports the parameters it can compute from the
curve definition itself and says nothing about constant-time implementation or
side channels, which is curvecheck's job. The report states what was computed
and what was not evaluated, so a reader cannot mistake it for a full audit.
"""

from __future__ import annotations

import math

CURVES = {
    "secp256k1": {
        "p": 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F,
        "n": 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141,
        "a": 0, "b": 7, "h": 1, "equation": "y^2 = x^3 + 7",
    },
    "p256": {
        "p": 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF,
        "n": 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551,
        "a": -3, "b": 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B,
        "h": 1, "equation": "y^2 = x^3 - 3x + b (NIST P-256)",
    },
    "ed25519": {
        "p": 2 ** 255 - 19,
        "n": 2 ** 252 + 27742317777372353535851937790883648493,
        "a": -1, "b": None, "h": 8, "equation": "-x^2 + y^2 = 1 - (121665/121666) x^2 y^2 (twisted Edwards)",
    },
}

_ALIASES = {"secp256r1": "p256", "prime256v1": "p256", "curve25519": "ed25519", "edwards25519": "ed25519"}


def _is_probable_prime(n: int) -> bool:
    if n < 2:
        return False
    small = [2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37]
    for p in small:
        if n % p == 0:
            return n == p
    d, s = n - 1, 0
    while d % 2 == 0:
        d //= 2
        s += 1
    for a in small:
        x = pow(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(s - 1):
            x = x * x % n
            if x == n - 1:
                break
        else:
            return False
    return True


def _embedding_degree_small(p: int, n: int, limit: int = 64) -> int | None:
    """Smallest k <= limit with p^k == 1 mod n, if any (pairing-attack check)."""
    acc = 1
    for k in range(1, limit + 1):
        acc = acc * (p % n) % n
        if acc == 1:
            return k
    return None


def audit(curve: str) -> dict:
    key = curve.strip().lower()
    key = _ALIASES.get(key, key)
    if key not in CURVES:
        raise ValueError("no parameter set for curve %r (known: %s)" % (curve, ", ".join(sorted(CURVES))))
    c = CURVES[key]
    p, n, h = c["p"], c["n"], c["h"]
    prime_field = _is_probable_prime(p)
    prime_order = _is_probable_prime(n)
    embedding = _embedding_degree_small(p, n) if prime_order else None
    rho = math.sqrt(n)
    notes = [
        "field and group order primality checked with Miller-Rabin (deterministic bases for 64-bit, probabilistic above)",
        "rho cost is sqrt(group order) group operations: the work an attacker must do against a generic discrete-log attack",
        "constant-time implementation, ladder completeness and side channels are NOT evaluated here; that is curvecheck's scope",
    ]
    if embedding:
        notes.append("embedding degree %d: small, which would enable a pairing-based transfer attack" % embedding)
    else:
        notes.append("no embedding degree <= 64: no pairing-based transfer found for this parameter set")
    if h > 1:
        notes.append("cofactor %d: implementations must clear or validate the cofactor" % h)
    return {
        "curve": key,
        "equation": c["equation"],
        "field_bits": p.bit_length(),
        "order_bits": n.bit_length(),
        "cofactor": h,
        "prime_field": prime_field,
        "prime_order": prime_order,
        "embedding_degree_le_64": embedding,
        "rho_group_operations": "2^%.1f" % (math.log2(rho) if rho > 0 else 0),
        "security_bits_rho": round(math.log2(rho), 1),
        "notes": notes,
        "not_evaluated": ["implementation constant-timeness", "fault attacks", "seed provenance"],
    }
