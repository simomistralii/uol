"""Curve audit for UOL's `audit(curve)`.

Two audits run on every curve curvecheck carries, and they must agree.

The built-in one is deliberately narrow: it computes, from UOL's own parameter
table, a prime field and group order, no embedding degree up to 64, and the
generic discrete-log cost. curvecheck (vendored, `vendor/curvecheck`) runs its
own verdict on its own transcription of the standards: the thirteen SafeCurves
criteria, the X9.62 seed derivation and the cost of the best known attack.

Where both compute the same thing (the parameters themselves, the primality of
the field and of the order, a small embedding degree, the generic security in
bits) they must give the same answer. A disagreement is `UOL-AUDIT-001`, never
a tie-break: either UOL's table or one of the two computations is wrong, and an
audit that picked a winner would hide which. What curvecheck checks and the
built-in does not (the base point, the twist, the CM discriminant, rigidity,
the ladder, complete formulas, Elligator, anomalous and supersingular curves,
the seed) is reported beside the built-in answer, under "curvecheck".

Neither looks at code: constant time, faults and side channels are outside both,
and the report says so, so a reader cannot mistake it for a full audit.
"""

from __future__ import annotations

import math

import uol_labs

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

# The two pairing curves UOL verifies with: BN254 for Groth16 (`zk_verify`) and
# BLS12-381 for the sync committee (`light_client`). Their parameters are
# computed from each family's defining polynomial and seed rather than copied,
# so the table cannot carry a typo: BN (Barreto-Naehrig) with
# u = 0x44e992b44a6909f1, and BLS12 with x = -0xd201000000010000, G1 only.
_BN_U = 0x44E992B44A6909F1
_BLS_X = -0xD201000000010000
CURVES["bn254"] = {
    "p": 36 * _BN_U ** 4 + 36 * _BN_U ** 3 + 24 * _BN_U ** 2 + 6 * _BN_U + 1,
    "n": 36 * _BN_U ** 4 + 36 * _BN_U ** 3 + 18 * _BN_U ** 2 + 6 * _BN_U + 1,
    "a": 0, "b": 3, "h": 1, "equation": "y^2 = x^3 + 3 (BN254, G1)",
    "pairing": {"family": "BN", "embedding_degree": 12,
                "published_security_bits": "about 100",
                "source": "Barbulescu and Duquesne 2019, after the special tower number field sieve"},
}
CURVES["bls12_381"] = {
    "p": (_BLS_X - 1) ** 2 * (_BLS_X ** 4 - _BLS_X ** 2 + 1) // 3 + _BLS_X,
    "n": _BLS_X ** 4 - _BLS_X ** 2 + 1,
    "a": 0, "b": 4, "h": (_BLS_X - 1) ** 2 // 3, "equation": "y^2 = x^3 + 4 (BLS12-381, G1)",
    "pairing": {"family": "BLS12", "embedding_degree": 12,
                "published_security_bits": "about 117 to 120",
                "source": "Barbulescu and Duquesne 2019, after the special tower number field sieve"},
}

_ALIASES = {"secp256r1": "p256", "prime256v1": "p256", "curve25519": "ed25519", "edwards25519": "ed25519",
            "alt_bn128": "bn254", "bn128": "bn254", "bls12-381": "bls12_381", "bls12381": "bls12_381"}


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


class AuditDisagreement(ValueError):
    """The built-in audit and curvecheck gave different answers to one question."""

    def __init__(self, code: str, message: str):
        super().__init__("%s: %s" % (code, message))
        self.code = code


#: how far the two generic-security figures may differ: one rounding step of the
#: one decimal both print (log2(sqrt(n)) here, log2(n)/2 in curvecheck)
_BITS_TOLERANCE = 0.1


def audit(curve: str) -> dict:
    """Audit one curve: the built-in checks, and curvecheck's beside them."""
    asked = curve.strip().lower()
    key = _ALIASES.get(asked, asked)
    if key not in CURVES:
        raise ValueError("no parameter set for curve %r (known: %s)" % (curve, ", ".join(sorted(CURVES))))
    # a name curvecheck carries in its own shape (curve25519 is its Montgomery
    # form) is audited in that shape; the built-in table has one entry for both
    lab_curve = uol_labs.curvecheck_curve(asked if asked in uol_labs.CURVECHECK_NAMES else key)
    return audit_parameters(key, CURVES[key], lab_curve)


def audit_parameters(key: str, c: dict, lab_curve=None) -> dict:
    """Both audits on one parameter set; `lab_curve` is curvecheck's `Curve`, or None.

    `audit` passes UOL's table and curvecheck's own curve. A test passes a broken
    parameter set to both, to show each flags it, or a broken one to one side
    only, to show the disagreement is refused.
    """
    report = _builtin(key, c)
    if lab_curve is None:
        report["backend"] = "uol builtin"
        report["notes"].append("curvecheck does not carry this curve, so the built-in checks are the whole audit"
                               if uol_labs.curvecheck is not None
                               else "curvecheck is not available in this build: the built-in checks ran alone")
        return report
    lab = uol_labs.curvecheck_audit(lab_curve)
    agreed = _compare(key, c, report, lab)
    checks = {check["key"]: check["status"] for check in lab["checks"]}
    k, capped = lab["cost"]["embedding_degree"], lab["cost"]["embedding_capped"]
    report["backend"] = lab["backend"]
    report["curvecheck"] = {
        "curve": lab["curve"],
        "shape": lab["shape"],
        "agreed": agreed,
        "criteria": checks,
        "failed": lab["summary"]["failed"],
        "partial": lab["summary"]["partial"],
        "rho_bits": lab["cost"]["rho_bits"],
        "embedding_degree_le_10000": None if capped else k,
        "seed": {"applicable": lab["seed"]["applicable"], "derives": lab["seed"]["derives"]},
        # curvecheck's conclusion is written for the published curve, not for a
        # parameter set someone changed
        "conclusion": lab["conclusion"] if lab["published_parameters"] else None,
        "not_checked": lab["not_checked"],
    }
    report["notes"].append(
        "%s ran its %d criteria on %s and agrees on %s; what it checks beyond the built-in audit is under "
        "\"curvecheck\"" % (lab["backend"], len(checks), lab["curve"], ", ".join(agreed)))
    return report


def _disagree(key: str, what: str, lab_says, builtin_says):
    raise AuditDisagreement(
        "UOL-AUDIT-001", "curvecheck and the built-in audit disagree on %s's %s: curvecheck says %s, the built-in says %s; one of them, or UOL's table, is wrong"
        % (key, what, lab_says, builtin_says))


def _compare(key: str, c: dict, report: dict, lab: dict) -> list:
    """Every property both audits compute, checked equal; the names of those compared."""
    lp = lab["parameters"]
    p = c["p"]
    ours = (c["p"], c["n"], c["h"])
    theirs = (lp["p"], lp["n"], lp["h"])
    if lp["shape"] == "short-weierstrass" and c["b"] is not None:
        ours += (c["a"] % p, c["b"] % p)
        theirs += (lp["a"] % lp["p"], lp["b"] % lp["p"])
    if ours != theirs:
        names = ("p", "n", "h", "a", "b")
        differ = ", ".join(names[i] for i in range(len(ours)) if ours[i] != theirs[i])
        raise AuditDisagreement("UOL-AUDIT-001", "curvecheck and the built-in audit disagree on %s's parameters: %s"
                                " in UOL's table is not what curvecheck carries from the standard" % (key, differ))
    agreed = ["parameters"]
    field_prime = next(check["status"] for check in lab["checks"] if check["key"] == "field") == "pass"
    if field_prime != report["prime_field"]:
        _disagree(key, "prime_field", field_prime, report["prime_field"])
    agreed.append("prime_field")
    if lab["order_is_prime"] != report["prime_order"]:
        _disagree(key, "prime_order", lab["order_is_prime"], report["prime_order"])
    agreed.append("prime_order")
    if report["prime_order"]:
        # the built-in searches only a prime order; curvecheck's search runs further
        k, capped = lab["cost"]["embedding_degree"], lab["cost"]["embedding_capped"]
        theirs_small = k if (not capped and k is not None and k <= 64) else None
        if theirs_small != report["embedding_degree_le_64"]:
            _disagree(key, "embedding_degree_le_64", theirs_small, report["embedding_degree_le_64"])
        agreed.append("embedding_degree_le_64")
    if abs(lab["cost"]["security_bits"] - report["security_bits_rho"]) > _BITS_TOLERANCE:
        _disagree(key, "security_bits_rho", lab["cost"]["security_bits"], report["security_bits_rho"])
    agreed.append("security_bits_rho")
    return agreed


def _builtin(key: str, c: dict) -> dict:
    p, n, h = c["p"], c["n"], c["h"]
    prime_field = _is_probable_prime(p)
    prime_order = _is_probable_prime(n)
    embedding = _embedding_degree_small(p, n) if prime_order else None
    rho = math.sqrt(n)
    notes = [
        "field and group order primality checked with Miller-Rabin (deterministic bases for 64-bit, probabilistic above)",
        "rho cost is sqrt(group order) group operations: the work an attacker must do against a generic discrete-log attack",
        "constant-time implementation, faults and side channels are NOT evaluated, here or by curvecheck, "
        "which judges parameter sets, not code",
    ]
    pairing = c.get("pairing")
    if pairing:
        if embedding != pairing["embedding_degree"]:
            raise AuditDisagreement(
                "UOL-AUDIT-001",
                "%s: the table says embedding degree %d, the computation found %r"
                % (key, pairing["embedding_degree"], embedding))
        notes.append("embedding degree %d by design: this is a pairing curve (%s), and the pairing is what "
                     "verification uses; its security rests on the discrete log in the degree-%d extension field, "
                     "which is lower than the rho figure: %s bits, a published estimate (%s), not computed here"
                     % (embedding, pairing["family"], embedding, pairing["published_security_bits"], pairing["source"]))
        notes.append("not a curve to sign with in UOL: it is used only to verify proofs and committee signatures")
    elif embedding:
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
        "pairing_friendly": bool(pairing),
        "security_bits_pairing": pairing["published_security_bits"] if pairing else None,
        "notes": notes,
        "not_evaluated": ["implementation constant-timeness", "fault attacks", "seed provenance"],
    }
