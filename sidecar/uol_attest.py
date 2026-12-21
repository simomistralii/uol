"""Detached hybrid signatures for UOL's own records: the audit log, the SBOM.

`sign(path, seed)` writes `<path>.sig` with an Ed25519 and an ML-DSA-65 (FIPS 204)
signature over the file's SHA-256, made with the same keys `uol pkg sign` uses
for that seed. `verify(path, trust, strict_pqc)` checks both against a trust file
in the format of packages (`<ed25519 key> ml-dsa-65:<sha256 of the ML-DSA key>`).

An audit log is hash chained, so signing the file signs its head and every entry
before it: `uol audit verify` checks the chain, and this checks who vouches for
it. An SBOM is deterministic, so a signature on it says which build it describes.
"""

from __future__ import annotations

import hashlib
import json
import os

import uol_crypto
import uol_pkg
import uol_signer

CONTEXT = b"uolattest/1"
SUFFIX = ".sig"


def _err(code: str, message: str) -> ValueError:
    return ValueError("%s: %s" % (code, message))


def _statement(path: str) -> bytes:
    """What is signed: the file's name (not its directory) and its SHA-256."""
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return json.dumps({"file": os.path.basename(path), "sha256": h.hexdigest(), "format": 1},
                      sort_keys=True, separators=(",", ":")).encode()


def sign(path: str, seed_hex: str) -> dict:
    if not os.path.isfile(path):
        raise _err("UOL-ATTEST-001", "%s is not a file" % path)
    seed = bytes.fromhex(seed_hex.strip())
    if len(seed) != 32:
        raise _err("UOL-ATTEST-001", "the signing seed must be 32 bytes of hex")
    if not uol_signer.available():
        raise _err("UOL-ATTEST-001", "an attestation is signed with ML-DSA too, which needs uol-signer (cargo build)")
    body = _statement(path)
    public_key = uol_crypto.ed25519_pubkey(seed)
    pq = uol_signer.call("mldsa_sign", seed=seed.hex(), message=body.hex(), context=CONTEXT.hex())
    sig = {
        "scheme": uol_pkg.HYBRID,
        "statement": json.loads(body),
        "public_key": public_key.hex(),
        "signature": uol_crypto.ed25519_sign(seed, body).hex(),
        "pq_public_key": pq["public_key"],
        "pq_signature": pq["signature"],
    }
    with open(path + SUFFIX, "w", encoding="utf-8") as fh:
        json.dump(sig, fh, indent=2, sort_keys=True)
        fh.write("\n")
    fingerprint = uol_pkg.pq_fingerprint(bytes.fromhex(pq["public_key"]))
    return {"signed": path + SUFFIX, "sha256": sig["statement"]["sha256"], "public_key": public_key.hex(),
            "trust_line": "%s ml-dsa-65:%s" % (public_key.hex(), fingerprint)}


def verify(path: str, trust_path: str | None, strict_pqc: bool = False) -> dict:
    sig_path = path + SUFFIX
    if not os.path.isfile(path) or not os.path.isfile(sig_path):
        raise _err("UOL-ATTEST-002", "%s and %s are both required" % (path, sig_path))
    if not trust_path:
        raise _err("UOL-ATTEST-003", "no trust anchor: pass the file of trusted keys (a key in the signature proves nothing)")
    with open(sig_path, "r", encoding="utf-8") as fh:
        sig = json.load(fh)
    if sig.get("scheme") != uol_pkg.HYBRID:
        raise _err("UOL-ATTEST-002", "unsupported signature scheme %r" % sig.get("scheme"))
    body = _statement(path)
    if json.loads(body) != sig.get("statement"):
        raise _err("UOL-ATTEST-002", "%s changed since it was signed (or the signature is for another file)" % path)
    trusted = uol_pkg.read_trust(trust_path)
    public_key = str(sig.get("public_key", "")).lower()
    if public_key not in trusted:
        raise _err("UOL-ATTEST-003", "signed by %s, which is not in %s" % (public_key, trust_path))
    try:
        ok = uol_crypto.ed25519_verify(bytes.fromhex(public_key), body, bytes.fromhex(sig.get("signature", "")))
    except ValueError:
        ok = False
    if not ok:
        raise _err("UOL-ATTEST-002", "the Ed25519 signature does not verify")
    pq_key = str(sig.get("pq_public_key", "")).lower()
    anchored = trusted[public_key]
    try:
        fingerprint = uol_pkg.pq_fingerprint(bytes.fromhex(pq_key))
    except ValueError:
        raise _err("UOL-ATTEST-002", "the ML-DSA public key is not hex") from None
    if anchored is not None and fingerprint != anchored:
        raise _err("UOL-ATTEST-003", "the ML-DSA key is not the one %s trusts for %s" % (trust_path, public_key[:16]))
    if anchored is None and strict_pqc:
        raise _err("UOL-ATTEST-004", "--strict-pqc: %s names no ML-DSA key for %s" % (trust_path, public_key[:16]))
    if not uol_signer.available():
        raise _err("UOL-ATTEST-001", "checking the ML-DSA signature needs uol-signer (cargo build)")
    out = uol_signer.call("mldsa_verify", public_key=pq_key, message=body.hex(), context=CONTEXT.hex(),
                          signature=str(sig.get("pq_signature", "")))
    if not out.get("valid"):
        raise _err("UOL-ATTEST-002", "the ML-DSA signature does not verify")
    return {"verified": True, "file": path, "sha256": sig["statement"]["sha256"], "public_key": public_key,
            "post_quantum": "verified" if anchored is not None else "unanchored"}
