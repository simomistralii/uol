"""FROST with no dealer: a distributed key generation, so no one ever holds the key.

`uol frost deal` makes the key on one machine, which holds the whole key for a
moment. Here each of the n participants makes a random polynomial of their own;
the group's key is the sum of their secrets, and each participant's share is
the sum of what every polynomial gives at their identifier. No machine ever
sees the sum of the secrets. This is the Pedersen DKG with proofs of knowledge
that FROST's paper gives (Komlo and Goldberg, figure 1), as the Zcash
Foundation's frost-core builds it, and it is checked against that crate's
published vectors.

Three steps, on each participant's machine, with files carried between them:

1. `begin`: make the polynomial, keep it in a secret file, and write a public
   round-1 file: the commitment to the polynomial, a proof that its maker knows
   the secret (so no one can pick their commitment to cancel another's), and a
   public key for receiving round-2 shares.
2. `round2`, with every other participant's round-1 file: check each proof, and
   write one round-2 file for each other participant, holding their share of
   this polynomial, encrypted to them. The polynomial is then erased; only this
   participant's own value is kept.
3. `finish`, with the round-2 files addressed to this participant: decrypt each
   share, check it against its sender's commitment, add them up, and write an
   ordinary share file and group.json, the same files `deal` makes.

Round 1 must reach everyone unchanged and the same for everyone. So `round2`
and `finish` print a fingerprint of the whole set of round-1 files: the
participants compare it by a channel they trust (read aloud, a signed message)
before they use the key. Two machines that print the same fingerprint built the
same key.

The round-2 shares are encrypted with ECDH on secp256k1, keys derived with
HKDF-SHA256 from the shared point, the fingerprint and both identifiers, and
HMAC-SHA256 in counter mode, encrypt then MAC. A file that was changed, or that
is addressed to someone else, is refused before anything is decrypted.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os

import uol_crypto
import uol_frost as f
import uol_musig_psbt

CONTEXT = f.RFC.encode()
SECRET_FORMAT = "uol-frost-dkg-secret/1"
ROUND1_FORMAT = "uol-frost-dkg-round1/1"
ROUND2_FORMAT = "uol-frost-dkg-round2/1"


def _err(code: str, message: str) -> ValueError:
    return ValueError("%s: %s" % (code, message))


def hdkg(m: bytes) -> int:
    return f._hash_to_field(m, CONTEXT + b"dkg")


def _challenge(identifier: int, verifying_key, R) -> int:
    return hdkg(f.ser_scalar(identifier) + f.ser_element(verifying_key) + f.ser_element(R))


def proof_of_knowledge(identifier: int, a0: int, rand=None) -> bytes:
    k = f._random_scalar(rand)
    R = f._secret_mul(k)
    mu = (k + a0 * _challenge(identifier, f._secret_mul(a0), R)) % f.N
    return f.ser_element(R) + f.ser_scalar(mu)


def verify_proof(identifier: int, commitment: list, proof: bytes) -> bool:
    try:
        if len(proof) != 65:
            return False
        R, mu = f.de_element(proof[:33]), f.de_scalar(proof[33:])
    except ValueError:
        return False
    c = _challenge(identifier, commitment[0], R)
    return R == f._add(f._mul(mu), f._neg(f._mul(c, commitment[0])))


# ------------------------------------------------------------------ files

def _write_new(path: str, data: dict, mode: int) -> None:
    f._write_new(path, data, mode)


def _read(path: str) -> dict:
    try:
        with open(path, "rb") as fh:
            raw = fh.read(f.MAX_FILE + 1)
    except OSError as e:
        raise _err("UOL-FROST-008", "cannot read %s: %s" % (path, e.strerror or e)) from None
    if len(raw) > f.MAX_FILE:
        raise _err("UOL-FROST-008", "%s is larger than a FROST file can be" % path)
    try:
        data = json.loads(raw)
    except (ValueError, RecursionError):
        raise _err("UOL-FROST-008", "%s is not a UOL FROST file (not JSON)" % path) from None
    if not isinstance(data, dict):
        raise _err("UOL-FROST-008", "%s is not a UOL FROST file" % path)
    return data


def _replace_secret(path: str, data: dict) -> None:
    """Write the new secret file next to the old one, then erase the old one."""
    tmp = path + ".new"
    if os.path.exists(tmp):
        uol_musig_psbt._erase(tmp)
    _write_new(tmp, data, 0o600)
    uol_musig_psbt._erase(path)
    os.rename(tmp, path)


def _params(data: dict) -> tuple:
    try:
        chain, k, n = data["chain"], int(data["threshold"]), int(data["count"])
        if not isinstance(chain, str) or not 2 <= k <= n <= f.MAX_SIGNERS:
            raise ValueError
    except (KeyError, TypeError, ValueError):
        raise _err("UOL-FROST-008", "the threshold, count or chain of a DKG file is missing or impossible") from None
    return chain, k, n


def _parse_round1(data: dict) -> dict:
    """A round-1 file, checked: its fields, and its proof of knowledge."""
    try:
        if data.get("format") != ROUND1_FORMAT:
            raise ValueError("not a DKG round-1 file")
        chain, k, n = _params(data)
        ident = int(data["identifier"])
        if not 1 <= ident <= n:
            raise ValueError("identifier %d is outside 1..%d" % (ident, n))
        commitment = [f.de_element(bytes.fromhex(c)) for c in data["commitment"]]
        if len(commitment) != k:
            raise ValueError("participant %d's commitment has %d terms; a threshold of %d needs %d"
                             % (ident, len(commitment), k, k))
        enc = f.de_element(bytes.fromhex(data["encryption_key"]))
        proof = bytes.fromhex(data["proof"])
    except (AttributeError, KeyError, TypeError, ValueError, OverflowError) as e:
        raise _err("UOL-FROST-008", "%s" % e) from None
    if not verify_proof(ident, commitment, proof):
        raise _err("UOL-FROST-009", "participant %d's proof of knowledge does not verify: their commitment "
                                    "cannot be trusted, so this key generation stops here" % ident)
    return {"chain": chain, "threshold": k, "count": n, "identifier": ident, "commitment": commitment,
            "encryption_key": enc, "raw": data}


def _canonical(data: dict) -> bytes:
    keep = {k: data[k] for k in ("format", "chain", "threshold", "count", "identifier", "commitment",
                                 "encryption_key", "proof")}
    return json.dumps(keep, sort_keys=True, separators=(",", ":")).encode()


def fingerprint(round1: dict) -> bytes:
    """One digest of every round-1 file, in identifier order."""
    h = hashlib.sha256(b"uol/frost/dkg/round1-set/v1")
    for ident in sorted(round1):
        body = _canonical(round1[ident]["raw"])
        h.update(len(body).to_bytes(4, "big") + body)
    return h.digest()


def show(digest: bytes) -> str:
    text = digest.hex()[:32]
    return " ".join(text[i:i + 4] for i in range(0, 32, 4))


# ------------------------------------------------------------------ the encrypted round-2 share

def _hkdf(ikm: bytes, info: bytes, length: int) -> bytes:
    prk = hmac.new(b"uol/frost/dkg/v1", ikm, hashlib.sha256).digest()
    out, block, counter = b"", b"", 1
    while len(out) < length:
        block = hmac.new(prk, block + info + bytes([counter]), hashlib.sha256).digest()
        out += block
        counter += 1
    return out[:length]


def _keys(own_secret: int, their_public, session: bytes, sender: int, recipient: int) -> tuple:
    shared = f._mul(own_secret, their_public)
    material = _hkdf(shared[0].to_bytes(32, "big"), session + f.ser_scalar(sender) + f.ser_scalar(recipient), 64)
    return material[:32], material[32:]


def _stream(key: bytes, n: int) -> bytes:
    out, counter = b"", 0
    while len(out) < n:
        out += hmac.new(key, b"stream" + counter.to_bytes(4, "big"), hashlib.sha256).digest()
        counter += 1
    return out[:n]


def seal(own_secret: int, their_public, session: bytes, sender: int, recipient: int, share: int) -> dict:
    enc_key, mac_key = _keys(own_secret, their_public, session, sender, recipient)
    ct = bytes(a ^ b for a, b in zip(f.ser_scalar(share), _stream(enc_key, 32)))
    tag = hmac.new(mac_key, ct, hashlib.sha256).digest()
    return {"ciphertext": ct.hex(), "tag": tag.hex()}


def unseal(own_secret: int, their_public, session: bytes, sender: int, recipient: int, box: dict) -> int:
    enc_key, mac_key = _keys(own_secret, their_public, session, recipient=recipient, sender=sender)
    try:
        ct, tag = bytes.fromhex(box["ciphertext"]), bytes.fromhex(box["tag"])
        if len(ct) != 32:
            raise ValueError
    except (KeyError, TypeError, ValueError, AttributeError):
        raise _err("UOL-FROST-008", "participant %d's round-2 file holds no readable share" % sender) from None
    if not hmac.compare_digest(hmac.new(mac_key, ct, hashlib.sha256).digest(), tag):
        raise _err("UOL-FROST-010", "participant %d's round-2 share does not authenticate: it was changed, or it "
                                    "was made for another set of round-1 files than this machine's" % sender)
    plain = bytes(a ^ b for a, b in zip(ct, _stream(enc_key, 32)))
    return int.from_bytes(plain, "big")


# ------------------------------------------------------------------ the three steps

def begin(chain: str, threshold: int, count: int, identifier: int, directory: str, rand=None) -> dict:
    chain = uol_crypto.normalize_chain(chain)
    if not chain.startswith("btc-") or chain == "btc-mainnet":
        raise _err("UOL-FROST-002", "a FROST Taproot key is a Bitcoin testnet or regtest key; %s is not "
                                    "supported" % chain)
    if not (isinstance(threshold, int) and isinstance(count, int) and isinstance(identifier, int)):
        raise _err("UOL-FROST-002", "the threshold, count and identifier are whole numbers")
    if not 2 <= threshold <= count <= f.MAX_SIGNERS:
        raise _err("UOL-FROST-002", "a FROST key needs 2 <= threshold <= participants <= %d (got %d of %d)"
                   % (f.MAX_SIGNERS, threshold, count))
    if not 1 <= identifier <= count:
        raise _err("UOL-FROST-002", "identifier %d is outside 1..%d" % (identifier, count))
    if os.path.exists(directory) and os.listdir(directory):
        raise _err("UOL-FROST-004", "%s is not empty; a key generation starts in a new, empty directory" % directory)
    coeffs = [f._random_scalar(rand) for _ in range(threshold)]
    commitment = [f._secret_mul(c) for c in coeffs]
    enc_secret = f._random_scalar(rand)
    public = {"format": ROUND1_FORMAT, "chain": chain, "threshold": threshold, "count": count,
              "identifier": identifier, "commitment": [f.ser_element(c).hex() for c in commitment],
              "encryption_key": f.ser_element(f._secret_mul(enc_secret)).hex(),
              "proof": proof_of_knowledge(identifier, coeffs[0], rand).hex()}
    secret = {"format": SECRET_FORMAT, "chain": chain, "threshold": threshold, "count": count,
              "identifier": identifier, "step": "round1", "coefficients": [f.ser_scalar(c).hex() for c in coeffs],
              "encryption_secret": f.ser_scalar(enc_secret).hex(), "round1": public}
    os.makedirs(directory, mode=0o700, exist_ok=True)
    _write_new(os.path.join(directory, "secret.json"), secret, 0o600)
    out = os.path.join(directory, "round1-%d.json" % identifier)
    _write_new(out, public, 0o644)
    coeffs[:] = [0] * len(coeffs)
    return {"round1": out, "identifier": identifier, "threshold": threshold, "count": count, "chain": chain}


def _secret(directory: str, step: str) -> tuple:
    path = os.path.join(directory, "secret.json")
    if not os.path.exists(path):
        raise _err("UOL-FROST-011", "%s holds no key generation in progress (no secret.json): run begin first, "
                                    "or this one is finished" % directory)
    data = _read(path)
    if data.get("format") != SECRET_FORMAT:
        raise _err("UOL-FROST-008", "%s is not a DKG secret file" % path)
    if data.get("step") != step:
        raise _err("UOL-FROST-011", "this key generation is at %s; this step needs %s"
                   % (data.get("step"), step))
    return path, data


def _round1_set(own: dict, paths: list) -> dict:
    chain, k, n = _params(own)
    me = int(own["identifier"])
    out = {me: _parse_round1(own["round1"])}
    for path in paths:
        parsed = _parse_round1(_read(path))
        if (parsed["chain"], parsed["threshold"], parsed["count"]) != (chain, k, n):
            raise _err("UOL-FROST-008", "participant %d's round-1 file is for a %d-of-%d key on %s; this one is "
                                        "%d-of-%d on %s" % (parsed["identifier"], parsed["threshold"],
                                                            parsed["count"], parsed["chain"], k, n, chain))
        if parsed["identifier"] in out:
            if parsed["identifier"] == me and _canonical(parsed["raw"]) == _canonical(own["round1"]):
                continue  # this participant's own file, given again: harmless
            raise _err("UOL-FROST-008", "two round-1 files claim identifier %d" % parsed["identifier"])
        out[parsed["identifier"]] = parsed
    missing = [i for i in range(1, n + 1) if i not in out]
    if missing:
        raise _err("UOL-FROST-011", "round 2 needs the round-1 file of every participant; missing: %s"
                   % ", ".join(map(str, missing)))
    return out


def round2(directory: str, round1_paths: list) -> dict:
    path, data = _secret(directory, "round1")
    me = int(data["identifier"])
    round1 = _round1_set(data, round1_paths)
    session = fingerprint(round1)
    coeffs = [f.de_scalar(bytes.fromhex(c)) for c in data["coefficients"]]
    enc_secret = f.de_scalar(bytes.fromhex(data["encryption_secret"]))
    files = []
    for j in sorted(round1):
        if j == me:
            continue
        box = seal(enc_secret, round1[j]["encryption_key"], session, me, j, f._poly(coeffs, j))
        out = os.path.join(directory, "round2-%d-to-%d.json" % (me, j))
        _write_new(out, dict(box, format=ROUND2_FORMAT, sender=me, recipient=j, session=session.hex()), 0o644)
        files.append(out)
    own_value = f._poly(coeffs, me)
    coeffs[:] = [0] * len(coeffs)
    kept = {k: v for k, v in data.items() if k != "coefficients"}
    kept.update(step="round2", own_value=f.ser_scalar(own_value).hex(), session=session.hex(),
                round1_set={str(i): round1[i]["raw"] for i in sorted(round1)})
    _replace_secret(path, kept)
    return {"round2": files, "identifier": me, "fingerprint": show(session)}


def finish(directory: str, round2_paths: list) -> dict:
    path, data = _secret(directory, "round2")
    chain, k, n = _params(data)
    me = int(data["identifier"])
    round1 = {int(i): _parse_round1(raw) for i, raw in data["round1_set"].items()}
    session = bytes.fromhex(data["session"])
    if fingerprint(round1) != session:
        raise _err("UOL-FROST-008", "the round-1 files kept in secret.json no longer match their fingerprint")
    enc_secret = f.de_scalar(bytes.fromhex(data["encryption_secret"]))
    total = f.de_scalar(bytes.fromhex(data["own_value"]))
    got = set()
    for p in round2_paths:
        box = _read(p)
        try:
            if box.get("format") != ROUND2_FORMAT:
                raise ValueError
            sender, recipient = int(box["sender"]), int(box["recipient"])
        except (KeyError, TypeError, ValueError):
            raise _err("UOL-FROST-008", "%s is not a DKG round-2 file" % p) from None
        if recipient != me:
            raise _err("UOL-FROST-008", "%s is addressed to participant %d; this is participant %d"
                       % (p, recipient, me))
        if sender not in round1 or sender == me:
            raise _err("UOL-FROST-008", "%s comes from participant %d, who is not in this key generation"
                       % (p, sender))
        if sender in got:
            raise _err("UOL-FROST-008", "two round-2 files come from participant %d" % sender)
        if box.get("session") != session.hex():
            raise _err("UOL-FROST-010", "participant %d made their round-2 file from another set of round-1 "
                                        "files: compare fingerprints, and start again" % sender)
        share = unseal(enc_secret, round1[sender]["encryption_key"], session, sender, me, box)
        if not f.vss_verify(share, me, round1[sender]["commitment"]):
            raise _err("UOL-FROST-009", "participant %d's share does not match their commitment: they sent a "
                                        "wrong value, so this key generation stops here" % sender)
        total = (total + share) % f.N
        got.add(sender)
    missing = [i for i in sorted(round1) if i != me and i not in got]
    if missing:
        raise _err("UOL-FROST-011", "finish needs the round-2 file of every other participant; missing: %s"
                   % ", ".join(map(str, missing)))
    commitment = [None] * k
    for parsed in round1.values():
        commitment = [f._add(a, b) for a, b in zip(commitment, parsed["commitment"])]
    if any(c is None for c in commitment) or not f.vss_verify(total, me, commitment):
        raise _err("UOL-FROST-009", "the summed share does not match the group's commitment")
    public = f._public(chain, k, n, commitment)
    public["dkg_fingerprint"] = show(session)
    _write_new(os.path.join(directory, "group.json"), public, 0o644)
    share_path = os.path.join(directory, "share-%d.json" % me)
    _write_new(share_path, dict(public, format=f.SHARE_FORMAT, identifier=me,
                                signing_share=f.ser_scalar(total).hex()), 0o600)
    total = 0
    uol_musig_psbt._erase(path)
    return {"share": share_path, "group": os.path.join(directory, "group.json"), "address": public["address"],
            "group_key": public["group_key"], "identifier": me, "threshold": k, "count": n, "chain": chain,
            "fingerprint": show(session)}
