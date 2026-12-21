"""Key rotation: move everything from an old key to a new one, with a proof that
the same person holds both.

`rotate` signs two things and sends nothing:

- a statement, "UOL key rotation v1", naming the chain, the old address and the
  new one, signed by the old key and by the new key, each with the message
  signature its chain's wallets already check (EIP-191 personal_sign on EVM
  chains, BIP-137 on Bitcoin, Litecoin and Dogecoin, Ed25519 on Solana);
- a transaction that sweeps the old address to the new one (the whole balance,
  less the fee), which the program broadcasts when it chooses.

`verify` checks a proof offline, with public data only: it recovers or checks
each signer's key and compares it with the address the statement names.

A Taproot (P2TR) address has no BIP-137 form. Its signature is BIP-340 under the
output key, over a tagged hash of the statement ("UOL/rotation"): UOL's own
scheme, checked by `verify`, and named as such in the proof.
"""

from __future__ import annotations

import base64
import hashlib

import uol_address
import uol_crypto
import uol_signer

VERSION = "UOL key rotation v1"

MAGIC = {
    "btc": b"Bitcoin Signed Message:\n",
    "ltc": b"Litecoin Signed Message:\n",
    "doge": b"Dogecoin Signed Message:\n",
}
EVM = ("eth", "bnb", "polygon", "arbitrum", "optimism", "base", "avalanche")
MAX_PROOF = 4096


def _err(code: str, msg: str) -> ValueError:
    return ValueError("%s: %s" % (code, msg))


def statement(chain: str, old: str, new: str) -> str:
    return "%s\nchain: %s\nfrom: %s\nto: %s\n" % (VERSION, chain, old, new)


def _varint(n: int) -> bytes:
    if n < 0xFD:
        return bytes([n])
    if n <= 0xFFFF:
        return b"\xfd" + n.to_bytes(2, "little")
    return b"\xfe" + n.to_bytes(4, "little")


def _bip137_digest(family: str, msg: bytes) -> bytes:
    magic = MAGIC[family]
    data = _varint(len(magic)) + magic + _varint(len(msg)) + msg
    return hashlib.sha256(hashlib.sha256(data).digest()).digest()


def _eip191_digest(msg: bytes) -> bytes:
    return uol_crypto.keccak256(b"\x19Ethereum Signed Message:\n" + str(len(msg)).encode() + msg)


def _tagged(msg: bytes) -> bytes:
    return uol_crypto.tagged_hash("UOL/rotation", msg)


def _recover(digest: bytes, r: int, s: int, recid: int):
    """The public key (x, y) an ECDSA signature recovers to, or None."""
    p, n = uol_crypto.P_SECP, uol_crypto.N_SECP
    if not (0 < r < n and 0 < s < n) or recid not in (0, 1, 2, 3):
        return None
    x = r + (recid >> 1) * n
    if x >= p:
        return None
    y2 = (pow(x, 3, p) + 7) % p
    y = pow(y2, (p + 1) // 4, p)
    if y * y % p != y2:
        return None
    if y & 1 != recid & 1:
        y = p - y
    e = int.from_bytes(digest, "big") % n
    rinv = pow(r, n - 2, n)
    q = uol_crypto.point_add(uol_crypto.point_mul(s * rinv % n, (x, y)),
                             uol_crypto.point_mul((n - e) * rinv % n))
    return q


def _compressed(pt) -> bytes:
    return bytes([2 + (pt[1] & 1)]) + pt[0].to_bytes(32, "big")


def _btc_kind(chain: str, address: str) -> str:
    info = uol_address.validate(chain, address, strict=True)
    return info.get("kind") or ""


def _sign(acct: dict, chain: str, msg: bytes) -> dict:
    """One key's signature over the statement, in its chain's own form."""
    family = uol_crypto.family_of(chain)
    key = acct["key"]
    if family in EVM:
        r, s, recid = uol_crypto.ecdsa_sign_recoverable(key, _eip191_digest(msg))
        sig = r.to_bytes(32, "big") + s.to_bytes(32, "big") + bytes([27 + recid])
        return {"scheme": "eip191", "signature": "0x" + sig.hex()}
    if family == "sol":
        return {"scheme": "ed25519", "signature": uol_crypto.ed25519_sign(key, msg).hex()}
    if family in MAGIC:
        if acct.get("type") == "p2tr":
            sig = uol_crypto.schnorr_sign_taproot(key, _tagged(msg))
            return {"scheme": "uol-bip340-taproot", "signature": sig.hex()}
        r, s, recid = uol_crypto.ecdsa_sign_recoverable(key, _bip137_digest(family, msg))
        kind = _btc_kind(chain, acct["address"])
        base = {"p2pkh": 31, "p2sh": 35, "p2wpkh": 39}.get(kind)
        if base is None:
            raise _err("UOL-ROTATE-004", "a %s address has no message signature UOL can make" % (kind or "this"))
        sig = bytes([base + recid]) + r.to_bytes(32, "big") + s.to_bytes(32, "big")
        return {"scheme": "bip137", "signature": base64.b64encode(sig).decode()}
    raise _err("UOL-ROTATE-004", "rotation is not built for %s" % chain)


def _check(chain: str, address: str, scheme: str, signature: str, msg: bytes) -> bool:
    """Whether `signature` is `address`'s signature over `msg`, from public data only."""
    family = uol_crypto.family_of(chain)
    try:
        if family in EVM and scheme == "eip191":
            sig = bytes.fromhex(signature[2:] if signature.startswith("0x") else signature)
            if len(sig) != 65 or sig[64] not in (27, 28):
                return False
            q = _recover(_eip191_digest(msg), int.from_bytes(sig[:32], "big"), int.from_bytes(sig[32:64], "big"),
                         sig[64] - 27)
            if q is None:
                return False
            raw = q[0].to_bytes(32, "big") + q[1].to_bytes(32, "big")
            return uol_crypto.keccak256(raw)[-20:].hex() == address.lower()[2:]
        if family == "sol" and scheme == "ed25519":
            sig = bytes.fromhex(signature)
            return len(sig) == 64 and uol_crypto.ed25519_verify(uol_crypto.b58decode(address), msg, sig)
        if family in MAGIC and scheme == "uol-bip340-taproot":
            program = uol_address.validate(chain, address, strict=True)
            if program.get("kind") != "p2tr":
                return False
            out_key = uol_address.output_script(chain, address)[2:]
            return uol_crypto.schnorr_verify(out_key, _tagged(msg), bytes.fromhex(signature))
        if family in MAGIC and scheme == "bip137":
            sig = base64.b64decode(signature, validate=True)
            if len(sig) != 65 or not 31 <= sig[0] <= 42:
                return False
            header = sig[0]
            kind = {31: "p2pkh", 35: "p2sh", 39: "p2wpkh"}[header - (header - 31) % 4]
            if _btc_kind(chain, address) != kind:
                return False
            q = _recover(_bip137_digest(family, msg), int.from_bytes(sig[1:33], "big"),
                         int.from_bytes(sig[33:65], "big"), (header - 31) % 4)
            if q is None:
                return False
            h = uol_crypto.hash160(_compressed(q))
            script = uol_address.output_script(chain, address)
            if kind == "p2pkh":
                return script == b"\x76\xa9\x14" + h + b"\x88\xac"
            if kind == "p2wpkh":
                return script == b"\x00\x14" + h
            redeem = b"\x00\x14" + h
            return script == b"\xa9\x14" + uol_crypto.hash160(redeem) + b"\x87"
    except (ValueError, KeyError, TypeError):
        return False
    return False


def prove(old_mnemonic: str, new_mnemonic: str, chain: str, opts: dict | None = None) -> dict:
    """The statement and both signatures. No node is asked anything."""
    opts = opts or {}
    c = uol_crypto.normalize_chain(chain)
    old = uol_crypto.derive_account(old_mnemonic, c, opts.get("from_path"))
    new = uol_crypto.derive_account(new_mnemonic, c, opts.get("to_path"))
    if old["address"] == new["address"]:
        raise _err("UOL-ROTATE-004", "the old and the new key are the same key (%s); rotation moves to another one"
                   % old["address"])
    text = statement(c, old["address"], new["address"])
    msg = text.encode()
    a, b = _sign(old, c, msg), _sign(new, c, msg)
    for acct, s in ((old, a), (new, b)):
        if not _check(c, acct["address"], s["scheme"], s["signature"], msg):
            raise _err("UOL-ROTATE-002", "a signature just made does not verify; nothing is returned")
    return {"statement": text, "chain": c, "from": old["address"], "to": new["address"], "scheme": a["scheme"],
            "new_scheme": b["scheme"], "old_signature": a["signature"], "new_signature": b["signature"],
            "from_path": old["path"], "to_path": new["path"], "signer": uol_signer.name()}


def verify(proof) -> dict:
    """Check a rotation proof offline. A proof that does not parse is refused; one
    that parses but whose signatures do not hold is answered `valid: false`."""
    if not isinstance(proof, dict):
        raise _err("UOL-ROTATE-002", "a rotation proof is the map rotate returned")
    for name in ("statement", "chain", "from", "to", "scheme", "old_signature", "new_signature", "new_scheme"):
        if name == "new_scheme" and name not in proof:
            continue
        if not isinstance(proof.get(name), str) or len(proof[name]) > MAX_PROOF:
            raise _err("UOL-ROTATE-002", "a rotation proof needs %r as text" % name)
    try:
        c = uol_crypto.normalize_chain(proof["chain"])
    except ValueError as exc:
        raise _err("UOL-ROTATE-002", str(exc)) from None
    expected = statement(c, proof["from"], proof["to"])
    out = {"chain": c, "from": proof["from"], "to": proof["to"]}
    if proof["statement"] != expected:
        return dict(out, valid=False, reason="the statement does not say what the proof's fields say")
    msg = expected.encode()
    if not _check(c, proof["from"], proof["scheme"], proof["old_signature"], msg):
        return dict(out, valid=False, reason="the old key's signature does not hold")
    new_scheme = proof.get("new_scheme", proof["scheme"])
    if not _check(c, proof["to"], new_scheme, proof["new_signature"], msg):
        return dict(out, valid=False, reason="the new key's signature does not hold")
    return dict(out, valid=True, reason="both keys signed this statement")


def rotate(old_mnemonic: str, new_mnemonic: str, chain: str, opts: dict, urls: list) -> dict:
    """The proof, and the signed sweep of the old address to the new one."""
    import uol_btc
    import uol_sol
    import uol_tx

    opts = dict(opts or {})
    proof = prove(old_mnemonic, new_mnemonic, chain, opts)
    c = proof["chain"]
    family = uol_crypto.family_of(c)
    tx = {k: v for k, v in opts.items() if k not in ("from_path", "to_path")}
    tx["to"] = proof["to"]
    if opts.get("from_path"):
        tx["path"] = opts["from_path"]
    if family in EVM:
        tx["value"] = "all"
        signed = uol_tx.build(c, old_mnemonic, tx, urls)
    elif family == "sol":
        tx["amount"] = "all"
        signed = uol_sol.build(old_mnemonic, c, tx, urls)
    else:
        tx["amount"] = "all"
        signed = uol_btc.build(old_mnemonic, c, tx, urls)
    return {"proof": proof, "tx": signed, "from": proof["from"], "to": proof["to"], "chain": c}
