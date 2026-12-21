"""FROST across machines: k of n signers spend a Taproot coin through a PSBT.

`uol frost deal` makes the key and one share file per signer; the coins sit at
the group's Taproot address. To spend them:

1. `psbt(node, address, {"to": ..., "amount": ..., "frost": group_key})` builds
   the PSBT online, with no key, and records the internal key (0x17).
2. Round 1, on the machine of each signer who takes part (at least k of them):
   `uol frost nonce share-i.json tx.psbt` adds that signer's two nonce
   commitments and keeps the two secret nonces on that machine.
3. Round 2, on the same machines, once the signing set is complete:
   `uol frost sign share-i.json tx.psbt` adds that signer's signature share. The
   signer that adds the last one checks every share against that signer's
   public key, adds them up, checks the BIP-340 signature against the output
   key, and finalises the PSBT into a raw transaction.

No BIP defines PSBT fields for FROST yet, so the commitments and shares go in
proprietary fields (BIP-174, type 0xFC) under the prefix "uolfrost": subtype 1
holds a signer's commitments (hiding then binding, 33 bytes each), subtype 2 its
signature share (32 bytes); the key data is the signer's identifier as a
32-byte scalar. Other software keeps proprietary fields and ignores them.

The signing set is every signer whose commitments are in the PSBT when round 2
starts, so round 1 is closed as soon as the first signature share is added. The
secret nonces are handled as MuSig2's are: sealed on disk under a key derived
from the signing share, in a file only its owner can read, bound to the exact
message and identifier, and erased before the signature share is computed.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os

import uol_btc
import uol_frost
import uol_musig_psbt
import uol_psbt

IN_TAP_INTERNAL_KEY = 0x17
IN_PROPRIETARY = 0xFC
PREFIX = b"uolfrost"
SUB_COMMITMENT = 0x01
SUB_SHARE = 0x02

_SUITE = uol_frost.Suite(uol_frost.TAPROOT)


def _err(code: str, message: str) -> ValueError:
    return ValueError("%s: %s" % (code, message))


def _key(sub: int, identifier: int) -> bytes:
    return bytes([len(PREFIX)]) + PREFIX + bytes([sub]) + uol_frost.ser_scalar(identifier)


def _fields(entries: list, sub: int) -> dict:
    """{identifier: value} of one kind of FROST field on one input."""
    head = bytes([IN_PROPRIETARY, len(PREFIX)]) + PREFIX + bytes([sub])
    out = {}
    for key, value in entries:
        if key[:len(head)] == head:
            try:
                ident = uol_frost.de_scalar(key[len(head):])
            except ValueError:
                raise _err("UOL-FROST-004", "a FROST field of this PSBT names no valid signer") from None
            if not 1 <= ident <= uol_frost.MAX_SIGNERS:
                raise _err("UOL-FROST-004", "a FROST field names signer %d, out of range" % ident)
            out[ident] = value
    return out


def _commitments(entries: list) -> dict:
    out = {}
    for ident, value in _fields(entries, SUB_COMMITMENT).items():
        try:
            if len(value) != 66:
                raise ValueError
            out[ident] = (uol_frost.de_element(value[:33]), uol_frost.de_element(value[33:]))
        except ValueError:
            raise _err("UOL-FROST-001", "signer %d's nonce commitments in the PSBT are malformed" % ident) from None
    return out


def _shares(entries: list) -> dict:
    out = {}
    for ident, value in _fields(entries, SUB_SHARE).items():
        try:
            out[ident] = uol_frost.de_scalar(value)
        except ValueError:
            raise _err("UOL-FROST-001", "signer %d's signature share in the PSBT is malformed" % ident) from None
    return out


# ------------------------------------------------------------------ building

def add_group(psbt: dict, group_key_hex, from_script: bytes) -> None:
    """Record the group's internal key on every input that spends its address."""
    try:
        group_key = uol_frost.de_element(bytes.fromhex(group_key_hex))
    except (TypeError, ValueError):
        raise _err("UOL-FROST-002", "\"frost\" is the group key from group.json, 33 bytes in hex") from None
    pkg = uol_frost.KeyPackage(0, None, group_key, {}, 2)
    if from_script != b"\x51\x20" + pkg.tweaked().group_key[0].to_bytes(32, "big"):
        raise _err("UOL-FROST-002", "the sending address is not the Taproot address of this FROST group key; "
                                    "group.json gives both")
    internal = pkg.even_y().group_key[0].to_bytes(32, "big")
    for entries in psbt["inputs"]:
        uol_psbt._set(entries, IN_TAP_INTERNAL_KEY, internal)


# ------------------------------------------------------------------ the sealed secret nonces

def _stream(share: int, commit: bytes, n: int) -> bytes:
    key = uol_frost.ser_scalar(share)
    out, counter = b"", 0
    while len(out) < n:
        out += hmac.new(key, b"uol/frost/nonces" + commit + counter.to_bytes(4, "big"), hashlib.sha256).digest()
        counter += 1
    return out[:n]


def _nonce_path(commit: bytes) -> str:
    return os.path.join(uol_musig_psbt.state_dir("frost"), hashlib.sha256(commit).hexdigest()[:40] + ".json")


def _keep(pkg, commit: bytes, nonces, msg: bytes) -> None:
    if isinstance(nonces, uol_frost.SealedNonces):
        sealed = nonces.sealed  # sealed by uol-signer already, the same bytes
    else:
        secret = uol_frost.ser_scalar(nonces[0]) + uol_frost.ser_scalar(nonces[1])
        sealed = bytes(a ^ b for a, b in zip(secret, _stream(pkg.share, commit, 64)))
    record = json.dumps({"group": uol_frost.ser_element(pkg.group_key).hex(), "id": pkg.identifier,
                         "msg": msg.hex(), "sealed": sealed.hex()}).encode()
    fd = os.open(_nonce_path(commit), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(record)


def _take(pkg, commit: bytes, msg: bytes) -> tuple:
    """The secret nonces behind `commit`, erased from disk before they are returned."""
    path = _nonce_path(commit)
    try:
        with open(path, "rb") as fh:
            record = json.loads(fh.read())
    except FileNotFoundError:
        raise _err("UOL-FROST-006", "this machine holds no secret nonces for this signer's commitments in the "
                                    "PSBT: they were made elsewhere, or already used (a nonce signs once). "
                                    "Start again from round 1 with a new PSBT") from None
    uol_musig_psbt._erase(path)  # first, so a crash below can never leave them to be used twice
    if record.get("group") != uol_frost.ser_element(pkg.group_key).hex() or record.get("id") != pkg.identifier:
        raise _err("UOL-FROST-006", "the secret nonces kept here belong to another share")
    if record.get("msg") != msg.hex():
        raise _err("UOL-FROST-007", "the transaction changed between the two rounds; the nonces are erased "
                                    "unused. Start again from round 1 with the new PSBT")
    sealed = bytes.fromhex(record["sealed"])
    if isinstance(pkg.share, uol_frost.ShareHandle):
        return uol_frost.SealedNonces(sealed, commit)  # opened in uol-signer, to sign
    plain = bytes(a ^ b for a, b in zip(sealed, _stream(pkg.share, commit, 64)))
    return int.from_bytes(plain[:32], "big"), int.from_bytes(plain[32:], "big")


# ------------------------------------------------------------------ the rounds

def _digests(psbt: dict) -> tuple:
    tx = psbt["tx"]
    spent = [uol_psbt.spent_output(psbt, n) for n in range(len(tx["inputs"]))]
    for n in range(len(tx["inputs"])):
        stype = uol_psbt._get(psbt["inputs"][n], uol_psbt.IN_SIGHASH_TYPE)
        if stype is not None and int.from_bytes(stype, "little") != 0:
            raise _err("UOL-PSBT-007", "input %d asks for sighash type %d; FROST inputs sign SIGHASH_DEFAULT"
                       % (n, int.from_bytes(stype, "little")))
    return spent, [uol_btc.sighash_taproot(tx["version"], tx["locktime"], tx["inputs"],
                                           [(v, sc) for v, sc, _p in spent], tx["outputs"], n)
                   for n in range(len(tx["inputs"]))]


def _ours(psbt: dict, spent: list, pkg) -> list:
    script = b"\x51\x20" + pkg.tweaked().group_key[0].to_bytes(32, "big")
    mine = [n for n, (_v, sc, _p) in enumerate(spent) if sc == script]
    if not mine:
        raise _err("UOL-PSBT-005", "no input of this PSBT spends this FROST group's address")
    internal = pkg.even_y().group_key[0].to_bytes(32, "big")
    for n in mine:
        have = uol_psbt._get(psbt["inputs"][n], IN_TAP_INTERNAL_KEY)
        if have is not None and have != internal:
            raise _err("UOL-FROST-002", "input %d names another internal key than this group's" % n)
    return mine


def _open(share_path: str, chain: str) -> tuple:
    data, pkg = uol_frost.load(share_path, need_share=True)
    if data["chain"] != chain:
        raise _err("UOL-FROST-002", "this share is for %s, and the PSBT was given for %s" % (data["chain"], chain))
    return data, pkg


def nonce_round(share_path: str, chain: str, psbt_text: str, opts: dict | None = None) -> dict:
    """Round 1: add this signer's nonce commitments to every input of the group."""
    _data, pkg = _open(share_path, chain)
    share = pkg.share
    try:
        return _nonce_round(pkg, chain, psbt_text, opts or {})
    finally:
        if isinstance(share, uol_frost.ShareHandle):
            share.close()  # the signer wipes the share


def _nonce_round(pkg, chain: str, psbt_text: str, opts: dict) -> dict:
    network = chain.partition("-")[2]
    psbt = uol_psbt.decode(psbt_text)
    spent, digests = _digests(psbt)
    shown = uol_musig_psbt._show(psbt, spent, network, opts)
    added = 0
    for n in _ours(psbt, spent, pkg):
        entries = psbt["inputs"][n]
        if _fields(entries, SUB_SHARE):
            raise _err("UOL-FROST-005", "input %d already holds a signature share: the signing set is closed, "
                                        "and a new signer would make the shares already given useless" % n)
        if pkg.identifier in _fields(entries, SUB_COMMITMENT):
            raise _err("UOL-FROST-005", "input %d already holds this signer's commitments; round 1 is done "
                                        "once per PSBT" % n)
        nonces, (d, e) = uol_frost.commit(_SUITE, pkg.share)
        commit = uol_frost.ser_element(d) + uol_frost.ser_element(e)
        _keep(pkg, commit, nonces, digests[n])
        nonces = None
        uol_psbt._set(entries, IN_PROPRIETARY, commit, keydata=_key(SUB_COMMITMENT, pkg.identifier))
        added += 1
    signers = _signing_set(psbt, spent, pkg)
    out = {"psbt": uol_psbt.encode(psbt), "round": "nonce", "commitments_added": added,
           "signers": signers, "threshold": pkg.threshold, "ready_to_sign": len(signers) >= pkg.threshold,
           "complete": False, "network": network, "identifier": pkg.identifier, "signed_locally": True}
    out.update(shown)
    pkg.share = None
    return out


def _signing_set(psbt: dict, spent: list, pkg) -> list:
    sets = {tuple(sorted(_fields(psbt["inputs"][n], SUB_COMMITMENT))) for n in _ours(psbt, spent, pkg)}
    if len(sets) > 1:
        raise _err("UOL-FROST-003", "the inputs of this PSBT have different signing sets; each signer takes "
                                    "part in every input or in none")
    return list(sets.pop()) if sets else []


def sign_round(share_path: str, chain: str, psbt_text: str, opts: dict | None = None) -> dict:
    """Round 2: add this signer's signature share; the last one finalises."""
    _data, pkg = _open(share_path, chain)
    share = pkg.share
    try:
        return _sign_round(pkg, chain, psbt_text, opts or {})
    finally:
        if isinstance(share, uol_frost.ShareHandle):
            share.close()  # the signer wipes the share


def _sign_round(pkg, chain: str, psbt_text: str, opts: dict) -> dict:
    network = chain.partition("-")[2]
    psbt = uol_psbt.decode(psbt_text)
    spent, digests = _digests(psbt)
    shown = uol_musig_psbt._show(psbt, spent, network, opts)
    signers = _signing_set(psbt, spent, pkg)
    if len(signers) < pkg.threshold:
        raise _err("UOL-FROST-005", "round 2 needs the commitments of %d signers; the PSBT has %d (%s)"
                   % (pkg.threshold, len(signers), ", ".join(map(str, signers)) or "none"))
    if pkg.identifier not in signers:
        raise _err("UOL-FROST-005", "signer %d gave no commitments in round 1, so is not in this signing set"
                   % pkg.identifier)
    tweaked = pkg.tweaked()
    todo = []
    for n in _ours(psbt, spent, pkg):
        entries = psbt["inputs"][n]
        if pkg.identifier in _fields(entries, SUB_SHARE):
            continue
        commitments = _commitments(entries)
        commit = uol_frost.ser_element(commitments[pkg.identifier][0]) + \
            uol_frost.ser_element(commitments[pkg.identifier][1])
        todo.append((n, commitments, commit))
    # every nonce of this PSBT is taken off the disk before any is used, so a
    # refusal on one input leaves none of this signer's nonces behind
    taken, refusal = {}, None
    for n, _c, commit in todo:
        try:
            taken[n] = _take(pkg, commit, digests[n])
        except ValueError as exc:
            refusal = refusal or exc
    if refusal is not None:
        raise refusal
    added = 0
    for n, commitments, _commit in todo:
        z = uol_frost.sign_share(_SUITE, tweaked, taken.pop(n), commitments, digests[n])
        uol_psbt._set(psbt["inputs"][n], IN_PROPRIETARY, uol_frost.ser_scalar(z),
                      keydata=_key(SUB_SHARE, pkg.identifier))
        added += 1
    tweaked.share = pkg.share = None
    waiting = _waiting(psbt, spent, pkg)
    out = {"round": "sign", "shares_added": added, "signers": signers, "waiting_for": waiting,
           "complete": not waiting, "network": network, "identifier": pkg.identifier, "signed_locally": True}
    out.update(shown)
    if not waiting:
        out.update(_finalise(psbt, digests, spent, pkg, opts))
    out["psbt"] = uol_psbt.encode(psbt)
    return out


def _waiting(psbt: dict, spent: list, pkg) -> list:
    missing = set()
    for n in _ours(psbt, spent, pkg):
        entries = psbt["inputs"][n]
        missing |= set(_fields(entries, SUB_COMMITMENT)) - set(_fields(entries, SUB_SHARE))
    return sorted(missing)


def _finalise(psbt: dict, digests: list, spent: list, pkg, opts: dict) -> dict:
    """Check every share, aggregate, check, and extract the transaction."""
    tx = psbt["tx"]
    ours = set(_ours(psbt, spent, pkg))
    public = uol_frost.KeyPackage(0, None, pkg.group_key, pkg.verifying, pkg.threshold).tweaked()
    witnesses = []
    for n, entries in enumerate(psbt["inputs"]):
        if n not in ours:
            final = uol_psbt._get(entries, uol_psbt.IN_FINAL_SCRIPTWITNESS)
            if final is None:
                return {}
            r = uol_psbt._Reader(final)
            witnesses.append([r.take(r.varint()) for _ in range(r.varint())])
            continue
        sig = uol_frost.aggregate(_SUITE, public, _shares(entries), _commitments(entries), digests[n])
        keep = [(k, v) for k, v in entries if not (k[:1] == bytes([IN_PROPRIETARY]) and k[1:2 + len(PREFIX)]
                                                    == bytes([len(PREFIX)]) + PREFIX)]
        psbt["inputs"][n] = uol_psbt._drop(keep, (uol_psbt.IN_SIGHASH_TYPE, IN_TAP_INTERNAL_KEY)
                                           + tuple(range(0x13, 0x19))) + [
            (bytes([uol_psbt.IN_FINAL_SCRIPTWITNESS]), uol_psbt._varint(1) + uol_psbt._varint(len(sig)) + sig)]
        witnesses.append([sig])
    raw = uol_psbt.serialize_tx(tx, witnesses)
    stripped = uol_psbt.serialize_tx(tx)
    vsize = uol_btc.vsize_of(len(stripped), len(raw))
    fee = uol_psbt.check_amounts(tx, spent)
    own = {sc for _v, sc, _p in spent}
    uol_btc.check_fee(fee, sum(o["value"] for o in tx["outputs"] if o["script"] not in own)
                      or sum(o["value"] for o in tx["outputs"]), vsize, opts)
    return {"raw_tx": raw.hex(), "hash": uol_btc._dsha(stripped)[::-1].hex(), "vsize": vsize}


def finalize(group_path: str, chain: str, psbt_text: str, opts: dict | None = None) -> dict:
    """Finish a PSBT whose shares were added in parallel and then combined.

    Needs only the group's public file: every share is checked against its
    signer's public key, the signature against the output key, the fee against
    its bounds, before the raw transaction is extracted."""
    opts = opts or {}
    network = chain.partition("-")[2]
    data, pkg = uol_frost.load(group_path, need_share=False)
    if data["chain"] != chain:
        raise _err("UOL-FROST-002", "this group is for %s, and the PSBT was given for %s" % (data["chain"], chain))
    psbt = uol_psbt.decode(psbt_text)
    spent, digests = _digests(psbt)
    shown = uol_musig_psbt._show(psbt, spent, network, opts)
    signers = _signing_set(psbt, spent, pkg)
    if len(signers) < pkg.threshold:
        raise _err("UOL-FROST-005", "the PSBT has the commitments of %d signers; this key needs %d"
                   % (len(signers), pkg.threshold))
    waiting = _waiting(psbt, spent, pkg)
    if waiting:
        raise _err("UOL-FROST-005", "still waiting for the shares of: %s" % ", ".join(map(str, waiting)))
    out = {"round": "finalize", "signers": signers, "waiting_for": [], "network": network}
    out.update(shown)
    final = _finalise(psbt, digests, spent, pkg, opts)
    out["complete"] = bool(final)
    out.update(final)
    out["psbt"] = uol_psbt.encode(psbt)
    return out
