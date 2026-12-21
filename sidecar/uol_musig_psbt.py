"""MuSig2 across machines: the two rounds carried in a PSBT (BIP-373).

`musig_key(chain, keys)` gives an address that several signers hold together,
and `sign([a, b], ...)` spends it when every key is in one program. Here each
signer keeps their own key on their own machine, and the PSBT goes from one to
the next:

1. `psbt(node, shared, {"to": ..., "amount": ..., "musig": [keys]})` builds it
   online, with no key, and records the participants (PSBT_IN_MUSIG2_PARTICIPANT_PUBKEYS).
2. Round 1, on each signer's machine:
   `sign(key, chain, {"psbt": p, "musig": "nonce"})` adds that signer's public
   nonce (PSBT_IN_MUSIG2_PUB_NONCE) and keeps the secret nonce on that machine.
3. Round 2, on each signer's machine, once every nonce is in:
   `sign(key, chain, {"psbt": p, "musig": "sign"})` adds that signer's partial
   signature (PSBT_IN_MUSIG2_PARTIAL_SIG). The signer that adds the last one
   checks every partial signature, aggregates them, checks the result against
   the output key, and finalises the PSBT into a raw transaction.

The secret nonce is what makes this dangerous: two partial signatures with the
same secret nonce give the private key away (BIP-327). So it is kept sealed on
disk, under a key derived from the signer's private key and the public nonce,
in a file only its owner can read. uol-signer seals it as it makes it and opens
it only to sign, so the nonce itself is never in Python. It is bound to the
exact message it was made for; and the file is erased before the partial signature is computed, so a
crash halfway through leaves no nonce to use twice. A PSBT that changed between
the rounds is refused, and its nonce is erased unused.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os

import uol_btc
import uol_crypto
import uol_musig
import uol_psbt
import uol_signer

IN_TAP_INTERNAL_KEY = 0x17
IN_MUSIG2_PARTICIPANT_PUBKEYS = 0x1A
IN_MUSIG2_PUB_NONCE = 0x1B
IN_MUSIG2_PARTIAL_SIG = 0x1C


def _err(code: str, message: str) -> ValueError:
    return ValueError("%s: %s" % (code, message))


def state_dir(kind: str = "musig") -> str:
    base = os.environ.get("UOL_STATE_DIR") or os.path.join(
        os.environ.get("XDG_STATE_HOME") or os.path.join(os.path.expanduser("~"), ".local", "state"), "uol")
    path = os.path.join(base, kind)
    os.makedirs(path, mode=0o700, exist_ok=True)
    return path


# ------------------------------------------------------------------ the participants

def participants(chain_network: str, pubkeys: list) -> dict:
    """The fields a PSBT carries about a shared key, from the participants' keys."""
    keys = uol_musig.key_sort(uol_musig._parse_pubkeys(pubkeys))
    inner = uol_musig.key_agg(keys)
    return {"keys": keys, "aggregate": uol_musig._cbytes(inner.Q), "internal": inner.xonly(),
            "output": uol_musig.taproot_context(keys).xonly()}


def add_participants(psbt: dict, pubkeys: list, from_script: bytes) -> None:
    """Record the participants on every input that spends the shared key."""
    shared = participants("", pubkeys)
    if from_script != b"\x51\x20" + shared["output"]:
        raise _err("UOL-MUSIG-004", "the sending address is not the MuSig2 address of these keys; "
                                    "musig_key(chain, keys) gives it")
    for entries in psbt["inputs"]:
        uol_psbt._set(entries, IN_TAP_INTERNAL_KEY, shared["internal"])
        uol_psbt._set(entries, IN_MUSIG2_PARTICIPANT_PUBKEYS, b"".join(shared["keys"]),
                      keydata=shared["aggregate"])


def _shared_inputs(psbt: dict) -> list:
    """[(input index, aggregate key, participant keys)] for every MuSig2 input."""
    out = []
    for n, entries in enumerate(psbt["inputs"]):
        for key, value in entries:
            if key[0] == IN_MUSIG2_PARTICIPANT_PUBKEYS:
                agg = key[1:]
                if len(agg) != 33 or len(value) % 33 or len(value) < 66:
                    raise _err("UOL-MUSIG-004", "input %d has a malformed list of MuSig2 participants" % n)
                keys = [value[i:i + 33] for i in range(0, len(value), 33)]
                ctx = uol_musig.key_agg(uol_musig.key_sort(keys))
                if uol_musig._cbytes(ctx.Q) != agg:
                    raise _err("UOL-MUSIG-004", "input %d: the participants do not aggregate to the key named" % n)
                out.append((n, agg, uol_musig.key_sort(keys)))
    return out


def _per_signer(entries: list, ktype: int, agg: bytes) -> dict:
    """{participant key: value} for one kind of per-signer field on one input."""
    out = {}
    for key, value in entries:
        if key[0] == ktype:
            if len(key) != 67:
                raise _err("UOL-MUSIG-004", "a MuSig2 field names a script leaf; UOL signs the key path only")
            if key[34:67] == agg:
                out[key[1:34]] = value
    return out


# ------------------------------------------------------------------ the sealed secret nonce

def _stream(sk, pubnonce: bytes, n: int) -> bytes:
    # without uol-signer only: HMAC-SHA256 under the private key, the stream
    # uol-signer seals its nonces with (so a file kept by either opens in either)
    out, counter, raw = b"", 0, uol_signer.raw(sk)
    while len(out) < n:
        out += hmac.new(raw, b"uol/musig/secnonce" + pubnonce + counter.to_bytes(4, "big"), hashlib.sha256).digest()
        counter += 1
    return out[:n]


def _nonce_path(pubnonce: bytes) -> str:
    return os.path.join(state_dir(), hashlib.sha256(pubnonce).hexdigest()[:40] + ".json")


def _keep(sk: bytes, pk: bytes, pubnonce: bytes, secnonce, msg: bytes) -> None:
    if isinstance(secnonce, uol_musig.SealedNonce):
        sealed = secnonce.sealed  # sealed by uol-signer already
    else:
        sealed = bytes(a ^ b for a, b in zip(secnonce, _stream(sk, pubnonce, len(secnonce))))
    record = json.dumps({"pk": pk.hex(), "msg": msg.hex(), "sealed": sealed.hex()}).encode()
    fd = os.open(_nonce_path(pubnonce), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(record)


def _erase(path: str) -> None:
    try:
        size = os.path.getsize(path)
        with open(path, "r+b") as fh:
            fh.write(bytes(size))
            fh.flush()
            os.fsync(fh.fileno())
        os.unlink(path)
    except FileNotFoundError:
        pass


def _take(sk: bytes, pk: bytes, pubnonce: bytes, msg: bytes) -> bytearray:
    """The secret nonce for `pubnonce`, erased from disk before it is returned."""
    path = _nonce_path(pubnonce)
    try:
        with open(path, "rb") as fh:
            record = json.loads(fh.read())
    except FileNotFoundError:
        raise _err("UOL-MUSIG-006", "this machine holds no secret nonce for the public nonce in the PSBT: it was "
                                    "made elsewhere, or already used (a nonce signs once). Start again from round 1"
                   ) from None
    _erase(path)  # first, so a crash below can never leave it to be used twice
    if record.get("pk") != pk.hex():
        raise _err("UOL-MUSIG-006", "the secret nonce kept here belongs to another key")
    if record.get("msg") != msg.hex():
        raise _err("UOL-MUSIG-007", "the transaction changed between the two rounds; its nonce is erased unused. "
                                    "Start again from round 1 with the new PSBT")
    sealed = bytes.fromhex(record["sealed"])
    if uol_crypto._native(sk):
        return uol_musig.SealedNonce(sealed, pubnonce)  # opened in uol-signer, to sign
    return bytearray(a ^ b for a, b in zip(sealed, _stream(sk, pubnonce, len(sealed))))


# ------------------------------------------------------------------ the rounds

def _digests(psbt: dict) -> list:
    tx = psbt["tx"]
    spent = [uol_psbt.spent_output(psbt, n) for n in range(len(tx["inputs"]))]
    for n in range(len(tx["inputs"])):
        stype = uol_psbt._get(psbt["inputs"][n], uol_psbt.IN_SIGHASH_TYPE)
        if stype is not None and int.from_bytes(stype, "little") != 0:
            raise _err("UOL-PSBT-007", "input %d asks for sighash type %d; MuSig2 inputs sign SIGHASH_DEFAULT"
                       % (n, int.from_bytes(stype, "little")))
    return spent, [uol_btc.sighash_taproot(tx["version"], tx["locktime"], tx["inputs"],
                                           [(v, sc) for v, sc, _p in spent], tx["outputs"], n)
                   for n in range(len(tx["inputs"]))]


def _mine(psbt: dict, pk: bytes) -> list:
    shared = [(n, agg, keys) for n, agg, keys in _shared_inputs(psbt) if pk in keys]
    if not shared:
        raise _err("UOL-PSBT-005", "no MuSig2 input of this PSBT has this key among its participants")
    return shared


def _show(psbt: dict, spent: list, network: str, opts: dict) -> dict:
    tx = psbt["tx"]
    fee = uol_psbt.check_amounts(tx, spent)
    own = {sc for _v, sc, _p in spent}
    paid = sum(o["value"] for o in tx["outputs"] if o["script"] not in own)
    vsize = uol_psbt.estimate_vsize(len(tx["inputs"]), [o["script"] for o in tx["outputs"]],
                                    sum(1 for _v, sc, _p in spent if uol_psbt._is_p2tr(sc)))
    uol_btc.check_fee(fee, paid or sum(o["value"] for o in tx["outputs"]), vsize, opts)
    return {"fee": str(fee), "outputs": [{"address": uol_psbt.script_to_address(o["script"], "btc", network),
                                          "value": str(o["value"]), "change": o["script"] in own}
                                         for o in tx["outputs"]],
            "amounts_proven": all(p for _v, _s, p in spent)}


def nonce_round(mnemonic: str, chain: str, psbt_text: str, opts: dict) -> dict:
    """Round 1: add this signer's public nonce to every MuSig2 input it shares."""
    network = chain.partition("-")[2]
    psbt = uol_psbt.decode(psbt_text)
    acct = uol_crypto.derive_account(mnemonic, chain, opts.get("path"))
    sk, pk = acct.pop("key"), bytes.fromhex(acct["public_key"])
    spent, digests = _digests(psbt)
    shown = _show(psbt, spent, network, opts)
    added = 0
    for n, agg, keys in _mine(psbt, pk):
        if pk in _per_signer(psbt["inputs"][n], IN_MUSIG2_PUB_NONCE, agg):
            raise _err("UOL-MUSIG-005", "input %d already holds this signer's nonce; a second one would leave two "
                                        "pending, so round 1 is done once per PSBT" % n)
        output_key = uol_musig.taproot_context(keys).xonly()
        secnonce, pubnonce = uol_musig.nonce_gen(sk, pk, output_key, digests[n])
        _keep(sk, pk, pubnonce, secnonce, digests[n])
        if isinstance(secnonce, bytearray):
            secnonce[:] = bytes(len(secnonce))
        uol_psbt._set(psbt["inputs"][n], IN_MUSIG2_PUB_NONCE, pubnonce, keydata=pk + agg)
        added += 1
    waiting = _waiting(psbt, IN_MUSIG2_PUB_NONCE)
    out = {"psbt": uol_psbt.encode(psbt), "round": "nonce", "nonces_added": added,
           "waiting_for": waiting, "ready_to_sign": not waiting, "complete": False,
           "network": network, "signed_locally": True}
    out.update(shown)
    return out


def _waiting(psbt: dict, ktype: int) -> list:
    """Participant keys whose contribution of `ktype` is still missing."""
    missing = []
    for n, agg, keys in _shared_inputs(psbt):
        have = _per_signer(psbt["inputs"][n], ktype, agg)
        missing += [k.hex() for k in keys if k not in have and k.hex() not in missing]
    return missing


def sign_round(mnemonic: str, chain: str, psbt_text: str, opts: dict) -> dict:
    """Round 2: add this signer's partial signature; the last one finalises."""
    network = chain.partition("-")[2]
    psbt = uol_psbt.decode(psbt_text)
    acct = uol_crypto.derive_account(mnemonic, chain, opts.get("path"))
    sk, pk = acct.pop("key"), bytes.fromhex(acct["public_key"])
    spent, digests = _digests(psbt)
    shown = _show(psbt, spent, network, opts)
    waiting = _waiting(psbt, IN_MUSIG2_PUB_NONCE)
    if waiting:
        raise _err("UOL-MUSIG-005", "round 2 needs every signer's nonce; still missing: %s" % ", ".join(waiting))
    signed = 0
    for n, agg, keys in _mine(psbt, pk):
        entries = psbt["inputs"][n]
        if pk in _per_signer(entries, IN_MUSIG2_PARTIAL_SIG, agg):
            continue
        nonces = _per_signer(entries, IN_MUSIG2_PUB_NONCE, agg)
        tweak = uol_musig._hash("TapTweak", uol_musig.key_agg(keys).xonly())
        session = uol_musig.Session(uol_musig.nonce_agg([nonces[k] for k in keys]), keys, [tweak], [True],
                                    digests[n])
        secnonce = _take(sk, pk, nonces[pk], digests[n])
        psig = uol_musig.sign(secnonce, sk, session)
        uol_psbt._set(entries, IN_MUSIG2_PARTIAL_SIG, psig, keydata=pk + agg)
        signed += 1
    complete = not _waiting(psbt, IN_MUSIG2_PARTIAL_SIG)
    out = {"round": "sign", "partial_signatures_added": signed, "waiting_for": _waiting(psbt, IN_MUSIG2_PARTIAL_SIG),
           "complete": complete, "network": network, "signed_locally": True}
    out.update(shown)
    if complete:
        out.update(_finalise(psbt, digests, spent, opts))
    out["psbt"] = uol_psbt.encode(psbt)
    return out


def _finalise(psbt: dict, digests: list, spent: list, opts: dict) -> dict:
    """Check every partial signature, aggregate, check, and extract the transaction."""
    tx = psbt["tx"]
    shared = {n: (agg, keys) for n, agg, keys in _shared_inputs(psbt)}
    witnesses = []
    for n, entries in enumerate(psbt["inputs"]):
        if n not in shared:
            final = uol_psbt._get(entries, uol_psbt.IN_FINAL_SCRIPTWITNESS)
            if final is None:
                return {}
            r = uol_psbt._Reader(final)
            witnesses.append([r.take(r.varint()) for _ in range(r.varint())])
            continue
        agg, keys = shared[n]
        nonces = _per_signer(entries, IN_MUSIG2_PUB_NONCE, agg)
        psigs = _per_signer(entries, IN_MUSIG2_PARTIAL_SIG, agg)
        tweak = uol_musig._hash("TapTweak", uol_musig.key_agg(keys).xonly())
        session = uol_musig.Session(uol_musig.nonce_agg([nonces[k] for k in keys]), keys, [tweak], [True],
                                    digests[n])
        for i, k in enumerate(keys):
            if not uol_musig.partial_sig_verify_internal(psigs[k], nonces[k], k, session):
                raise uol_musig.InvalidContribution(i, "psig")
        sig = uol_musig.partial_sig_agg([psigs[k] for k in keys], session)
        if not uol_crypto.schnorr_verify(session.ctx.xonly(), digests[n], sig):
            raise _err("UOL-MUSIG-002", "the aggregate signature of input %d does not verify" % n)
        spent_only = (uol_psbt.IN_SIGHASH_TYPE, IN_TAP_INTERNAL_KEY, IN_MUSIG2_PARTICIPANT_PUBKEYS,
                      IN_MUSIG2_PUB_NONCE, IN_MUSIG2_PARTIAL_SIG) + tuple(range(0x13, 0x19))
        psbt["inputs"][n] = uol_psbt._drop(entries, spent_only) + [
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
