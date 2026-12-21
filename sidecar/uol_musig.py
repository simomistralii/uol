"""MuSig2 (BIP-327): one Taproot key held by several signers.

Several public keys aggregate into one x-only key; the coins it holds can only be
spent by a Schnorr signature that every signer took part in, and on chain that
signature looks like any other key-path spend. Two rounds: each signer publishes
a pair of nonces, then each signs with the aggregate of everyone's nonces, and
the partial signatures add up to a BIP-340 signature.

This module follows the reference code of BIP-327 and is checked against all of
its published test vectors (tests/vectors/bip327). Everything here works on
public data except `nonce_gen` and `sign`; those two go to uol-signer, in Rust,
when it is available, and this file keeps them as the reference the tests
compare it with (`_ref_nonce_gen`, `_ref_sign`).

A secret nonce is used once. `sign` overwrites it as it reads it, and refuses one
that was already overwritten: signing two messages with one nonce gives the
private key away.
"""

from __future__ import annotations

import os

import uol_crypto
import uol_signer

N = uol_crypto.N_SECP
P = uol_crypto.P_SECP
G = (uol_crypto.GX, uol_crypto.GY)


class InvalidContribution(ValueError):
    """A participant's public key, nonce or partial signature is not valid.

    `signer` is its index in the list given, so the protocol can name who to
    blame; `contrib` is "pubkey", "pubnonce", "aggnonce" or "psig"."""

    def __init__(self, signer, contrib: str):
        self.signer = signer
        self.contrib = contrib
        who = "the aggregator" if signer is None else "signer %d" % signer
        super().__init__("UOL-MUSIG-001: %s gave an invalid %s" % (who, contrib))


def _err(message: str) -> ValueError:
    return ValueError("UOL-MUSIG-002: " + message)


# ------------------------------------------------------------------ points

def _has_even_y(pt) -> bool:
    return pt[1] % 2 == 0


def _xbytes(pt) -> bytes:
    return pt[0].to_bytes(32, "big")


def _cbytes(pt) -> bytes:
    return bytes([2 + (pt[1] & 1)]) + _xbytes(pt)


def _cbytes_ext(pt) -> bytes:
    return bytes(33) if pt is None else _cbytes(pt)


def _lift_x(x: int):
    if x >= P:
        return None
    y_sq = (pow(x, 3, P) + 7) % P
    y = pow(y_sq, (P + 1) // 4, P)
    if pow(y, 2, P) != y_sq:
        return None
    return (x, y if y & 1 == 0 else P - y)


def _cpoint(b: bytes):
    if len(b) != 33 or b[0] not in (2, 3):
        raise ValueError("not a compressed point")
    pt = _lift_x(int.from_bytes(b[1:], "big"))
    if pt is None:
        raise ValueError("not on the curve")
    return pt if b[0] == 2 else (pt[0], P - pt[1])


def _cpoint_ext(b: bytes):
    return None if b == bytes(33) else _cpoint(b)


def _add(a, b):
    return uol_crypto.point_add(a, b)


def _mul(k: int, pt=G):
    return uol_crypto.point_mul(k, pt)


def _neg(pt):
    return None if pt is None else (pt[0], P - pt[1])


def _hash(tag: str, data: bytes) -> bytes:
    return uol_crypto.tagged_hash(tag, data)


def _int(b: bytes) -> int:
    return int.from_bytes(b, "big")


def _bytes(i: int) -> bytes:
    return i.to_bytes(32, "big")


# ------------------------------------------------------------------ keys

def key_sort(pubkeys: list) -> list:
    return sorted(pubkeys)


def _second_key(pubkeys: list) -> bytes:
    for pk in pubkeys[1:]:
        if pk != pubkeys[0]:
            return pk
    return bytes(33)


def _coeff(pubkeys: list, pk: bytes, pk2: bytes) -> int:
    if pk == pk2:
        return 1
    L = _hash("KeyAgg list", b"".join(pubkeys))
    return _int(_hash("KeyAgg coefficient", L + pk)) % N


class KeyAggContext:
    """The aggregate key Q, with the sign (gacc) and sum (tacc) of the tweaks."""

    def __init__(self, Q, gacc: int, tacc: int, pubkeys: list):
        self.Q, self.gacc, self.tacc, self.pubkeys = Q, gacc, tacc, pubkeys

    def xonly(self) -> bytes:
        return _xbytes(self.Q)

    def plain(self) -> bytes:
        return _cbytes(self.Q)


def key_agg(pubkeys: list) -> KeyAggContext:
    """Aggregate 33-byte compressed keys, in the order given (sort them first with
    key_sort for an order-independent key)."""
    if not pubkeys:
        raise _err("no public keys to aggregate")
    pk2 = _second_key(pubkeys)
    Q = None
    for i, pk in enumerate(pubkeys):
        try:
            pt = _cpoint(pk)
        except ValueError:
            raise InvalidContribution(i, "pubkey") from None
        Q = _add(Q, _mul(_coeff(pubkeys, pk, pk2), pt))
    if Q is None:
        raise _err("the aggregate key is the point at infinity")
    return KeyAggContext(Q, 1, 0, list(pubkeys))


def apply_tweak(ctx: KeyAggContext, tweak: bytes, is_xonly: bool) -> KeyAggContext:
    if len(tweak) != 32:
        raise _err("The tweak must be a 32-byte array.")
    g = N - 1 if is_xonly and not _has_even_y(ctx.Q) else 1
    t = _int(tweak)
    if t >= N:
        raise _err("The tweak must be less than n.")
    Q = _add(_mul(g, ctx.Q), _mul(t)) if t else _mul(g, ctx.Q)
    if Q is None:
        raise _err("The result of tweaking cannot be infinity.")
    return KeyAggContext(Q, g * ctx.gacc % N, (t + g * ctx.tacc) % N, ctx.pubkeys)


def taproot_context(pubkeys: list) -> KeyAggContext:
    """Sorted keys, aggregated, then the BIP-341 tweak with no script tree (as BIP-86
    does for a single key): the output key of a key-path-only Taproot output."""
    ctx = key_agg(key_sort(pubkeys))
    return apply_tweak(ctx, _hash("TapTweak", ctx.xonly()), True)


# ------------------------------------------------------------------ nonces

def _nonce_hash(rand: bytes, pk: bytes, aggpk: bytes, i: int, msg_prefixed: bytes, extra_in: bytes) -> int:
    buf = rand + bytes([len(pk)]) + pk + bytes([len(aggpk)]) + aggpk + msg_prefixed
    buf += len(extra_in).to_bytes(4, "big") + extra_in + bytes([i])
    return _int(_hash("MuSig/nonce", buf))


def _ref_nonce_gen(sk, pk: bytes, aggpk, msg, extra_in, rand_: bytes):
    if sk is not None and len(sk) != 32:
        raise _err("The optional byte array sk must have length 32.")
    if aggpk is not None and len(aggpk) != 32:
        raise _err("The optional byte array aggpk must have length 32.")
    rand = bytes(a ^ b for a, b in zip(sk, _hash("MuSig/aux", rand_))) if sk is not None else rand_
    aggpk = aggpk or b""
    msg_prefixed = b"\x00" if msg is None else b"\x01" + len(msg).to_bytes(8, "big") + msg
    extra_in = extra_in or b""
    k1 = _nonce_hash(rand, pk, aggpk, 0, msg_prefixed, extra_in) % N
    k2 = _nonce_hash(rand, pk, aggpk, 1, msg_prefixed, extra_in) % N
    if k1 == 0 or k2 == 0:
        raise _err("a secret nonce is zero")
    secnonce = bytearray(_bytes(k1) + _bytes(k2) + pk)
    pubnonce = _cbytes(_mul(k1)) + _cbytes(_mul(k2))
    return secnonce, pubnonce


class SealedNonce:
    """A secret nonce made by uol-signer, sealed under the signer's private key
    (HMAC-SHA256 over "uol/musig/secnonce" || public nonce, XORed). Only the signer
    opens it, and only to sign with the public nonce it was made with; it signs
    once there, whatever copy is kept here. Python never holds the nonce itself."""

    __slots__ = ("sealed", "pubnonce", "used")

    def __init__(self, sealed: bytes, pubnonce: bytes):
        self.sealed, self.pubnonce, self.used = bytes(sealed), bytes(pubnonce), False

    def __repr__(self) -> str:
        return "SealedNonce(%s...)" % self.pubnonce[:4].hex()


def nonce_gen(sk, pk: bytes, aggpk=None, msg=None, extra_in=None, rand_: bytes | None = None):
    """(secnonce, pubnonce). rand_ is 32 fresh random bytes; it is a parameter only
    for the test vectors, and a nonce made twice from the same inputs and rand_ is
    the same nonce. With uol-signer, the secret nonce is a SealedNonce."""
    rand_ = os.urandom(32) if rand_ is None else rand_
    if sk is not None and uol_crypto._native(sk):
        out = uol_signer.call("musig_nonce_gen", public_key=pk.hex(), **uol_crypto._kf(sk, "secp256k1"),
                              aggpk=None if aggpk is None else aggpk.hex(), msg=None if msg is None else msg.hex(),
                              extra_in=None if extra_in is None else extra_in.hex(), rand=rand_.hex())
        pubnonce = bytes.fromhex(out["pubnonce"])
        return SealedNonce(bytes.fromhex(out["sealed"]), pubnonce), pubnonce
    return _ref_nonce_gen(None if sk is None else uol_signer.raw(sk), pk, aggpk, msg, extra_in, rand_)


def nonce_agg(pubnonces: list) -> bytes:
    out = b""
    for j in (0, 1):
        R = None
        for i, nonce in enumerate(pubnonces):
            try:
                pt = _cpoint(nonce[33 * j:33 * (j + 1)])
            except ValueError:
                raise InvalidContribution(i, "pubnonce") from None
            if len(nonce) != 66:
                raise InvalidContribution(i, "pubnonce")
            R = _add(R, pt)
        out += _cbytes_ext(R)
    return out


# ------------------------------------------------------------------ signing

class Session:
    """What every signer computes alike from the aggregate nonce and the message."""

    def __init__(self, aggnonce: bytes, pubkeys: list, tweaks: list, is_xonly: list, msg: bytes):
        ctx = key_agg(pubkeys)
        for tweak, xonly in zip(tweaks, is_xonly):
            ctx = apply_tweak(ctx, tweak, xonly)
        self.ctx, self.msg, self.aggnonce = ctx, msg, aggnonce
        self.b = _int(_hash("MuSig/noncecoef", aggnonce + ctx.xonly() + msg)) % N
        try:
            R1, R2 = _cpoint_ext(aggnonce[:33]), _cpoint_ext(aggnonce[33:66])
            if len(aggnonce) != 66:
                raise ValueError("length")
        except ValueError:
            raise InvalidContribution(None, "aggnonce") from None
        R = _add(R1, _mul(self.b, R2) if R2 is not None else None)
        self.R = G if R is None else R
        self.e = _int(_hash("BIP0340/challenge", _xbytes(self.R) + ctx.xonly() + msg)) % N

    def coeff(self, pk: bytes) -> int:
        if pk not in self.ctx.pubkeys:
            raise _err("The signer's pubkey must be included in the list of pubkeys.")
        return _coeff(self.ctx.pubkeys, pk, _second_key(self.ctx.pubkeys))


def _ref_sign(secnonce: bytearray, sk: bytes, session: Session):
    """(partial signature, the signer's public nonce), as the reference code does."""
    k1_, k2_ = _int(secnonce[:32]), _int(secnonce[32:64])
    pk_nonce = bytes(secnonce[64:97])
    secnonce[:64] = bytes(64)  # a nonce signs once
    if not 0 < k1_ < N or not 0 < k2_ < N:
        raise _err("first or second secret nonce value is out of range.")
    k1 = k1_ if _has_even_y(session.R) else N - k1_
    k2 = k2_ if _has_even_y(session.R) else N - k2_
    d_ = _int(sk)
    if not 0 < d_ < N:
        raise _err("secret key value is out of range.")
    pk = _cbytes(_mul(d_))
    if pk != pk_nonce:
        raise _err("Public key does not match nonce_gen argument")
    a = session.coeff(pk)
    g = 1 if _has_even_y(session.ctx.Q) else N - 1
    d = g * session.ctx.gacc * d_ % N
    psig = _bytes((k1 + session.b * k2 + session.e * a * d) % N)
    return psig, _cbytes(_mul(k1_)) + _cbytes(_mul(k2_)), pk


def sign(secnonce: bytearray, sk: bytes, session: Session) -> bytes:
    """A partial signature, checked before it is returned. The secret nonce is
    overwritten (or, sealed, marked used) whatever happens."""
    if isinstance(secnonce, SealedNonce):
        return _sign_sealed(secnonce, sk, session)
    try:
        if len(secnonce) != 97:
            raise _err("a secret nonce is 97 bytes")
        if bytes(secnonce[:64]) == bytes(64):
            raise _err("this secret nonce was already used, and a nonce signs once")
        if uol_crypto._native(sk):
            pk = bytes(secnonce[64:97])
            a = session.coeff(pk)
            g = 1 if _has_even_y(session.ctx.Q) else N - 1
            out = uol_signer.call("musig_sign", **uol_crypto._kf(sk, "secp256k1"), secnonce=bytes(secnonce).hex(),
                                  b=_bytes(session.b).hex(), e=_bytes(session.e).hex(), a=_bytes(a).hex(),
                                  g=_bytes(g * session.ctx.gacc % N).hex(),
                                  negate_nonce=not _has_even_y(session.R))
            psig, pubnonce, pk = (bytes.fromhex(out["psig"]), bytes.fromhex(out["pubnonce"]),
                                  bytes.fromhex(out["public_key"]))
        else:
            psig, pubnonce, pk = _ref_sign(secnonce, uol_signer.raw(sk), session)
    finally:
        secnonce[:64] = bytes(64)
    if not partial_sig_verify_internal(psig, pubnonce, pk, session):
        raise _err("the partial signature just made does not verify")
    return psig


def _sign_sealed(nonce: SealedNonce, sk, session: Session) -> bytes:
    if nonce.used:
        raise _err("this secret nonce was already used, and a nonce signs once")
    nonce.used = True
    if not uol_crypto._native(sk):
        raise _err("a sealed nonce is opened by uol-signer only")
    pk = uol_crypto.pubkey_compressed(sk)
    a = session.coeff(pk)
    g = 1 if _has_even_y(session.ctx.Q) else N - 1
    out = uol_signer.call("musig_sign", **uol_crypto._kf(sk, "secp256k1"), sealed=nonce.sealed.hex(),
                          pubnonce=nonce.pubnonce.hex(), b=_bytes(session.b).hex(), e=_bytes(session.e).hex(),
                          a=_bytes(a).hex(), g=_bytes(g * session.ctx.gacc % N).hex(),
                          negate_nonce=not _has_even_y(session.R))
    psig = bytes.fromhex(out["psig"])
    if not partial_sig_verify_internal(psig, nonce.pubnonce, bytes.fromhex(out["public_key"]), session):
        raise _err("the partial signature just made does not verify")
    return psig


def partial_sig_verify_internal(psig: bytes, pubnonce, pk: bytes, session: Session) -> bool:
    s = _int(psig)
    if s >= N:
        return False
    R1, R2 = _cpoint(pubnonce[:33]), _cpoint(pubnonce[33:66])
    Re = _add(R1, _mul(session.b, R2))
    if not _has_even_y(session.R):
        Re = _neg(Re)
    g = 1 if _has_even_y(session.ctx.Q) else N - 1
    g_ = g * session.ctx.gacc % N
    rhs = _add(Re, _mul(session.e * session.coeff(pk) * g_ % N, _cpoint(pk)))
    return _mul(s) == rhs


def partial_sig_verify(psig: bytes, pubnonces: list, pubkeys: list, tweaks: list, is_xonly: list, msg: bytes,
                       i: int) -> bool:
    aggnonce = nonce_agg(pubnonces)
    session = Session(aggnonce, pubkeys, tweaks, is_xonly, msg)
    try:
        _cpoint(pubkeys[i])
    except ValueError:
        raise InvalidContribution(i, "pubkey") from None
    return partial_sig_verify_internal(psig, pubnonces[i], pubkeys[i], session)


def partial_sig_agg(psigs: list, session: Session) -> bytes:
    s = 0
    for i, psig in enumerate(psigs):
        v = _int(psig)
        if len(psig) != 32 or v >= N:
            raise InvalidContribution(i, "psig")
        s = (s + v) % N
    g = 1 if _has_even_y(session.ctx.Q) else N - 1
    s = (s + session.e * g * session.ctx.tacc) % N
    return _xbytes(session.R) + _bytes(s)


# ------------------------------------------------------------------ a shared Taproot address

def _parse_pubkeys(pubkeys: list) -> list:
    out = []
    for i, pk in enumerate(pubkeys):
        try:
            raw = bytes.fromhex(pk) if isinstance(pk, str) else bytes(pk)
            _cpoint(raw)
        except (ValueError, TypeError):
            raise InvalidContribution(i, "pubkey") from None
        out.append(raw)
    if len(set(out)) < 2:
        raise _err("a MuSig2 key needs at least two different signers' public keys")
    return out


def shared_key(chain: str, pubkeys: list) -> dict:
    """The Taproot address that the signers of `pubkeys` hold together. Anyone can
    compute it from the public keys; spending it needs every signer."""
    import uol_address
    family, _, network = chain.partition("-")
    if family != "btc":
        raise _err("MuSig2 keys are Bitcoin Taproot keys; %s is not supported" % chain)
    params = uol_address.BITCOIN_PARAMS["btc"].get(network)
    if params is None or not params[0]:
        raise _err("no Taproot addresses on %s" % chain)
    keys = key_sort(_parse_pubkeys(pubkeys))
    inner = key_agg(keys)
    ctx = taproot_context(keys)
    return {
        "address": uol_crypto.bech32_encode(params[0], 1, ctx.xonly()),
        "aggregate_key": inner.xonly().hex(),
        "output_key": ctx.xonly().hex(),
        "keys": [k.hex() for k in keys],
        "signers": len(keys),
        "scheme": "musig2 (BIP-327), Taproot key path (BIP-341, no script tree)",
    }


def sign_taproot(secret_keys: list, digest: bytes) -> bytes:
    """A Taproot key-path signature from every signer, for the shared address of
    their public keys."""
    pks = [uol_crypto.pubkey_compressed(sk) for sk in secret_keys]
    inner = key_agg(key_sort(pks))
    return sign_all(secret_keys, digest, [_hash("TapTweak", inner.xonly())], [True])["signature"]


# ------------------------------------------------------------------ one process, every signer

def sign_all(secret_keys: list, msg: bytes, tweaks: list | None = None, is_xonly: list | None = None) -> dict:
    """Run both rounds for signers whose keys are all here, and check the result.

    Used when one program holds every key (a test, a migration, a vault opened by
    its owners together). The rounds across separate machines are the same calls,
    with the public nonces and partial signatures exchanged between them."""
    pks = [uol_crypto.pubkey_compressed(sk) for sk in secret_keys]
    order = sorted(range(len(pks)), key=lambda i: pks[i])
    pubkeys = [pks[i] for i in order]
    tweaks = tweaks or []
    is_xonly = is_xonly or []
    ctx = key_agg(pubkeys)
    for tweak, xonly in zip(tweaks, is_xonly):
        ctx = apply_tweak(ctx, tweak, xonly)
    nonces = [nonce_gen(secret_keys[i], pks[i], ctx.xonly(), msg) for i in order]
    pubnonces = [p for _s, p in nonces]
    aggnonce = nonce_agg(pubnonces)
    session = Session(aggnonce, pubkeys, tweaks, is_xonly, msg)
    psigs = [sign(secnonce, secret_keys[i], session) for (secnonce, _p), i in zip(nonces, order)]
    for n, psig in enumerate(psigs):
        if not partial_sig_verify_internal(psig, pubnonces[n], pubkeys[n], session):
            raise InvalidContribution(n, "psig")
    sig = partial_sig_agg(psigs, session)
    if not uol_crypto.schnorr_verify(ctx.xonly(), msg, sig):
        raise _err("the aggregate signature does not verify")
    return {"signature": sig, "aggregate_key": ctx.xonly(), "pubkeys": pubkeys}
