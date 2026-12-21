"""BIP-322 generic signed messages, the "simple" variant, for P2WPKH and P2TR.

BIP-137 has no form for a Taproot address, and BIP-322 is what replaces it:
the message is proven by spending a virtual output locked to the address's own
script, in a transaction that can never be valid on chain.

- `to_spend`: version 0, one input spending nothing (prevout 000..0:ffffffff,
  sequence 0) whose scriptSig is OP_0 PUSH32[tagged_hash("BIP0322-signed-message",
  message)], and one output of 0 paying the address's scriptPubKey;
- `to_sign`: version 0, spending `to_spend`:0 with sequence 0, and one output of
  0 to OP_RETURN;
- the signature is the witness of `to_sign`'s input, consensus-encoded, base64,
  prefixed "smp". A P2WPKH witness is [DER signature + SIGHASH_ALL, public key]
  over its BIP-143 hash; a P2TR key-path witness is [BIP-340 signature] over its
  BIP-341 hash (SIGHASH_DEFAULT), with the BIP-86 output key.

Checked against the BIP's own vectors (bip-0322/basic-test-vectors.json): the
message hashes, the txids of both virtual transactions, and the published
P2WPKH and P2TR signatures, which `verify` accepts and the error cases it does
not.
"""

from __future__ import annotations

import base64

import uol_btc
import uol_crypto

TAG = "BIP0322-signed-message"
PREFIX = "smp"


def _err(code: str, msg: str) -> ValueError:
    return ValueError("%s: %s" % (code, msg))


def message_hash(message: bytes) -> bytes:
    return uol_crypto.tagged_hash(TAG, message)


def _tx(version: int, inputs: list, outputs: list) -> bytes:
    """A transaction with no witness, as its txid is computed."""
    out = version.to_bytes(4, "little") + uol_btc._varint(len(inputs))
    for prev, n, script_sig, seq in inputs:
        out += prev + n.to_bytes(4, "little") + uol_btc._varint(len(script_sig)) + script_sig + seq.to_bytes(4, "little")
    out += uol_btc._varint(len(outputs))
    for value, script in outputs:
        out += value.to_bytes(8, "little") + uol_btc._varint(len(script)) + script
    return out + (0).to_bytes(4, "little")


def to_spend_txid(script_pubkey: bytes, message: bytes) -> bytes:
    """to_spend's txid, as the bytes a prevout carries (little-endian)."""
    script_sig = b"\x00\x20" + message_hash(message)
    raw = _tx(0, [(bytes(32), 0xFFFFFFFF, script_sig, 0)], [(0, script_pubkey)])
    return uol_btc._dsha(raw)


def to_sign_txid(script_pubkey: bytes, message: bytes) -> bytes:
    raw = _tx(0, [(to_spend_txid(script_pubkey, message), 0, b"", 0)], [(0, b"\x6a")])
    return uol_btc._dsha(raw)


def _inputs(script_pubkey: bytes, message: bytes) -> list:
    return [{"txid_le": to_spend_txid(script_pubkey, message), "vout": 0, "sequence": 0}]


OUTPUTS = [{"value": 0, "script": b"\x6a"}]


def sighash_p2wpkh(script_pubkey: bytes, message: bytes) -> bytes:
    if not (len(script_pubkey) == 22 and script_pubkey[:2] == b"\x00\x14"):
        raise _err("UOL-MSG-003", "not a P2WPKH script")
    script_code = b"\x76\xa9\x14" + script_pubkey[2:] + b"\x88\xac"
    return uol_btc._sighash_bip143(_inputs(script_pubkey, message), 0, script_code, 0, OUTPUTS, 0, version=0)


def sighash_p2tr(script_pubkey: bytes, message: bytes) -> bytes:
    if not (len(script_pubkey) == 34 and script_pubkey[:2] == b"\x51\x20"):
        raise _err("UOL-MSG-003", "not a P2TR script")
    return uol_btc.sighash_taproot(0, 0, _inputs(script_pubkey, message), [(0, script_pubkey)], OUTPUTS, 0)


def encode_witness(items: list) -> str:
    raw = uol_btc._varint(len(items)) + b"".join(uol_btc._varint(len(i)) + i for i in items)
    return PREFIX + base64.b64encode(raw).decode()


def decode_witness(text: str) -> list:
    if not isinstance(text, str):
        raise _err("UOL-MSG-004", "a BIP-322 signature is text")
    body = text[len(PREFIX):] if text.startswith(PREFIX) else text  # the BIP lets a verifier assume "smp"
    try:
        raw = base64.b64decode(body, validate=True)
    except ValueError:
        raise _err("UOL-MSG-004", "a BIP-322 signature is base64") from None
    if not raw:
        raise _err("UOL-MSG-004", "the signature is empty")
    at = 0

    def varint():
        nonlocal at
        if at >= len(raw):
            raise _err("UOL-MSG-004", "the witness ends early")
        first = raw[at]
        at += 1
        if first < 0xFD:
            return first
        size = {0xFD: 2, 0xFE: 4, 0xFF: 8}[first]
        if at + size > len(raw):
            raise _err("UOL-MSG-004", "the witness ends early")
        n = int.from_bytes(raw[at:at + size], "little")
        at += size
        return n

    count = varint()
    if count > 64:
        raise _err("UOL-MSG-004", "a witness of more than 64 items")
    items = []
    for _ in range(count):
        n = varint()
        if at + n > len(raw):
            raise _err("UOL-MSG-004", "the witness ends early")
        items.append(raw[at:at + n])
        at += n
    if at != len(raw):
        raise _err("UOL-MSG-004", "bytes after the witness")
    return items


def _der_decode(sig: bytes):
    try:
        if sig[0] != 0x30 or sig[1] != len(sig) - 2:
            return None
        at = 2
        out = []
        for _ in range(2):
            if sig[at] != 0x02:
                return None
            n = sig[at + 1]
            v = sig[at + 2:at + 2 + n]
            if len(v) != n or n == 0 or n > 33:
                return None
            out.append(int.from_bytes(v, "big"))
            at += 2 + n
        return tuple(out) if at == len(sig) else None
    except IndexError:
        return None


def _decompress(pub: bytes):
    if len(pub) != 33 or pub[0] not in (2, 3):
        return None
    p = uol_crypto.P_SECP
    x = int.from_bytes(pub[1:], "big")
    if x >= p:
        return None
    y2 = (pow(x, 3, p) + 7) % p
    y = pow(y2, (p + 1) // 4, p)
    if y * y % p != y2:
        return None
    if y & 1 != pub[0] & 1:
        y = p - y
    return (x, y)


def _ecdsa_verify(pub: bytes, digest: bytes, r: int, s: int) -> bool:
    n = uol_crypto.N_SECP
    q = _decompress(pub)
    if q is None or not (0 < r < n and 0 < s < n):
        return False
    w = pow(s, n - 2, n)
    e = int.from_bytes(digest, "big") % n
    pt = uol_crypto.point_add(uol_crypto.point_mul(e * w % n), uol_crypto.point_mul(r * w % n, q))
    return pt is not None and pt[0] % n == r


def verify(script_pubkey: bytes, message: bytes, signature: str) -> bool:
    """Whether `signature` (simple variant) proves `message` for this script."""
    try:
        items = decode_witness(signature)
    except ValueError:
        return False
    if len(script_pubkey) == 22 and script_pubkey[:2] == b"\x00\x14":
        if len(items) != 2 or not items[0] or items[0][-1] != 1:
            return False
        pub = items[1]
        if uol_crypto.hash160(pub) != script_pubkey[2:]:
            return False
        rs = _der_decode(items[0][:-1])
        return rs is not None and _ecdsa_verify(pub, sighash_p2wpkh(script_pubkey, message), *rs)
    if len(script_pubkey) == 34 and script_pubkey[:2] == b"\x51\x20":
        if len(items) != 1 or len(items[0]) not in (64, 65):
            return False
        if len(items[0]) == 65 and items[0][64] == 0:
            return False  # SIGHASH_DEFAULT is written by leaving the byte out
        if len(items[0]) == 65:
            return False  # other hash types sign other things; not a message proof here
        return uol_crypto.schnorr_verify(script_pubkey[2:], sighash_p2tr(script_pubkey, message), items[0])
    return False


def sign_p2wpkh(key, pub: bytes, message: bytes) -> str:
    script = b"\x00\x14" + uol_crypto.hash160(pub)
    r, s, _rec = uol_crypto.ecdsa_sign_recoverable(key, sighash_p2wpkh(script, message))
    return encode_witness([uol_btc.der_signature(r, s), pub])


def sign_p2tr(key, script_pubkey: bytes, message: bytes) -> str:
    sig = uol_crypto.schnorr_sign_taproot(key, sighash_p2tr(script_pubkey, message))
    return encode_witness([sig])
