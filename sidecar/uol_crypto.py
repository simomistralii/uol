"""UOL sidecar crypto primitives - Python standard library only.

Every operation on a secret (derivation, public keys, signatures) is sent to
uol-signer, the Rust process built from k256 and ed25519-dalek, when it is
built (see uol_signer.py). The arithmetic below is then a readable reference
that tests compare against; it is not constant time, and it answers alone only
when uol-signer is absent, in which case every result says so.

Implements BIP-39, BIP-32/44/84, SLIP-0010 (ed25519), secp256k1 point
arithmetic, ed25519 public keys, keccak-256, RIPEMD-160, base58, bech32 and
EIP-55 checksums. No third-party package is imported, so the sidecar runs on a
bare Python 3.10+ install.

Every primitive here is exercised by tests/test_crypto.py against published
test vectors (BIP-39, BIP-32, BIP-84, SLIP-0010) and against values produced by
an independent implementation (python bip_utils), never only by itself.
"""

from __future__ import annotations

import hashlib
import hmac
import os
import sys
import unicodedata

import uol_signer

# --------------------------------------------------------------------------
# hashes
# --------------------------------------------------------------------------


def _dsha(data: bytes) -> bytes:
    return sha256(sha256(data))


def sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def hash160(data: bytes) -> bytes:
    return ripemd160(sha256(data))


def hmac_sha512(key: bytes, data: bytes) -> bytes:
    return hmac.new(key, data, hashlib.sha512).digest()


def hmac_sha256(key: bytes, data: bytes) -> bytes:
    return hmac.new(key, data, hashlib.sha256).digest()


# --- RIPEMD-160 (not in hashlib on every OpenSSL build) --------------------

_RL = [
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15,
    7, 4, 13, 1, 10, 6, 15, 3, 12, 0, 9, 5, 2, 14, 11, 8,
    3, 10, 14, 4, 9, 15, 8, 1, 2, 7, 0, 6, 13, 11, 5, 12,
    1, 9, 11, 10, 0, 8, 12, 4, 13, 3, 7, 15, 14, 5, 6, 2,
    4, 0, 5, 9, 7, 12, 2, 10, 14, 1, 3, 8, 11, 6, 15, 13,
]
_RR = [
    5, 14, 7, 0, 9, 2, 11, 4, 13, 6, 15, 8, 1, 10, 3, 12,
    6, 11, 3, 7, 0, 13, 5, 10, 14, 15, 8, 12, 4, 9, 1, 2,
    15, 5, 1, 3, 7, 14, 6, 9, 11, 8, 12, 2, 10, 0, 4, 13,
    8, 6, 4, 1, 3, 11, 15, 0, 5, 12, 2, 13, 9, 7, 10, 14,
    12, 15, 10, 4, 1, 5, 8, 7, 6, 2, 13, 14, 0, 3, 9, 11,
]
_SL = [
    11, 14, 15, 12, 5, 8, 7, 9, 11, 13, 14, 15, 6, 7, 9, 8,
    7, 6, 8, 13, 11, 9, 7, 15, 7, 12, 15, 9, 11, 7, 13, 12,
    11, 13, 6, 7, 14, 9, 13, 15, 14, 8, 13, 6, 5, 12, 7, 5,
    11, 12, 14, 15, 14, 15, 9, 8, 9, 14, 5, 6, 8, 6, 5, 12,
    9, 15, 5, 11, 6, 8, 13, 12, 5, 12, 13, 14, 11, 8, 5, 6,
]
_SR = [
    8, 9, 9, 11, 13, 15, 15, 5, 7, 7, 8, 11, 14, 14, 12, 6,
    9, 13, 15, 7, 12, 8, 9, 11, 7, 7, 12, 7, 6, 15, 13, 11,
    9, 7, 15, 11, 8, 6, 6, 14, 12, 13, 5, 14, 13, 13, 7, 5,
    15, 5, 8, 11, 14, 14, 6, 14, 6, 9, 12, 9, 12, 5, 15, 8,
    8, 5, 12, 9, 12, 5, 14, 6, 8, 13, 6, 5, 15, 13, 11, 11,
]
_KL = [0x00000000, 0x5A827999, 0x6ED9EBA1, 0x8F1BBCDC, 0xA953FD4E]
_KR = [0x50A28BE6, 0x5C4DD124, 0x6D703EF3, 0x7A6D76E9, 0x00000000]
_M32 = 0xFFFFFFFF


def _rol(x: int, n: int) -> int:
    x &= _M32
    return ((x << n) | (x >> (32 - n))) & _M32


def _rmd_f(j: int, x: int, y: int, z: int) -> int:
    if j < 16:
        return x ^ y ^ z
    if j < 32:
        return (x & y) | (~x & z)
    if j < 48:
        return (x | ~y) ^ z
    if j < 64:
        return (x & z) | (y & ~z)
    return x ^ (y | ~z)


def ripemd160(data: bytes) -> bytes:
    h = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0]
    msg = bytearray(data)
    bitlen = (8 * len(data)) & 0xFFFFFFFFFFFFFFFF
    msg.append(0x80)
    while len(msg) % 64 != 56:
        msg.append(0)
    msg += bitlen.to_bytes(8, "little")
    for off in range(0, len(msg), 64):
        x = [int.from_bytes(msg[off + 4 * i: off + 4 * i + 4], "little") for i in range(16)]
        al, bl, cl, dl, el = h
        ar, br, cr, dr, er = h
        for j in range(80):
            rnd = j // 16
            t = _rol((al + _rmd_f(j, bl, cl, dl) + x[_RL[j]] + _KL[rnd]) & _M32, _SL[j])
            t = (t + el) & _M32
            al, el, dl, cl, bl = el, dl, _rol(cl, 10), bl, t
            t = _rol((ar + _rmd_f(79 - j, br, cr, dr) + x[_RR[j]] + _KR[rnd]) & _M32, _SR[j])
            t = (t + er) & _M32
            ar, er, dr, cr, br = er, dr, _rol(cr, 10), br, t
        t = (h[1] + cl + dr) & _M32
        h[1] = (h[2] + dl + er) & _M32
        h[2] = (h[3] + el + ar) & _M32
        h[3] = (h[4] + al + br) & _M32
        h[4] = (h[0] + bl + cr) & _M32
        h[0] = t
    return b"".join(v.to_bytes(4, "little") for v in h)


# --- keccak-256 (Ethereum flavour, not NIST SHA3 padding) ------------------

_KECCAK_RC = [
    0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000,
    0x000000000000808B, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
    0x000000000000008A, 0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
    0x000000008000808B, 0x800000000000008B, 0x8000000000008089, 0x8000000000008003,
    0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
    0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
]
_KECCAK_ROT = [
    [0, 36, 3, 41, 18], [1, 44, 10, 45, 2], [62, 6, 43, 15, 61],
    [28, 55, 25, 21, 56], [27, 20, 39, 8, 14],
]
_M64 = 0xFFFFFFFFFFFFFFFF


def _keccak_f(a: list) -> None:
    for rnd in range(24):
        c = [a[x][0] ^ a[x][1] ^ a[x][2] ^ a[x][3] ^ a[x][4] for x in range(5)]
        d = [c[(x - 1) % 5] ^ (((c[(x + 1) % 5] << 1) | (c[(x + 1) % 5] >> 63)) & _M64) for x in range(5)]
        for x in range(5):
            for y in range(5):
                a[x][y] ^= d[x]
        b = [[0] * 5 for _ in range(5)]
        for x in range(5):
            for y in range(5):
                r = _KECCAK_ROT[x][y]
                v = a[x][y]
                b[y][(2 * x + 3 * y) % 5] = ((v << r) | (v >> (64 - r))) & _M64 if r else v
        for x in range(5):
            for y in range(5):
                a[x][y] = b[x][y] ^ ((~b[(x + 1) % 5][y]) & b[(x + 2) % 5][y] & _M64)
        a[0][0] ^= _KECCAK_RC[rnd]


def keccak256(data: bytes) -> bytes:
    rate = 136
    st = [[0] * 5 for _ in range(5)]
    msg = bytearray(data)
    msg.append(0x01)
    while len(msg) % rate != 0:
        msg.append(0)
    msg[-1] |= 0x80
    for off in range(0, len(msg), rate):
        block = msg[off:off + rate]
        for i in range(rate // 8):
            lane = int.from_bytes(block[8 * i:8 * i + 8], "little")
            st[i % 5][i // 5] ^= lane
        _keccak_f(st)
    out = bytearray()
    for i in range(4):
        out += st[i % 5][i // 5].to_bytes(8, "little")
    return bytes(out)


# --------------------------------------------------------------------------
# encodings
# --------------------------------------------------------------------------

_B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def b58encode(data: bytes) -> str:
    n = int.from_bytes(data, "big")
    out = ""
    while n:
        n, r = divmod(n, 58)
        out = _B58[r] + out
    pad = 0
    for b in data:
        if b == 0:
            pad += 1
        else:
            break
    return "1" * pad + out


def b58decode(s: str) -> bytes:
    n = 0
    for ch in s:
        n = n * 58 + _B58.index(ch)
    body = n.to_bytes((n.bit_length() + 7) // 8, "big") if n else b""
    pad = 0
    for ch in s:
        if ch == "1":
            pad += 1
        else:
            break
    return b"\x00" * pad + body


_BECH32_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"


def _bech32_polymod(values):
    gen = [0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3]
    chk = 1
    for v in values:
        b = chk >> 25
        chk = ((chk & 0x1FFFFFF) << 5) ^ v
        for i in range(5):
            if (b >> i) & 1:
                chk ^= gen[i]
    return chk


def _bech32_hrp_expand(hrp: str):
    return [ord(x) >> 5 for x in hrp] + [0] + [ord(x) & 31 for x in hrp]


def _convertbits(data, frombits, tobits, pad=True):
    acc = 0
    bits = 0
    ret = []
    maxv = (1 << tobits) - 1
    for value in data:
        acc = (acc << frombits) | value
        bits += frombits
        while bits >= tobits:
            bits -= tobits
            ret.append((acc >> bits) & maxv)
    if pad and bits:
        ret.append((acc << (tobits - bits)) & maxv)
    return ret


def bech32_encode(hrp: str, witver: int, witprog: bytes) -> str:
    data = [witver] + _convertbits(witprog, 8, 5)
    values = _bech32_hrp_expand(hrp) + data
    polymod = _bech32_polymod(values + [0, 0, 0, 0, 0, 0]) ^ (0x2BC830A3 if witver else 1)
    checksum = [(polymod >> 5 * (5 - i)) & 31 for i in range(6)]
    return hrp + "1" + "".join(_BECH32_CHARSET[d] for d in data + checksum)


def eip55(address_hex_no_prefix: str) -> str:
    low = address_hex_no_prefix.lower()
    digest = keccak256(low.encode()).hex()
    out = "".join(c.upper() if c.isalpha() and int(digest[i], 16) >= 8 else c for i, c in enumerate(low))
    return "0x" + out


# --------------------------------------------------------------------------
# secp256k1
# --------------------------------------------------------------------------

P_SECP = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
N_SECP = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
GX = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
GY = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8

Point = tuple  # (x, y) or None for infinity


def _inv(a: int, m: int) -> int:
    return pow(a, m - 2, m)


def point_add(p, q):
    if p is None:
        return q
    if q is None:
        return p
    if p[0] == q[0] and (p[1] + q[1]) % P_SECP == 0:
        return None
    if p == q:
        lam = (3 * p[0] * p[0]) * _inv(2 * p[1], P_SECP) % P_SECP
    else:
        lam = (q[1] - p[1]) * _inv(q[0] - p[0], P_SECP) % P_SECP
    x = (lam * lam - p[0] - q[0]) % P_SECP
    y = (lam * (p[0] - x) - p[1]) % P_SECP
    return (x, y)


def point_mul(k: int, p=Point((GX, GY))):
    k %= N_SECP
    if k == 0:
        return None
    result = None
    addend = p
    while k:
        if k & 1:
            result = point_add(result, addend)
        addend = point_add(addend, addend)
        k >>= 1
    return result


def _ref_pubkey_compressed(priv: bytes) -> bytes:
    pt = point_mul(int.from_bytes(priv, "big"))
    if pt is None:
        raise ValueError("invalid private key")
    return bytes([2 + (pt[1] & 1)]) + pt[0].to_bytes(32, "big")


def _ref_pubkey_uncompressed(priv: bytes) -> bytes:
    pt = point_mul(int.from_bytes(priv, "big"))
    if pt is None:
        raise ValueError("invalid private key")
    return b"\x04" + pt[0].to_bytes(32, "big") + pt[1].to_bytes(32, "big")


# --------------------------------------------------------------------------
# ed25519 public keys (SLIP-0010 gives a 32-byte seed, not an expanded key)
# --------------------------------------------------------------------------

_ED_P = 2 ** 255 - 19
_ED_D = (-121665 * pow(121666, _ED_P - 2, _ED_P)) % _ED_P
_ED_I = pow(2, (_ED_P - 1) // 4, _ED_P)


def _ed_xrecover(y: int) -> int:
    xx = (y * y - 1) * pow(_ED_D * y * y + 1, _ED_P - 2, _ED_P)
    x = pow(xx, (_ED_P + 3) // 8, _ED_P)
    if (x * x - xx) % _ED_P != 0:
        x = (x * _ED_I) % _ED_P
    if x % 2 != 0:
        x = _ED_P - x
    return x


_ED_BY = (4 * pow(5, _ED_P - 2, _ED_P)) % _ED_P
_ED_B = (_ed_xrecover(_ED_BY), _ED_BY)


def _ed_add(p, q):
    x1, y1 = p
    x2, y2 = q
    denom = _ED_D * x1 * x2 * y1 * y2
    x3 = (x1 * y2 + x2 * y1) * pow(1 + denom, _ED_P - 2, _ED_P)
    y3 = (y1 * y2 + x1 * x2) * pow(1 - denom, _ED_P - 2, _ED_P)
    return (x3 % _ED_P, y3 % _ED_P)


def _ed_mul(s: int, p=_ED_B):
    q = (0, 1)
    while s > 0:
        if s & 1:
            q = _ed_add(q, p)
        p = _ed_add(p, p)
        s >>= 1
    return q


def _ref_ed25519_pubkey(seed: bytes) -> bytes:
    if len(seed) != 32:
        raise ValueError("ed25519 seed must be 32 bytes")
    h = hashlib.sha512(seed).digest()
    a = int.from_bytes(h[:32], "little")
    a &= (1 << 254) - 8
    a |= 1 << 254
    x, y = _ed_mul(a)
    return int.to_bytes(y | ((x & 1) << 255), 32, "little")


_ED_L = 2 ** 252 + 27742317777372353535851937790883648493


def _ed_decode(s: bytes):
    """Decompress a 32-byte Ed25519 point, or return None if it is not one."""
    if len(s) != 32:
        return None
    y = int.from_bytes(s, "little")
    sign = (y >> 255) & 1
    y &= (1 << 255) - 1
    if y >= _ED_P:
        return None
    xx = (y * y - 1) * pow(_ED_D * y * y + 1, _ED_P - 2, _ED_P)
    x = pow(xx, (_ED_P + 3) // 8, _ED_P)
    if (x * x - xx) % _ED_P != 0:
        x = (x * _ED_I) % _ED_P
    if (x * x - xx) % _ED_P != 0:
        return None
    if x % 2 != sign:
        x = _ED_P - x
    return (x % _ED_P, y)


def _ed_encode(pt) -> bytes:
    x, y = pt
    return int.to_bytes(y | ((x & 1) << 255), 32, "little")


def ed25519_verify(pubkey: bytes, message: bytes, signature: bytes) -> bool:
    """Verify an Ed25519 signature. Pure Python, same curve code as signing."""
    if len(pubkey) != 32 or len(signature) != 64:
        return False
    r_bytes, s_bytes = signature[:32], signature[32:]
    s_int = int.from_bytes(s_bytes, "little")
    if s_int >= _ED_L:
        return False
    a_point = _ed_decode(pubkey)
    r_point = _ed_decode(r_bytes)
    if a_point is None or r_point is None:
        return False
    k = int.from_bytes(hashlib.sha512(r_bytes + pubkey + message).digest(), "little") % _ED_L
    # [S]B must equal R + [k]A
    left = _ed_mul(s_int)
    right = _ed_add(r_point, _ed_mul(k, a_point))
    return left == right


# --------------------------------------------------------------------------
# BIP-39
# --------------------------------------------------------------------------

_WORDLIST_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "assets", "bip39-english.txt")
_WORDS = None


def wordlist() -> list:
    global _WORDS
    if _WORDS is None:
        with open(_WORDLIST_PATH, "r", encoding="utf-8") as fh:
            words = [w.strip() for w in fh if w.strip()]
        if len(words) != 2048:
            raise RuntimeError("BIP-39 wordlist must hold 2048 words")
        _WORDS = words
    return _WORDS


def entropy_to_mnemonic(entropy: bytes) -> str:
    if len(entropy) not in (16, 20, 24, 28, 32):
        raise ValueError("entropy must be 128, 160, 192, 224 or 256 bits")
    bits = bin(int.from_bytes(entropy, "big"))[2:].zfill(len(entropy) * 8)
    checksum = bin(sha256(entropy)[0])[2:].zfill(8)[: len(entropy) * 8 // 32]
    total = bits + checksum
    words = wordlist()
    return " ".join(words[int(total[i:i + 11], 2)] for i in range(0, len(total), 11))


class EntropyRefused(Exception):
    """Raised when key material would be produced without a declared source."""


UolEntropyError = EntropyRefused


def entropy_bytes(source: dict | None, size: int) -> bytes:
    """The only way this module produces randomness.

    There is no implicit os.urandom anywhere: a caller that does not name a
    source gets an error, not a key. `hardware` means the operating system's
    CSPRNG, which is what a program with no HSM can honestly offer; the docs say
    so rather than implying a secure element that is not there.
    """
    if not source:
        raise EntropyRefused(
            "no entropy source declared: a program that generates key material must declare one "
            "(entropy hardware, entropy seed_file(\"path\") or @test-only entropy deterministic(\"seed\"))"
        )
    kind = (source.get("kind") or "").lower()
    arg = source.get("arg")
    if kind == "hardware":
        return os.urandom(size)
    if kind == "seed_file":
        if not arg:
            raise EntropyRefused("entropy seed_file needs a path")
        try:
            with open(arg, "rb") as fh:
                raw = fh.read(65536)
        except OSError as exc:
            raise EntropyRefused("entropy seed_file %r cannot be read: %s" % (arg, exc))
        if len(raw) < 16:
            raise EntropyRefused("entropy seed_file %r holds fewer than 16 bytes" % arg)
        return hashlib.sha256(b"uol-seed-file" + raw).digest()[:size].ljust(size, b"\x00")
    if kind == "deterministic":
        if not source.get("test_only"):
            raise EntropyRefused("deterministic entropy is test-only and must be marked @test-only")
        seed = (arg or "").encode()
        out = b""
        counter = 0
        while len(out) < size:
            out += hashlib.sha256(b"uol-deterministic" + seed + bytes([counter])).digest()
            counter += 1
        return out[:size]
    raise EntropyRefused("unknown entropy source %r" % kind)


def generate_mnemonic(words: int = 12, source: dict | None = None) -> str:
    sizes = {12: 16, 15: 20, 18: 24, 21: 28, 24: 32}
    if words not in sizes:
        raise ValueError("word count must be 12, 15, 18, 21 or 24")
    return entropy_to_mnemonic(entropy_bytes(source, sizes[words]))


def validate_mnemonic(mnemonic) -> bool:
    if uol_signer.sealed(mnemonic):
        return True  # uol checked the words and the checksum before it opened the seed
    if not isinstance(mnemonic, str):
        return False
    parts = unicodedata.normalize("NFKD", mnemonic).strip().split()
    if len(parts) not in (12, 15, 18, 21, 24):
        return False
    words = wordlist()
    try:
        idx = [words.index(w) for w in parts]
    except ValueError:
        return False
    total = "".join(bin(i)[2:].zfill(11) for i in idx)
    cs_len = len(parts) * 11 // 33
    entropy = int(total[:-cs_len], 2).to_bytes((len(total) - cs_len) // 8, "big")
    expected = bin(sha256(entropy)[0])[2:].zfill(8)[:cs_len]
    return total[-cs_len:] == expected


def mnemonic_to_seed(mnemonic: str, passphrase: str = "") -> bytes:
    m = unicodedata.normalize("NFKD", mnemonic).strip()
    s = "mnemonic" + unicodedata.normalize("NFKD", passphrase)
    return hashlib.pbkdf2_hmac("sha512", m.encode("utf-8"), s.encode("utf-8"), 2048, 64)


# --------------------------------------------------------------------------
# BIP-32 (secp256k1)
# --------------------------------------------------------------------------

_HARDENED = 0x80000000


def parse_path(path: str) -> list:
    path = path.strip()
    if path in ("", "m", "M"):
        return []
    if path[0] in "mM":
        path = path[1:]
    if path.startswith("/"):
        path = path[1:]
    out = []
    for part in path.split("/"):
        if not part:
            raise ValueError("empty path component in %r" % path)
        hardened = part[-1] in "'hH"
        if hardened:
            part = part[:-1]
        if not part.isdigit():
            raise ValueError("bad path component %r" % part)
        idx = int(part)
        if idx >= _HARDENED:
            raise ValueError("path index out of range")
        out.append(idx + _HARDENED if hardened else idx)
    return out


def bip32_master(seed: bytes):
    i = hmac_sha512(b"Bitcoin seed", seed)
    key, chain = i[:32], i[32:]
    if int.from_bytes(key, "big") == 0 or int.from_bytes(key, "big") >= N_SECP:
        raise ValueError("invalid master key")
    return key, chain


def bip32_ckd_priv(key: bytes, chain: bytes, index: int):
    if index >= _HARDENED:
        data = b"\x00" + key + index.to_bytes(4, "big")
    else:
        data = _ref_pubkey_compressed(key) + index.to_bytes(4, "big")
    i = hmac_sha512(chain, data)
    il, ir = i[:32], i[32:]
    k = (int.from_bytes(il, "big") + int.from_bytes(key, "big")) % N_SECP
    if int.from_bytes(il, "big") >= N_SECP or k == 0:
        raise ValueError("invalid child key at index %d" % index)
    return k.to_bytes(32, "big"), ir


def bip32_derive(seed: bytes, path: str):
    key, chain = bip32_master(seed)
    for index in parse_path(path):
        key, chain = bip32_ckd_priv(key, chain, index)
    return key, chain


# --------------------------------------------------------------------------
# SLIP-0010 (ed25519, hardened only)
# --------------------------------------------------------------------------


def slip10_master(seed: bytes):
    i = hmac_sha512(b"ed25519 seed", seed)
    return i[:32], i[32:]


def slip10_ckd(key: bytes, chain: bytes, index: int):
    if index < _HARDENED:
        raise ValueError("SLIP-0010 ed25519 supports hardened derivation only")
    i = hmac_sha512(chain, b"\x00" + key + index.to_bytes(4, "big"))
    return i[:32], i[32:]


def slip10_derive(seed: bytes, path: str):
    key, chain = slip10_master(seed)
    for index in parse_path(path):
        key, chain = slip10_ckd(key, chain, index)
    return key, chain


# --------------------------------------------------------------------------
# chains
# --------------------------------------------------------------------------

CHAINS = {
    "btc": {"family": "secp256k1", "path": "m/84'/0'/0'/0/0", "hrp": "bc", "unit": "BTC", "decimals": 8},
    "eth": {"family": "secp256k1", "path": "m/44'/60'/0'/0/0", "unit": "ETH", "decimals": 18},
    "bnb": {"family": "secp256k1", "path": "m/44'/60'/0'/0/0", "unit": "BNB", "decimals": 18},
    "polygon": {"family": "secp256k1", "path": "m/44'/60'/0'/0/0", "unit": "POL", "decimals": 18},
    "sol": {"family": "ed25519", "path": "m/44'/501'/0'/0'", "unit": "SOL", "decimals": 9},
    # the rest of the explorerlab chain set: reads only for now
    "ltc": {"family": "secp256k1", "path": "m/84'/2'/0'/0/0", "hrp": "ltc", "unit": "LTC", "decimals": 8},
    "doge": {"family": "secp256k1", "path": "m/44'/3'/0'/0/0", "p2pkh_version": 30, "unit": "DOGE", "decimals": 8},
    "arbitrum": {"family": "secp256k1", "path": "m/44'/60'/0'/0/0", "unit": "ETH", "decimals": 18},
    "optimism": {"family": "secp256k1", "path": "m/44'/60'/0'/0/0", "unit": "ETH", "decimals": 18},
    "base": {"family": "secp256k1", "path": "m/44'/60'/0'/0/0", "unit": "ETH", "decimals": 18},
    "avalanche": {"family": "secp256k1", "path": "m/44'/60'/0'/0/0", "unit": "AVAX", "decimals": 18},
}
#: a nickname for a family resolves to that family's MAINNET chain, never to the
#: bare family: the bare family is not a chain.
CHAIN_ALIASES = {"bitcoin": "btc-mainnet", "regtest": "btc-regtest", "testnet": "btc-testnet",
                 "litecoin": "ltc-mainnet", "dogecoin": "doge-mainnet", "arb": "arbitrum-mainnet",
                 "arbitrum-one": "arbitrum-mainnet", "op": "optimism-mainnet", "op-mainnet": "optimism-mainnet",
                 "avax": "avalanche-mainnet", "c-chain": "avalanche-mainnet", "ethereum": "eth-mainnet",
                 "binance": "bnb-mainnet", "matic": "polygon-mainnet", "poly": "polygon-mainnet",
                 "solana": "sol-mainnet"}


#: networks each family may be named on. A chain is always a family plus a
#: network: the bare family is refused, because "bitcoin" with no network is
#: exactly how someone signs on mainnet by accident.
NETWORKS = {
    "btc": ("mainnet", "testnet", "regtest"),
    "ltc": ("mainnet", "testnet", "regtest"),
    "doge": ("mainnet", "testnet", "regtest"),
    "eth": ("mainnet", "sepolia", "devnet", "gethdev"),
    "bnb": ("mainnet", "testnet", "devnet"),
    "polygon": ("mainnet", "amoy", "devnet"),
    "arbitrum": ("mainnet", "testnet", "devnet"),
    "optimism": ("mainnet", "testnet", "devnet"),
    "base": ("mainnet", "testnet", "devnet"),
    "avalanche": ("mainnet", "fuji", "testnet", "devnet"),
    "sol": ("mainnet", "testnet", "devnet", "local"),
}

#: how a network changes the encoding of its family
NETWORK_SPEC = {
    ("btc", "mainnet"): {"hrp": "bc"},
    ("btc", "testnet"): {"hrp": "tb"},
    ("btc", "regtest"): {"hrp": "bcrt"},
    ("ltc", "mainnet"): {"hrp": "ltc"},
    ("ltc", "testnet"): {"hrp": "tltc"},
    ("ltc", "regtest"): {"hrp": "rltc"},
    # Dogecoin has no segwit: the network is in the Base58 version byte
    ("doge", "mainnet"): {"p2pkh_version": 0x1E},
    ("doge", "testnet"): {"p2pkh_version": 0x71},
    ("doge", "regtest"): {"p2pkh_version": 0x6F},
}


def all_chains() -> list:
    """Every chain key this build accepts: a family plus one of its networks."""
    return sorted("%s-%s" % (family, network) for family, networks in NETWORKS.items() for network in networks)


def family_of(chain: str) -> str:
    return chain.strip().lower().split("-", 1)[0]


def normalize_chain(chain: str) -> str:
    c = chain.strip().lower()
    c = CHAIN_ALIASES.get(c, c)
    if c in CHAINS:
        raise ValueError(
            "UOL-CHAIN-005: chain %r names no network; a chain is a family plus a network "
            "(write %s-mainnet, or %s)" % (chain, c, "%s-%s" % (c, NETWORKS.get(c, ("testnet",))[-1]))
        )
    family, _, network = c.partition("-")
    if family not in CHAINS:
        raise ValueError("unknown chain %r (known families: %s)" % (chain, ", ".join(sorted(CHAINS))))
    if network not in NETWORKS.get(family, ()):
        raise ValueError(
            "UOL-CHAIN-006: %r is not a network of %s (known: %s)"
            % (network or "", family, ", ".join(NETWORKS.get(family, ())))
        )
    return c


def chain_spec(chain: str) -> dict:
    """The derivation spec for a chain key: its family, plus the network's own
    encoding rules."""
    c = normalize_chain(chain)
    family, _, network = c.partition("-")
    spec = dict(CHAINS[family])
    spec.update(NETWORK_SPEC.get((family, network), {}))
    return spec


def _open_seed(mnemonic, passphrase: str):
    """The BIP-39 seed: kept in uol-signer when it is there (the answer is a
    handle), computed here for the Python reference otherwise. A phrase uol
    kept arrives as the handle of its seed already."""
    if uol_signer.sealed(mnemonic):
        if passphrase:
            raise ValueError("UOL-KEY-016: uol opened this seed with no BIP-39 passphrase")
        return uol_signer.seed_of(mnemonic)
    if uol_signer.available():
        m = unicodedata.normalize("NFKD", mnemonic).strip()
        return uol_signer.open_seed(m, unicodedata.normalize("NFKD", passphrase))
    return mnemonic_to_seed(mnemonic, passphrase)


def _derive_keys(seed, path: str, curve: str):
    """The private key and public keys at `path`. With uol-signer the key is a
    handle and a path, and only the public keys come back; with the Python
    reference it holds the bytes."""
    if isinstance(seed, uol_signer._Seed):
        out = uol_signer.call("derive", handle=seed.handle, path=path, curve=curve)
        return (uol_signer.Key(curve, path, seed=seed), bytes.fromhex(out["public_key"]),
                bytes.fromhex(out.get("public_key_uncompressed", "")))
    if curve == "secp256k1":
        priv, _chain_code = bip32_derive(seed, path)
        return uol_signer.Key(curve, path, raw=priv), _ref_pubkey_compressed(priv), _ref_pubkey_uncompressed(priv)
    priv, _chain_code = slip10_derive(seed, path)
    return uol_signer.Key(curve, path, raw=priv), _ref_ed25519_pubkey(priv), b""


def _derive_builtin(mnemonic: str, c: str, path: str, passphrase: str) -> dict:
    """One account. Its "key" is a uol_signer.Key: never hex, never in the answer
    the sidecar sends back."""
    spec = chain_spec(c)
    seed = _open_seed(mnemonic, passphrase)
    if spec["family"] == "secp256k1":
        priv, compressed, uncompressed = _derive_keys(seed, path, "secp256k1")
        if "p2pkh_version" in spec:
            pub = compressed
            payload = bytes([spec["p2pkh_version"]]) + hash160(pub)
            addr = b58encode(payload + _dsha(payload)[:4])
        elif spec.get("hrp") and is_taproot_path(path):
            pub = compressed
            internal, output = taproot_keys(priv)
            addr = bech32_encode(spec["hrp"], 1, output)
            return {"chain": c, "path": path, "key": priv, "public_key": pub.hex(),
                    "internal_key": internal.hex(), "output_key": output.hex(), "type": "p2tr",
                    "address": addr, "backend": "uol builtin", "signer": uol_signer.name()}
        elif spec.get("hrp"):
            pub = compressed
            addr = bech32_encode(spec["hrp"], 0, hash160(pub))
        else:
            pub = uncompressed
            addr = eip55(keccak256(pub[1:])[-20:].hex())
    else:
        priv, pub, _ = _derive_keys(seed, path, "ed25519")
        addr = b58encode(pub)
    return {"chain": c, "path": path, "key": priv, "public_key": pub.hex(),
            "address": addr, "backend": "uol builtin", "signer": uol_signer.name()}


def derive_account(mnemonic: str, chain: str, path: str | None = None, passphrase: str = ""):
    """Derive one account.

    hd-wallet-lab answers when it is installed; the built-in implementation
    answers otherwise. Both run when the lab is present and a disagreement is an
    error, not a tie-break: an address that differs between two implementations
    is a bug worth stopping for.
    """
    if not validate_mnemonic(mnemonic):
        raise ValueError("invalid BIP-39 mnemonic (checksum or wordlist failure)")
    c = normalize_chain(chain)
    spec = chain_spec(c)
    path = path or spec["path"]
    if uol_signer.sealed(mnemonic):
        # the phrase stayed in uol, so hd-wallet-lab, which needs it, does not run
        return _derive_builtin(mnemonic, c, path, passphrase)
    lab = None
    try:
        import uol_labs

        lab = uol_labs.derive(mnemonic, c, path, passphrase)
    except Exception as exc:  # noqa: BLE001 - a lab failure must not look like success
        print("uol_crypto: hd-wallet-lab failed, using the built-in derivation: %s" % exc, file=sys.stderr)
    if lab is None:
        return _derive_builtin(mnemonic, c, path, passphrase)
    builtin = _derive_builtin(mnemonic, c, path, passphrase)
    def _norm_pk(pk: str) -> str:
        pk = pk.lower()
        return pk[2:] if pk.startswith("04") and len(pk) == 130 else pk

    # hd-wallet-lab encodes Bitcoin-family addresses for mainnet only, so off
    # mainnet the public key is what both must agree on; the address encoding
    # for the network is checked by uol_address against the published vectors
    family, _, network = c.partition("-")
    compare_address = (family not in ("btc", "ltc", "doge") or network == "mainnet") and not is_taproot_path(path)
    if (compare_address and lab["address"].lower() != builtin["address"].lower()) \
            or _norm_pk(lab["public_key"]) != _norm_pk(builtin["public_key"]):
        raise ValueError(
            "derivation disagreement on %s %s: hd-wallet-lab says %s / %s, the built-in says %s / %s"
            % (c, path, lab["address"], lab["public_key"][:16], builtin["address"], builtin["public_key"][:16])
        )
    builtin["backend"] = lab["backend"]
    return builtin


# --------------------------------------------------------------------------
# signing (local only; the sidecar never sends a key anywhere)
# --------------------------------------------------------------------------


def _rfc6979_nonces(priv: bytes, digest: bytes):
    v = b"\x01" * 32
    k = b"\x00" * 32
    k = hmac_sha256(k, v + b"\x00" + priv + digest)
    v = hmac_sha256(k, v)
    k = hmac_sha256(k, v + b"\x01" + priv + digest)
    v = hmac_sha256(k, v)
    while True:
        v = hmac_sha256(k, v)
        cand = int.from_bytes(v, "big")
        if 1 <= cand < N_SECP:
            yield cand
        k = hmac_sha256(k, v + b"\x00")
        v = hmac_sha256(k, v)


def _ref_ecdsa_sign_secp256k1(priv: bytes, digest: bytes) -> bytes:
    """Deterministic (RFC 6979) ECDSA over a 32-byte digest, low-s normalised."""
    z = int.from_bytes(digest, "big") % N_SECP
    d = int.from_bytes(priv, "big")
    for k in _rfc6979_nonces(priv, digest):
        pt = point_mul(k)
        if pt is None:
            continue
        r = pt[0] % N_SECP
        if r == 0:
            continue
        s = (_inv(k, N_SECP) * (z + r * d)) % N_SECP
        if s == 0:
            continue
        if s > N_SECP // 2:
            s = N_SECP - s
        return r.to_bytes(32, "big") + s.to_bytes(32, "big")
    raise RuntimeError("unreachable")


def _ref_ed25519_sign(seed: bytes, message: bytes) -> bytes:
    h = hashlib.sha512(seed).digest()
    a = int.from_bytes(h[:32], "little")
    a &= (1 << 254) - 8
    a |= 1 << 254
    pub = _ref_ed25519_pubkey(seed)
    order = 2 ** 252 + 27742317777372353535851937790883648493  # ed25519 group order L
    r = int.from_bytes(hashlib.sha512(h[32:] + message).digest(), "little") % order
    rp = _ed_mul(r)
    rp_bytes = int.to_bytes(rp[1] | ((rp[0] & 1) << 255), 32, "little")
    k = int.from_bytes(hashlib.sha512(rp_bytes + pub + message).digest(), "little") % order
    s = (r + k * a) % order
    return rp_bytes + int.to_bytes(s, 32, "little")


def _ref_ecdsa_sign_recoverable(priv: bytes, digest: bytes):
    """ECDSA with the recovery bit EIP-1559 needs, low-s normalised."""
    z = int.from_bytes(digest, "big") % N_SECP
    d = int.from_bytes(priv, "big")
    for k in _rfc6979_nonces(priv, digest):
        pt = point_mul(k)
        if pt is None:
            continue
        r = pt[0] % N_SECP
        if r == 0:
            continue
        s = (_inv(k, N_SECP) * (z + r * d)) % N_SECP
        if s == 0:
            continue
        recid = (pt[1] & 1) ^ (1 if pt[0] >= N_SECP else 0)
        if s > N_SECP // 2:
            s = N_SECP - s
            recid ^= 1
        return r, s, recid
    raise RuntimeError("unreachable")


# --------------------------------------------------------------------------
# the public entry points: uol-signer first, the reference when it is absent
# --------------------------------------------------------------------------


# A key argument is a uol_signer.Key (what derive_account returns) or 32 raw
# bytes from a caller that holds them. A Key from uol-signer is named to the
# signer by handle and path; its bytes never enter this process.


def _kf(key, curve: str) -> dict:
    fields = uol_signer.key_fields(key)
    if fields.get("curve", curve) != curve:
        raise ValueError("UOL-KEY-015: a %s key cannot be used on %s" % (fields["curve"], curve))
    fields["curve"] = curve
    return fields


def _native(key) -> bool:
    """Whether the signer answers for this key: always for a signer Key, and for
    raw bytes whenever uol-signer is built."""
    if isinstance(key, uol_signer.Key):
        return key.native or uol_signer.available()
    return uol_signer.available()


def pubkey_compressed(priv) -> bytes:
    if _native(priv):
        return bytes.fromhex(uol_signer.call("public_key", **_kf(priv, "secp256k1"))["public_key"])
    return _ref_pubkey_compressed(uol_signer.raw(priv))


def pubkey_uncompressed(priv) -> bytes:
    if _native(priv):
        out = uol_signer.call("public_key", **_kf(priv, "secp256k1"))
        return bytes.fromhex(out["public_key_uncompressed"])
    return _ref_pubkey_uncompressed(uol_signer.raw(priv))


def ed25519_pubkey(seed) -> bytes:
    if not isinstance(seed, uol_signer.Key) and len(seed) != 32:
        raise ValueError("ed25519 seed must be 32 bytes")
    if _native(seed):
        return bytes.fromhex(uol_signer.call("public_key", **_kf(seed, "ed25519"))["public_key"])
    return _ref_ed25519_pubkey(uol_signer.raw(seed))


def ecdsa_sign_recoverable(priv, digest: bytes):
    """ECDSA with the recovery bit EIP-1559 needs, low-s normalised."""
    if _native(priv):
        out = uol_signer.call("sign_ecdsa", digest=digest.hex(), **_kf(priv, "secp256k1"))
        return int(out["r"], 16), int(out["s"], 16), int(out["recid"])
    return _ref_ecdsa_sign_recoverable(uol_signer.raw(priv), digest)


def ecdsa_sign_secp256k1(priv, digest: bytes) -> bytes:
    """Deterministic (RFC 6979) ECDSA over a 32-byte digest, low-s normalised."""
    if _native(priv):
        out = uol_signer.call("sign_ecdsa", digest=digest.hex(), **_kf(priv, "secp256k1"))
        return bytes.fromhex(out["r"]) + bytes.fromhex(out["s"])
    return _ref_ecdsa_sign_secp256k1(uol_signer.raw(priv), digest)


def ed25519_sign(seed, message: bytes) -> bytes:
    if _native(seed):
        return bytes.fromhex(uol_signer.call("sign_ed25519", message=message.hex(), **_kf(seed, "ed25519"))["signature"])
    return _ref_ed25519_sign(uol_signer.raw(seed), message)


def keyed_mac(key, data: bytes) -> bytes:
    """HMAC-SHA256 keyed by a private key, over UOL-labelled data ("uol/..."),
    computed where the key is."""
    if _native(key):
        return bytes.fromhex(uol_signer.call("keyed_mac", data=data.hex(), **_kf(key, "secp256k1"))["mac"])
    if not data.startswith(b"uol/"):
        raise ValueError("a keyed MAC covers UOL's own labelled data only")
    return hmac.new(uol_signer.raw(key), data, hashlib.sha256).digest()


# --------------------------------------------------------------------------
# Taproot (BIP-340 Schnorr, BIP-341 key path, BIP-86 derivation)
# --------------------------------------------------------------------------


def tagged_hash(tag: str, data: bytes) -> bytes:
    t = hashlib.sha256(tag.encode()).digest()
    return hashlib.sha256(t + t + data).digest()


def is_taproot_path(path: str) -> bool:
    """BIP-86: purpose 86' means a single-key Taproot output."""
    try:
        parts = parse_path(path)
    except ValueError:
        return False
    return bool(parts) and parts[0] == 86 + _HARDENED


def _ref_even(d: int):
    pt = point_mul(d)
    if pt is None:
        raise ValueError("invalid private key")
    return (N_SECP - d if pt[1] & 1 else d), pt[0].to_bytes(32, "big")


def _ref_taproot(priv: bytes):
    d, internal = _ref_even(int.from_bytes(priv, "big"))
    t = int.from_bytes(tagged_hash("TapTweak", internal), "big")
    if t >= N_SECP:
        raise ValueError("the taproot tweak is out of range")
    tweaked = (d + t) % N_SECP
    if tweaked == 0:
        raise ValueError("the tweaked taproot key is zero")
    _even, output = _ref_even(tweaked)
    return internal, output, tweaked.to_bytes(32, "big")


def _ref_schnorr_sign(priv: bytes, msg: bytes, aux: bytes) -> bytes:
    """BIP-340, as its reference code writes it."""
    d, px = _ref_even(int.from_bytes(priv, "big"))
    t = (d ^ int.from_bytes(tagged_hash("BIP0340/aux", aux), "big")).to_bytes(32, "big")
    k0 = int.from_bytes(tagged_hash("BIP0340/nonce", t + px + msg), "big") % N_SECP
    if k0 == 0:
        raise ValueError("BIP-340 nonce is zero")
    k, rx = _ref_even(k0)
    e = int.from_bytes(tagged_hash("BIP0340/challenge", rx + px + msg), "big") % N_SECP
    return rx + ((k + e * d) % N_SECP).to_bytes(32, "big")


def schnorr_verify(xonly: bytes, msg: bytes, sig: bytes) -> bool:
    """BIP-340 verification (public data only, so the Python arithmetic is fine)."""
    if len(xonly) != 32 or len(sig) != 64:
        return False
    x = int.from_bytes(xonly, "big")
    p_field = 2 ** 256 - 2 ** 32 - 977
    if x >= p_field:
        return False
    y = pow((pow(x, 3, p_field) + 7) % p_field, (p_field + 1) // 4, p_field)
    if (y * y) % p_field != (pow(x, 3, p_field) + 7) % p_field:
        return False
    if y & 1:
        y = p_field - y
    r = int.from_bytes(sig[:32], "big")
    s_ = int.from_bytes(sig[32:], "big")
    if r >= p_field or s_ >= N_SECP:
        return False
    e = int.from_bytes(tagged_hash("BIP0340/challenge", sig[:32] + xonly + msg), "big") % N_SECP
    a = point_mul(s_)
    b = point_mul(N_SECP - e, (x, y))
    pt = point_add(a, b)
    return pt is not None and pt[1] % 2 == 0 and pt[0] == r


def taproot_keys(priv):
    """(internal key, output key), both x-only, for a BIP-86 key-path output."""
    if _native(priv):
        out = uol_signer.call("taproot_key", **_kf(priv, "secp256k1"))
        return bytes.fromhex(out["internal_key"]), bytes.fromhex(out["output_key"])
    internal, output, _ = _ref_taproot(uol_signer.raw(priv))
    return internal, output


def schnorr_sign_taproot(priv, digest: bytes, aux: bytes | None = None) -> bytes:
    """A BIP-341 key-path signature: BIP-340 with the BIP-86 tweak applied."""
    aux = os.urandom(32) if aux is None else aux
    if _native(priv):
        out = uol_signer.call("sign_schnorr", digest=digest.hex(), aux=aux.hex(), tweak="taproot",
                              **_kf(priv, "secp256k1"))
        return bytes.fromhex(out["signature"])
    return _ref_schnorr_sign(_ref_taproot(uol_signer.raw(priv))[2], digest, aux)


def sign_payload(mnemonic: str, chain: str, payload_hex: str, path: str | None = None) -> dict:
    acct = derive_account(mnemonic, chain, path)
    priv = acct.pop("key")
    payload = bytes.fromhex(payload_hex)
    if family_of(normalize_chain(chain)) == "sol":
        sig = ed25519_sign(priv, payload)
        scheme = "ed25519"
    else:
        digest = sha256(payload) if len(payload) != 32 else payload
        sig = ecdsa_sign_secp256k1(priv, digest)
        scheme = "ecdsa-secp256k1-rfc6979"
    return {"signature": sig.hex(), "scheme": scheme, "address": acct["address"], "path": acct["path"],
            "signer": uol_signer.name()}
