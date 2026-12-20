"""Public-key recovery on secp256k1, to check who signed a transaction.

A node's ``from`` field is not covered by the transaction hash: it is worked
out from the signature. Recovering it here means a node cannot change the
sender of a transaction without the indexer noticing. Pure Python; with
``coincurve`` installed its C implementation is used instead.
"""

from __future__ import annotations

from collections.abc import Callable

P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
GX = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
GY = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8

Point = tuple[int, int, int]  # Jacobian (X, Y, Z); Z == 0 is infinity
INFINITY: Point = (0, 1, 0)


class SignatureError(ValueError):
    pass


def _double(p: Point) -> Point:
    x, y, z = p
    if z == 0 or y == 0:
        return INFINITY
    ysq = y * y % P
    s = 4 * x * ysq % P
    m = 3 * x * x % P
    nx = (m * m - 2 * s) % P
    ny = (m * (s - nx) - 8 * ysq * ysq) % P
    nz = 2 * y * z % P
    return nx, ny, nz


def _add(p: Point, q: Point) -> Point:
    if p[2] == 0:
        return q
    if q[2] == 0:
        return p
    x1, y1, z1 = p
    x2, y2, z2 = q
    z1s, z2s = z1 * z1 % P, z2 * z2 % P
    u1, u2 = x1 * z2s % P, x2 * z1s % P
    s1, s2 = y1 * z2s * z2 % P, y2 * z1s * z1 % P
    if u1 == u2:
        return _double(p) if s1 == s2 else INFINITY
    h, r = (u2 - u1) % P, (s2 - s1) % P
    h2 = h * h % P
    h3 = h * h2 % P
    u1h2 = u1 * h2 % P
    nx = (r * r - h3 - 2 * u1h2) % P
    ny = (r * (u1h2 - nx) - s1 * h3) % P
    nz = h * z1 * z2 % P
    return nx, ny, nz


def _mul(p: Point, k: int) -> Point:
    result = INFINITY
    addend = p
    while k:
        if k & 1:
            result = _add(result, addend)
        addend = _double(addend)
        k >>= 1
    return result


def _affine(p: Point) -> tuple[int, int]:
    if p[2] == 0:
        raise SignatureError("point at infinity")
    zi = pow(p[2], -1, P)
    zi2 = zi * zi % P
    return p[0] * zi2 % P, p[1] * zi2 * zi % P


G: Point = (GX, GY, 1)


def _recover_pure(digest: bytes, recid: int, r: int, s: int) -> bytes:
    x = r
    y2 = (pow(x, 3, P) + 7) % P
    y = pow(y2, (P + 1) // 4, P)
    if y * y % P != y2:
        raise SignatureError("r is not the x of a curve point")
    if y % 2 != recid:
        y = P - y
    e = int.from_bytes(digest, "big") % N
    rinv = pow(r, -1, N)
    point = _add(_mul((x, y, 1), s * rinv % N), _mul(G, (-e * rinv) % N))
    qx, qy = _affine(point)
    return qx.to_bytes(32, "big") + qy.to_bytes(32, "big")


def public_key(secret: int) -> bytes:
    """The uncompressed 64-byte public key (no 0x04 prefix) for a private key."""
    qx, qy = _affine(_mul(G, secret))
    return qx.to_bytes(32, "big") + qy.to_bytes(32, "big")


def sign(digest: bytes, secret: int, nonce: int) -> tuple[int, int, int]:
    """(recid, r, s) with low s. For test fixtures only: the caller picks the nonce."""
    rx, ry = _affine(_mul(G, nonce))
    r = rx % N
    s = pow(nonce, -1, N) * (int.from_bytes(digest, "big") + r * secret) % N
    recid = ry & 1
    if s > N // 2:
        s, recid = N - s, recid ^ 1
    return recid, r, s


def recover(digest: bytes, recid: int, r: int, s: int) -> bytes:
    """The 64-byte public key that made signature (r, s) over ``digest``."""
    if recid not in (0, 1):
        raise SignatureError(f"recovery id must be 0 or 1, not {recid}")
    if not (0 < r < N and 0 < s < N):
        raise SignatureError("r or s out of range")
    if _fast is not None:  # pragma: no cover - depends on what is installed
        return _fast(digest, recid, r, s)
    return _recover_pure(digest, recid, r, s)


_fast: Callable[[bytes, int, int, int], bytes] | None
try:  # pragma: no cover - depends on what is installed
    from coincurve import PublicKey as _CC

    def _cc(digest: bytes, recid: int, r: int, s: int) -> bytes:
        sig = r.to_bytes(32, "big") + s.to_bytes(32, "big") + bytes([recid])
        return _CC.from_signature_and_message(sig, digest, hasher=None).format(compressed=False)[1:]

    _fast = _cc
except ImportError:  # pragma: no cover - depends on what is installed
    _fast = None
