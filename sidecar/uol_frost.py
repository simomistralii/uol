"""FROST (RFC 9591): a key held by n signers, any k of whom can sign.

MuSig2 needs every signer; FROST needs a threshold of them. A dealer splits one
secret key into n shares with Shamir's scheme (RFC 9591, appendix C) and
publishes a commitment to the polynomial, so each holder can check that their
share is consistent with the others before trusting it. Signing takes two
rounds: each signer in the signing set publishes a pair of nonce commitments,
then each computes a signature share over the message and the whole set of
commitments; the shares add up to one Schnorr signature for the group key.

Two ciphersuites:

* FROST(secp256k1, SHA-256), exactly as RFC 9591 section 6.5 defines it. The
  signature is 65 bytes (R compressed, then z) and does not verify as BIP-340.
  This module is checked against the RFC's test vectors (appendix E.5).
* The Taproot variant, "FROST-secp256k1-SHA256-TR-v1": the same protocol with
  the BIP-340 challenge (x-only R and key, tagged hash), keys and nonces negated
  where BIP-340 wants an even y, and the BIP-341 key-path tweak applied to the
  shares. Its signature is an ordinary 64-byte BIP-340 signature, so a coin at
  the group's Taproot address is spent like any other key-path spend. This is
  the ciphersuite of the Zcash Foundation's frost-secp256k1-tr crate, and this
  module is checked against that crate's published vectors.

The dealer is trusted: for a moment it holds the whole key. A distributed key
generation (no one ever holds it) is not built yet; docs/deviations.md says so.
The secret arithmetic here is Python integers, not constant time; the
deviations say that too.
"""

from __future__ import annotations

import hashlib
import json
import os

import uol_crypto
import uol_signer

N = uol_crypto.N_SECP
P = uol_crypto.P_SECP
G = (uol_crypto.GX, uol_crypto.GY)

RFC = "FROST-secp256k1-SHA256-v1"
TAPROOT = "FROST-secp256k1-SHA256-TR-v1"
SUITES = (RFC, TAPROOT)
SHARE_FORMAT = "uol-frost-share/1"
GROUP_FORMAT = "uol-frost-group/1"
MAX_SIGNERS = 1000


class InvalidShare(ValueError):
    """A participant's signature share does not verify; `identifier` names who."""

    def __init__(self, identifier: int):
        self.identifier = identifier
        super().__init__("UOL-FROST-001: signer %d gave a signature share that does not verify; "
                         "nothing is signed, and that signer is the one to ask" % identifier)


def _err(code: str, message: str) -> ValueError:
    return ValueError("%s: %s" % (code, message))


# ------------------------------------------------------------------ the group

def _add(a, b):
    return uol_crypto.point_add(a, b)


def _jdouble(x, y, z):
    if y == 0:
        return 0, 1, 0
    ysq = y * y % P
    s = 4 * x * ysq % P
    m = 3 * x * x % P
    nx = (m * m - 2 * s) % P
    ny = (m * (s - nx) - 8 * ysq * ysq) % P
    return nx, ny, 2 * y * z % P


def _jadd(p1, p2):
    x1, y1, z1 = p1
    x2, y2, z2 = p2
    if z1 == 0:
        return p2
    if z2 == 0:
        return p1
    z1s, z2s = z1 * z1 % P, z2 * z2 % P
    u1, u2 = x1 * z2s % P, x2 * z1s % P
    s1, s2 = y1 * z2s * z2 % P, y2 * z1s * z1 % P
    if u1 == u2:
        return _jdouble(x1, y1, z1) if s1 == s2 else (0, 1, 0)
    h, r = (u2 - u1) % P, (s2 - s1) % P
    h2 = h * h % P
    h3 = h * h2 % P
    u1h2 = u1 * h2 % P
    nx = (r * r - h3 - 2 * u1h2) % P
    ny = (r * (u1h2 - nx) - s1 * h3) % P
    return nx, ny, h * z1 * z2 % P


def _mul(k: int, pt=G):
    """k * pt in Jacobian coordinates, one inversion at the end (public data and
    secrets alike; this is not constant time, see the module's docstring)."""
    k %= N
    if k == 0 or pt is None:
        return None
    acc, add = (0, 1, 0), (pt[0], pt[1], 1)
    while k:
        if k & 1:
            acc = _jadd(acc, add)
        add = _jdouble(*add)
        k >>= 1
    x, y, z = acc
    if z == 0:
        return None
    zi = pow(z, -1, P)
    zi2 = zi * zi % P
    return (x * zi2 % P, y * zi2 * zi % P)


def _secret_mul(k: int):
    """k * G for a secret k: by uol-signer (k256, constant time) when it is built."""
    k %= N
    if k and uol_signer.available():
        out = uol_signer.call("public_key", private_key=ser_scalar(k).hex(), curve="secp256k1")
        return de_element(bytes.fromhex(out["public_key"]))
    return _mul(k)


def _neg(pt):
    return None if pt is None else (pt[0], P - pt[1])


def _even(pt) -> bool:
    return pt[1] % 2 == 0


def ser_scalar(s: int) -> bytes:
    return (s % N).to_bytes(32, "big")


def de_scalar(b: bytes) -> int:
    if len(b) != 32:
        raise ValueError("a scalar is 32 bytes")
    s = int.from_bytes(b, "big")
    if s >= N:
        raise ValueError("a scalar must be below the group order")
    return s


def ser_element(pt) -> bytes:
    if pt is None:
        raise ValueError("the identity element cannot be serialised")
    return bytes([2 + (pt[1] & 1)]) + pt[0].to_bytes(32, "big")


def de_element(b: bytes):
    if len(b) != 33 or b[0] not in (2, 3):
        raise ValueError("an element is 33 bytes, compressed")
    x = int.from_bytes(b[1:], "big")
    if x >= P:
        raise ValueError("not on the curve")
    y_sq = (pow(x, 3, P) + 7) % P
    y = pow(y_sq, (P + 1) // 4, P)
    if pow(y, 2, P) != y_sq:
        raise ValueError("not on the curve")
    if (y & 1) != (b[0] & 1):
        y = P - y
    return (x, y)


def _xonly(pt) -> bytes:
    return pt[0].to_bytes(32, "big")


# ------------------------------------------------------------------ hashes (RFC 9591 section 6.5, RFC 9380)

def expand_message_xmd(msg: bytes, dst: bytes, length: int) -> bytes:
    """expand_message_xmd with SHA-256 (RFC 9380, section 5.3.1)."""
    b_in_bytes, r_in_bytes = 32, 64
    ell = -(-length // b_in_bytes)
    if ell > 255 or length > 65535 or len(dst) > 255:
        raise ValueError("expand_message_xmd: input too long")
    dst_prime = dst + bytes([len(dst)])
    msg_prime = bytes(r_in_bytes) + msg + length.to_bytes(2, "big") + b"\x00" + dst_prime
    b0 = hashlib.sha256(msg_prime).digest()
    out = b1 = hashlib.sha256(b0 + b"\x01" + dst_prime).digest()
    for i in range(2, ell + 1):
        b1 = hashlib.sha256(bytes(x ^ y for x, y in zip(b0, b1)) + bytes([i]) + dst_prime).digest()
        out += b1
    return out[:length]


def _hash_to_field(msg: bytes, dst: bytes) -> int:
    # one element of the scalar field, L = ceil((ceil(log2(n)) + 128) / 8) = 48
    return int.from_bytes(expand_message_xmd(msg, dst, 48), "big") % N


class Suite:
    """The hashes and BIP-340 adjustments of one ciphersuite."""

    def __init__(self, name: str):
        if name not in SUITES:
            raise _err("UOL-FROST-002", "unknown FROST ciphersuite %r" % name)
        self.name = name
        self.ctx = name.encode()
        self.taproot = name == TAPROOT

    def H1(self, m: bytes) -> int:
        return _hash_to_field(m, self.ctx + b"rho")

    def H2(self, m: bytes) -> int:
        if self.taproot:
            return int.from_bytes(uol_crypto.tagged_hash("BIP0340/challenge", m), "big") % N
        return _hash_to_field(m, self.ctx + b"chal")

    def H3(self, m: bytes) -> int:
        return _hash_to_field(m, self.ctx + b"nonce")

    def H4(self, m: bytes) -> bytes:
        return hashlib.sha256(self.ctx + b"msg" + m).digest()

    def H5(self, m: bytes) -> bytes:
        return hashlib.sha256(self.ctx + b"com" + m).digest()

    def challenge(self, R, PK, msg: bytes) -> int:
        if self.taproot:
            return self.H2(_xonly(R) + _xonly(PK) + msg)
        return self.H2(ser_element(R) + ser_element(PK) + msg)


# ------------------------------------------------------------------ polynomials and shares (appendix C)

def _random_scalar(rand=None) -> int:
    while True:
        s = int.from_bytes(rand(32) if rand else os.urandom(32), "big")
        if 0 < s < N:
            return s


def _poly(coeffs: list, x: int) -> int:
    value = 0
    for c in reversed(coeffs):
        value = (value * x + c) % N
    return value


def lagrange(ids: list, i: int) -> int:
    """The Lagrange coefficient of identifier `i` at x = 0 over `ids` (RFC 9591, 4.2)."""
    if i not in ids or len(set(ids)) != len(ids):
        raise _err("UOL-FROST-002", "the signing set must name each signer once, the signer included")
    num, den = 1, 1
    for j in ids:
        if j == i:
            continue
        num = num * j % N
        den = den * (j - i) % N
    return num * pow(den, -1, N) % N


def split(secret: int, threshold: int, count: int, coefficients: list | None = None, rand=None) -> dict:
    """Shamir shares of `secret` and the commitment to the polynomial (appendix C)."""
    if not (isinstance(threshold, int) and isinstance(count, int)):
        raise _err("UOL-FROST-002", "the threshold and the number of shares are whole numbers")
    if not 2 <= threshold <= count <= MAX_SIGNERS:
        raise _err("UOL-FROST-002", "a FROST key needs 2 <= threshold <= shares <= %d (got %d of %d)"
                   % (MAX_SIGNERS, threshold, count))
    if not 0 < secret < N:
        raise _err("UOL-FROST-002", "the secret key must be a non-zero scalar")
    coeffs = [secret] + (list(coefficients) if coefficients is not None
                         else [_random_scalar(rand) for _ in range(threshold - 1)])
    if len(coeffs) != threshold:
        raise _err("UOL-FROST-002", "a threshold of %d needs %d coefficients" % (threshold, threshold - 1))
    shares = {i: _poly(coeffs, i) for i in range(1, count + 1)}
    commitment = [_secret_mul(c) for c in coeffs]
    coeffs[:] = [0] * len(coeffs)
    return {"shares": shares, "commitment": commitment, "group_key": commitment[0]}


def verifying_share(commitment: list, i: int):
    """sum_j C_j * i^j: the public key of share `i`, from the commitment alone."""
    out, power = None, 1
    for c in commitment:
        out = _add(out, _mul(power, c))
        power = power * i % N
    return out


def vss_verify(share: int, i: int, commitment: list) -> bool:
    return _mul(share) == verifying_share(commitment, i)


# ------------------------------------------------------------------ the two rounds

def _ref_commit(suite: Suite, share: int, hiding_rand: bytes, binding_rand: bytes):
    hiding = suite.H3(hiding_rand + ser_scalar(share))
    binding = suite.H3(binding_rand + ser_scalar(share))
    return (hiding, binding), (_mul(hiding), _mul(binding))


class ShareHandle:
    """A signing share that uol-signer read from its file and keeps: Python holds
    only this name for it. `close()` has the signer wipe it."""

    __slots__ = ("handle",)

    def __init__(self, handle: str):
        self.handle = handle

    def close(self) -> None:
        if self.handle is not None:
            try:
                uol_signer.call("frost_share_close", share_handle=self.handle)
            except (OSError, RuntimeError, ValueError):
                pass  # a restarted signer has already forgotten it
            self.handle = None

    def __repr__(self) -> str:
        return "ShareHandle(open)" if self.handle else "ShareHandle(closed)"


class SealedNonces:
    """FROST's two secret nonces as uol-signer gives them: sealed under the
    signing share and bound to their commitments (D || E). Only the signer opens
    them, to sign once."""

    __slots__ = ("sealed", "commitment", "used")

    def __init__(self, sealed: bytes, commitment: bytes):
        self.sealed, self.commitment, self.used = bytes(sealed), bytes(commitment), False

    def __repr__(self) -> str:
        return "SealedNonces(%s...)" % self.commitment[:4].hex()


def _share_args(share) -> dict:
    if isinstance(share, ShareHandle):
        if share.handle is None:
            raise _err("UOL-FROST-002", "this share was closed")
        return {"share_handle": share.handle}
    return {"share": ser_scalar(share).hex()}


def commit(suite: Suite, share, hiding_rand: bytes | None = None, binding_rand: bytes | None = None):
    """Round 1: two secret nonces and their public commitments. uol-signer does
    it when it is built, and then the nonces are a SealedNonces; `_ref_commit`
    is the reference the tests compare."""
    hiding_rand = hiding_rand if hiding_rand is not None else os.urandom(32)
    binding_rand = binding_rand if binding_rand is not None else os.urandom(32)
    if not uol_signer.available():
        if isinstance(share, ShareHandle):
            raise _err("UOL-FROST-002", "a share kept by uol-signer needs uol-signer")
        return _ref_commit(suite, share, hiding_rand, binding_rand)
    out = uol_signer.call("frost_commit", **_share_args(share), hiding_rand=hiding_rand.hex(),
                          binding_rand=binding_rand.hex(), context=suite.name)
    dc, ec = bytes.fromhex(out["hiding_commitment"]), bytes.fromhex(out["binding_commitment"])
    return SealedNonces(bytes.fromhex(out["sealed"]), dc + ec), (de_element(dc), de_element(ec))


def encode_commitments(commitments: dict) -> bytes:
    """{identifier: (D, E)} in identifier order (RFC 9591, 4.3)."""
    return b"".join(ser_scalar(i) + ser_element(d) + ser_element(e) for i, (d, e) in sorted(commitments.items()))


def binding_factors(suite: Suite, group_key, commitments: dict, msg: bytes) -> dict:
    prefix = ser_element(group_key) + suite.H4(msg) + suite.H5(encode_commitments(commitments))
    return {i: suite.H1(prefix + ser_scalar(i)) for i in sorted(commitments)}


def group_commitment(commitments: dict, factors: dict):
    R = None
    for i, (d, e) in sorted(commitments.items()):
        R = _add(R, _add(d, _mul(factors[i], e)))
    if R is None:
        raise _err("UOL-FROST-002", "the nonce commitments add up to the identity")
    return R


class KeyPackage:
    """What one signer holds: identifier, signing share, and the public group data.

    For the Taproot suite, `tweaked()` gives the package that signs for the
    group's Taproot output key (BIP-341, key path, no script tree), with the
    keys negated as BIP-340 wants an even y. The share itself is never changed:
    the package records the public transform, share -> (-1 or 1) * share +
    offset, and the signer applies it in `sign_share`."""

    def __init__(self, identifier: int, share: int | None, group_key, verifying: dict, threshold: int,
                 negate: bool = False, offset: int = 0):
        self.identifier = identifier
        self.share = share
        self.group_key = group_key
        self.verifying = dict(verifying)
        self.threshold = threshold
        self.negate = negate
        self.offset = offset

    def effective_share(self) -> int:
        """The reference value of the transformed share (tests, and no uol-signer)."""
        return ((-self.share if self.negate else self.share) + self.offset) % N

    def even_y(self) -> "KeyPackage":
        if _even(self.group_key):
            return self
        return KeyPackage(self.identifier, self.share, _neg(self.group_key),
                          {i: _neg(v) for i, v in self.verifying.items()}, self.threshold,
                          not self.negate, (-self.offset) % N)

    def tweaked(self) -> "KeyPackage":
        t = int.from_bytes(uol_crypto.tagged_hash("TapTweak", _xonly(self.group_key)), "big")
        if t >= N:
            raise _err("UOL-FROST-002", "the Taproot tweak of this key is out of range")
        even = self.even_y()
        tp = _mul(t)
        out = KeyPackage(even.identifier, even.share, _add(even.group_key, tp),
                         {i: _add(v, tp) for i, v in even.verifying.items()}, even.threshold,
                         even.negate, (even.offset + t) % N)
        return out.even_y()


def sign_share(suite: Suite, pkg: KeyPackage, nonces: tuple, commitments: dict, msg: bytes) -> int:
    """Round 2: this signer's share of the signature (RFC 9591, 5.2)."""
    if pkg.share is None:
        raise _err("UOL-FROST-002", "a public package cannot sign")
    if pkg.identifier not in commitments:
        raise _err("UOL-FROST-002", "this signer is not in the signing set")
    if len(commitments) < pkg.threshold:
        raise _err("UOL-FROST-003", "the signing set has %d signers; this key needs %d"
                   % (len(commitments), pkg.threshold))
    if suite.taproot:
        pkg = pkg.even_y()
    factors = binding_factors(suite, pkg.group_key, commitments, msg)
    R = group_commitment(commitments, factors)
    negate_nonces = suite.taproot and not _even(R)
    lam = lagrange(sorted(commitments), pkg.identifier)
    c = suite.challenge(R, pkg.group_key, msg)
    rho = factors[pkg.identifier]
    public = dict(rho=ser_scalar(rho).hex(), challenge=ser_scalar(c).hex(), offset=ser_scalar(pkg.offset).hex(),
                  negate_share=pkg.negate, negate_nonces=negate_nonces, **{"lambda": ser_scalar(lam).hex()})
    if isinstance(nonces, SealedNonces):
        if nonces.used:
            raise _err("UOL-FROST-002", "these secret nonces already signed, and a nonce signs once")
        nonces.used = True
        mine = commitments[pkg.identifier]
        if ser_element(mine[0]) + ser_element(mine[1]) != nonces.commitment:
            raise _err("UOL-FROST-002", "these nonces were not made for this signer's commitments")
        out = uol_signer.call("frost_sign", **_share_args(pkg.share), sealed=nonces.sealed.hex(),
                              commitment=nonces.commitment.hex(), **public)
        return int(out["share"], 16)
    hiding, binding = nonces
    if uol_signer.available():
        out = uol_signer.call("frost_sign", **_share_args(pkg.share), hiding=ser_scalar(hiding).hex(),
                              binding=ser_scalar(binding).hex(), **public)
        return int(out["share"], 16)
    return _ref_sign_share(pkg, hiding, binding, rho, lam, c, negate_nonces)


def _ref_sign_share(pkg: KeyPackage, hiding: int, binding: int, rho: int, lam: int, c: int, negate_nonces: bool) -> int:
    if negate_nonces:
        hiding, binding = (-hiding) % N, (-binding) % N
    return (hiding + binding * rho + lam * pkg.effective_share() * c) % N


def verify_share(suite: Suite, pkg: KeyPackage, i: int, z: int, commitments: dict, msg: bytes) -> bool:
    """RFC 9591, 5.4: whether signer `i`'s share is consistent with its public key."""
    if suite.taproot:
        pkg = pkg.even_y()
    if i not in pkg.verifying or i not in commitments:
        return False
    factors = binding_factors(suite, pkg.group_key, commitments, msg)
    R = group_commitment(commitments, factors)
    d, e = commitments[i]
    share_commit = _add(d, _mul(factors[i], e))
    if suite.taproot and not _even(R):
        share_commit = _neg(share_commit)
    lam = lagrange(sorted(commitments), i)
    c = suite.challenge(R, pkg.group_key, msg)
    return _mul(z) == _add(share_commit, _mul(c * lam % N, pkg.verifying[i]))


def aggregate(suite: Suite, pkg: KeyPackage, shares: dict, commitments: dict, msg: bytes) -> bytes:
    """Check every share, add them up, check the signature (RFC 9591, 5.3)."""
    if set(shares) != set(commitments):
        raise _err("UOL-FROST-003", "every signer in the signing set must give a share, and only they")
    for i in sorted(shares):
        if not verify_share(suite, pkg, i, shares[i], commitments, msg):
            raise InvalidShare(i)
    key = pkg.even_y() if suite.taproot else pkg
    factors = binding_factors(suite, key.group_key, commitments, msg)
    R = group_commitment(commitments, factors)
    z = sum(shares.values()) % N
    if suite.taproot:
        sig = _xonly(R) + ser_scalar(z)
        if not uol_crypto.schnorr_verify(_xonly(key.group_key), msg, sig):
            raise _err("UOL-FROST-001", "the aggregate signature does not verify")
        return sig
    sig = ser_element(R) + ser_scalar(z)
    if not verify(key.group_key, msg, sig):
        raise _err("UOL-FROST-001", "the aggregate signature does not verify")
    return sig


def verify(group_key, msg: bytes, sig: bytes) -> bool:
    """A FROST(secp256k1, SHA-256) signature: R (33 bytes) and z (32)."""
    try:
        R, z = de_element(sig[:33]), de_scalar(sig[33:])
    except ValueError:
        return False
    if len(sig) != 65:
        return False
    c = Suite(RFC).challenge(R, group_key, msg)
    return _mul(z) == _add(R, _mul(c, group_key))


# ------------------------------------------------------------------ the dealer and its files

def taproot_address(chain: str, group_key) -> str:
    import uol_address
    family, _, network = chain.partition("-")
    if family != "btc":
        raise _err("UOL-FROST-002", "a FROST Taproot key is a Bitcoin key; %s is not supported" % chain)
    params = uol_address.BITCOIN_PARAMS["btc"].get(network)
    if params is None or not params[0]:
        raise _err("UOL-FROST-002", "no Taproot addresses on %s" % chain)
    out = KeyPackage(0, None, group_key, {}, 2).tweaked().group_key
    return uol_crypto.bech32_encode(params[0], 1, _xonly(out))


def _public(chain: str, threshold: int, count: int, commitment: list) -> dict:
    group_key = commitment[0]
    return {
        "format": GROUP_FORMAT,
        "suite": TAPROOT,
        "chain": chain,
        "threshold": threshold,
        "count": count,
        "group_key": ser_element(group_key).hex(),
        "internal_key": _xonly(KeyPackage(0, None, group_key, {}, 2).even_y().group_key).hex(),
        "output_key": _xonly(KeyPackage(0, None, group_key, {}, 2).tweaked().group_key).hex(),
        "address": taproot_address(chain, group_key),
        "commitment": [ser_element(c).hex() for c in commitment],
        "verifying_shares": {str(i): ser_element(verifying_share(commitment, i)).hex()
                             for i in range(1, count + 1)},
    }


def _write_new(path: str, data: dict, mode: int) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
    with os.fdopen(fd, "w") as fh:
        json.dump(data, fh, indent=2, sort_keys=True)
        fh.write("\n")


def deal(chain: str, threshold: int, count: int, directory: str, rand=None) -> dict:
    """Make a new k-of-n key and write one share file per signer, plus the public file.

    Each share file is created with mode 0600 and never overwritten; the public
    file (group.json) holds nothing secret. The whole key exists only while this
    function runs."""
    chain = uol_crypto.normalize_chain(chain)
    if not chain.startswith("btc-"):
        raise _err("UOL-FROST-002", "a FROST Taproot key is a Bitcoin key; %s is not supported" % chain)
    if chain == "btc-mainnet":
        raise _err("UOL-FROST-002", "UOL is testnet and regtest only; no mainnet key is made")
    if os.path.exists(directory) and os.listdir(directory):
        raise _err("UOL-FROST-004", "%s is not empty; shares are written to a new, empty directory" % directory)
    secret = _random_scalar(rand)
    made = split(secret, threshold, count, rand=rand)
    secret = 0
    public = _public(chain, threshold, count, made["commitment"])
    os.makedirs(directory, mode=0o700, exist_ok=True)
    _write_new(os.path.join(directory, "group.json"), public, 0o644)
    files = []
    for i, s in sorted(made["shares"].items()):
        path = os.path.join(directory, "share-%d.json" % i)
        _write_new(path, dict(public, format=SHARE_FORMAT, identifier=i, signing_share=ser_scalar(s).hex()), 0o600)
        files.append(path)
    made["shares"].clear()
    return {"address": public["address"], "group_key": public["group_key"], "threshold": threshold,
            "count": count, "chain": chain, "shares": files, "group": os.path.join(directory, "group.json"),
            "suite": TAPROOT}


def _check_public(data: dict, need_share: bool, kept=None) -> KeyPackage:
    """Parse a share or group file and check it against its own commitment.
    `kept` is (ShareHandle, the share's public key) when uol-signer read the
    share and left it out of `data`."""
    try:
        if data.get("format") not in (SHARE_FORMAT, GROUP_FORMAT) or data.get("suite") != TAPROOT:
            raise ValueError("not a UOL FROST file")
        if need_share and data.get("format") != SHARE_FORMAT:
            raise ValueError("this is the group's public file; signing needs one signer's share file")
        threshold, count = int(data["threshold"]), int(data["count"])
        commitment = [de_element(bytes.fromhex(c)) for c in data["commitment"]]
        if len(commitment) != threshold or not 2 <= threshold <= count <= MAX_SIGNERS:
            raise ValueError("the commitment does not match the threshold")
        verifying = {int(i): de_element(bytes.fromhex(v)) for i, v in data["verifying_shares"].items()}
        if sorted(verifying) != list(range(1, count + 1)):
            raise ValueError("the verifying shares do not name every signer")
        for i, v in verifying.items():
            if verifying_share(commitment, i) != v:
                raise ValueError("verifying share %d does not match the commitment" % i)
        if de_element(bytes.fromhex(data["group_key"])) != commitment[0]:
            raise ValueError("the group key does not match the commitment")
        if taproot_address(data["chain"], commitment[0]) != data["address"]:
            raise ValueError("the address does not match the group key")
        share, ident = None, 0
        if data.get("format") == SHARE_FORMAT and kept is not None:
            ident = int(data["identifier"])
            share, point = kept
            if ident not in verifying or de_element(point) != verifying[ident]:
                raise ValueError("this share does not match the commitment: it was damaged or does not "
                                 "belong to this key")
        elif data.get("format") == SHARE_FORMAT:
            ident = int(data["identifier"])
            share = de_scalar(bytes.fromhex(data["signing_share"]))
            if ident not in verifying or not vss_verify(share, ident, commitment):
                raise ValueError("this share does not match the commitment: it was damaged or does not "
                                 "belong to this key")
    except (AttributeError, KeyError, TypeError, ValueError, OverflowError) as e:
        raise _err("UOL-FROST-004", "%s" % e) from None
    return KeyPackage(ident, share, commitment[0], verifying, threshold)


MAX_FILE = 1 << 20


def parse(raw: bytes, need_share: bool = True):
    """A share or group file's bytes, read and checked against its commitment."""
    if len(raw) > MAX_FILE:
        raise _err("UOL-FROST-004", "a FROST file is at most %d bytes" % MAX_FILE)
    try:
        data = json.loads(raw)
    except (ValueError, RecursionError):
        raise _err("UOL-FROST-004", "not a UOL FROST file (not JSON)") from None
    if not isinstance(data, dict):
        raise _err("UOL-FROST-004", "not a UOL FROST file")
    return data, _check_public(data, need_share)


def load(path: str, need_share: bool = True):
    """With uol-signer, the signer reads the file and keeps the signing share:
    the package holds a ShareHandle, and Python never reads the share."""
    if uol_signer.available():
        try:
            out = uol_signer.call("frost_share_load", path=os.path.abspath(path))
        except (OSError, RuntimeError, ValueError) as e:
            raise _err("UOL-FROST-004", str(e).replace("uol-signer: ", "")) from None
        data = json.loads(out["public"])
        if not isinstance(data, dict):
            raise _err("UOL-FROST-004", "not a UOL FROST file")
        handle = ShareHandle(out["handle"]) if out.get("handle") else None
        try:
            kept = (handle, bytes.fromhex(out["verifying_share"])) if handle else None
            if kept is None and data.get("format") == SHARE_FORMAT:
                raise _err("UOL-FROST-004", "this share file has no signing share")
            return data, _check_public(data, need_share, kept)
        except BaseException:
            if handle is not None:
                handle.close()
            raise
    try:
        with open(path, "rb") as fh:
            raw = fh.read(MAX_FILE + 1)
    except OSError as e:
        raise _err("UOL-FROST-004", "cannot read %s: %s" % (path, e.strerror or e)) from None
    return parse(raw, need_share)


def check(path: str) -> dict:
    """Read a share (or the group file) and check it against the commitment."""
    data, pkg = load(path, need_share=False)
    out = {"address": data["address"], "group_key": data["group_key"], "threshold": pkg.threshold,
           "count": int(data["count"]), "chain": data["chain"], "consistent": True}
    if pkg.share is not None:
        out["identifier"] = pkg.identifier
    if isinstance(pkg.share, ShareHandle):
        pkg.share.close()
    pkg.share = None
    return out
