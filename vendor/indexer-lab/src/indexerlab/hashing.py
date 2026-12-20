"""Keccak-256, the hash every Ethereum commitment uses.

The standard library has SHA3-256, which pads differently, so it cannot be
used. With ``pycryptodome`` installed (``pip install indexer-lab[fast]``) the
C implementation is used; otherwise registry-lab's pure-Python Keccak is, which
gives the same digests and is much slower.
"""

from __future__ import annotations

from collections.abc import Callable

from registrylab.keccak import keccak_256 as _pure

_impl: Callable[[bytes], bytes]
try:  # pragma: no cover - depends on what is installed
    from Crypto.Hash import keccak as _ck

    def _fast(data: bytes) -> bytes:
        return _ck.new(data=data, digest_bits=256).digest()

    _impl = _fast
    BACKEND = "pycryptodome"
except ImportError:  # pragma: no cover - depends on what is installed
    _impl = _pure
    BACKEND = "pure-python"


def keccak(data: bytes) -> bytes:
    return _impl(bytes(data))


def pure_keccak(data: bytes) -> bytes:
    return _pure(bytes(data))
