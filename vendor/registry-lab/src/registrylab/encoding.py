"""The few encodings the registry needs to check its own data.

Everything here exists so that a fact in the registry can be re-derived instead
of trusted: an EIP-55 checksum catches a mistyped EVM address, a Base58 decode
catches a Solana mint of the wrong length, and the double SHA-256 of a Bitcoin
genesis header has to land on the genesis hash the registry records.
"""

from __future__ import annotations

import hashlib
import re

from registrylab.keccak import keccak_256

BASE58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
_BASE58_INDEX = {char: index for index, char in enumerate(BASE58_ALPHABET)}

_HEX40 = re.compile(r"0x[0-9a-fA-F]{40}")
_HEX64 = re.compile(r"0x[0-9a-f]{64}")


def b58decode(text: str) -> bytes:
    """Decode Base58 (Bitcoin alphabet). Raises ValueError on any other character."""
    number = 0
    for char in text:
        try:
            number = number * 58 + _BASE58_INDEX[char]
        except KeyError:
            raise ValueError(f"{char!r} is not a Base58 character") from None
    body = number.to_bytes((number.bit_length() + 7) // 8, "big") if number else b""
    leading = len(text) - len(text.lstrip("1"))
    return b"\x00" * leading + body


def b58encode(data: bytes) -> str:
    number = int.from_bytes(data, "big")
    out = []
    while number:
        number, digit = divmod(number, 58)
        out.append(BASE58_ALPHABET[digit])
    leading = len(data) - len(data.lstrip(b"\x00"))
    return "1" * leading + "".join(reversed(out))


def is_solana_hash(text: str) -> bool:
    """True when *text* is Base58 for exactly 32 bytes (a Solana hash, key or mint)."""
    try:
        return len(b58decode(text)) == 32 and b58encode(b58decode(text)) == text
    except ValueError:
        return False


def eip55(address: str) -> str:
    """Return *address* with its EIP-55 mixed-case checksum."""
    if not _HEX40.fullmatch(address):
        raise ValueError(f"not a 20-byte hex address: {address!r}")
    lower = address[2:].lower()
    digest = keccak_256(lower.encode("ascii")).hex()
    return "0x" + "".join(
        char.upper() if char.isalpha() and int(digest[i], 16) >= 8 else char for i, char in enumerate(lower)
    )


def is_eip55(address: str) -> bool:
    """True only for a correctly checksummed mixed-case address.

    All-lowercase and all-uppercase addresses carry no checksum. The registry
    stores the checksummed form, so a typo in one character is caught here.
    """
    try:
        return eip55(address) == address
    except ValueError:
        return False


def is_hash32_hex(text: str) -> bool:
    """A 0x-prefixed, lowercase, 32-byte hex string (an EVM block hash)."""
    return bool(_HEX64.fullmatch(text))


def sha256d(data: bytes) -> bytes:
    return hashlib.sha256(hashlib.sha256(data).digest()).digest()


def bitcoin_header_hash(*, version: int, prev_hash: str, merkle_root: str, time: int, bits: int, nonce: int) -> str:
    """The block hash of an 80-byte Bitcoin-family header, in the usual display order.

    Hashes are shown byte-reversed (the RPC and every explorer do), so both the
    inputs and the output here are in display order, as chainparams.cpp writes
    them.
    """
    header = (
        version.to_bytes(4, "little", signed=True)
        + bytes.fromhex(prev_hash)[::-1]
        + bytes.fromhex(merkle_root)[::-1]
        + time.to_bytes(4, "little")
        + bits.to_bytes(4, "little")
        + nonce.to_bytes(4, "little")
    )
    return sha256d(header)[::-1].hex()


def selector(signature: str) -> str:
    """First four bytes of keccak256 of a canonical signature, as 0x-hex."""
    return "0x" + keccak_256(signature.encode("ascii")).hex()[:8]


def topic(signature: str) -> str:
    """keccak256 of an event signature: the log's topic 0."""
    return "0x" + keccak_256(signature.encode("ascii")).hex()
