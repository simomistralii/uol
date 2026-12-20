"""The encodings the checks rely on, against published test vectors."""

from __future__ import annotations

import pytest

from registrylab.encoding import (
    b58decode,
    b58encode,
    bitcoin_header_hash,
    eip55,
    is_eip55,
    is_hash32_hex,
    is_solana_hash,
    selector,
    topic,
)
from registrylab.keccak import keccak_256

# The EIP-55 document's own examples.
EIP55_VECTORS = [
    "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed",
    "0xfB6916095ca1df60bB79Ce92cE3Ea74c37c5d359",
    "0xdbF03B407c01E7cD3CBea99509d93f8DDDC8C6FB",
    "0xD1220A0cf47c7B9Be7A2E6BA89F429762e7b9aDb",
    "0x52908400098527886E0F7030069857D2E4169EE7",
    "0x8617E340B3D01FA5F11F306F4090FD50E238070D",
    "0xde709f2102306220921060314715629080e2fb77",
    "0x27b1fdb04752bbc536007a920d24acb045561c26",
]


def test_keccak_empty_and_abc() -> None:
    assert keccak_256(b"").hex() == "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
    assert keccak_256(b"abc").hex() == "4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45"
    long = b"a" * 200  # crosses the 136-byte rate
    assert keccak_256(long) != keccak_256(long[:-1])


@pytest.mark.parametrize("address", EIP55_VECTORS)
def test_eip55_vectors(address: str) -> None:
    assert eip55(address.lower()) == address
    assert eip55(address.upper().replace("0X", "0x")) == address


def test_is_eip55_refuses_unchecksummed_and_wrong_case() -> None:
    assert is_eip55("0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed")
    assert not is_eip55("0x5aaeb6053f3e94c9b9a09f33669435e7ef1beaed")
    assert not is_eip55("0x5AAeb6053F3E94C9b9A09f33669435E7Ef1BeAed")
    assert not is_eip55("0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAe")
    assert not is_eip55("5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed")
    with pytest.raises(ValueError):
        eip55("0xzz")


def test_base58_round_trip_and_leading_zeros() -> None:
    for data in (b"", b"\x00", b"\x00\x00\x01", bytes(range(32)), b"\xff" * 32):
        assert b58decode(b58encode(data)) == data
    assert b58encode(b"\x00\x00\x01") == "112"
    with pytest.raises(ValueError, match="'0' is not a Base58"):
        b58decode("10")


def test_solana_hash_shape() -> None:
    assert is_solana_hash("11111111111111111111111111111111")  # the system program: 32 zero bytes
    assert is_solana_hash("EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v")
    assert not is_solana_hash("1111111111111111111111111111111")
    assert not is_solana_hash("0" * 44)
    assert not is_solana_hash("")


def test_hash32_hex() -> None:
    assert is_hash32_hex("0x" + "ab" * 32)
    assert not is_hash32_hex("0x" + "AB" * 32)
    assert not is_hash32_hex("ab" * 32)


def test_header_hash_of_bitcoin_block_1() -> None:
    """Block 1 is not in the registry, so this checks the function on a block it never saw."""
    assert (
        bitcoin_header_hash(
            version=1,
            prev_hash="000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f",
            merkle_root="0e3e2357e806b6cdb1f70b54c3a3a17b6714ee1f0e68bebb44a74b1efd512098",
            time=1231469665,
            bits=0x1D00FFFF,
            nonce=2573394689,
        )
        == "00000000839a8e6886ab5951d76f411475428afc90947ee320161bbf18eb6048"
    )


def test_selector_and_topic() -> None:
    assert selector("transfer(address,uint256)") == "0xa9059cbb"
    assert selector("balanceOf(address)") == "0x70a08231"
    assert topic("Approval(address,address,uint256)") == (
        "0x8c5be1e5ebec7d5bd14f71427d1e84f3dd0314c0f7b2291e5b200ac8c7c3b925"
    )
