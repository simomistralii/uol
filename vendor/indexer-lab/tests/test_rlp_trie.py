from __future__ import annotations

import pytest

from indexerlab import rlp, secp256k1
from indexerlab.hashing import keccak, pure_keccak
from indexerlab.trie import EMPTY_ROOT, ordered_root


@pytest.mark.parametrize(
    ("item", "encoded"),
    [  # the examples from the Ethereum RLP specification
        (b"dog", "83646f67"),
        ([b"cat", b"dog"], "c88363617483646f67"),
        (b"", "80"),
        ([], "c0"),
        (rlp.int_bytes(0), "80"),
        (b"\x0f", "0f"),
        (rlp.int_bytes(1024), "820400"),
        ([[], [[]], [[], [[]]]], "c7c0c1c0c3c0c1c0"),
        (
            b"Lorem ipsum dolor sit amet, consectetur adipisicing elit",
            "b8384c6f72656d20697073756d20646f6c6f722073697420616d65742c20636f6e7365637465747572206164697069736963696e6720656c6974",
        ),
    ],
)
def test_rlp_spec_examples(item: rlp.Item, encoded: str) -> None:
    assert rlp.encode(item).hex() == encoded
    assert rlp.decode(bytes.fromhex(encoded)) == (item if not isinstance(item, list) else rlp.decode(rlp.encode(item)))


@pytest.mark.parametrize("bad", ["", "83646f", "c883636174", "8364", "f9", "c3010203ff"])
def test_rlp_rejects_truncated_or_trailing(bad: str) -> None:
    with pytest.raises(rlp.RlpError):
        rlp.decode(bytes.fromhex(bad))


def test_rlp_refuses_negative_and_unknown() -> None:
    with pytest.raises(rlp.RlpError):
        rlp.int_bytes(-1)
    with pytest.raises(TypeError):
        rlp.encode(3)  # type: ignore[arg-type]


def test_keccak_known_digests() -> None:
    assert keccak(b"").hex() == "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
    assert keccak(b"abc") == pure_keccak(b"abc")


def test_empty_trie_root() -> None:
    assert EMPTY_ROOT.hex() == "56e81f171bcc55a6ff8345e692c0f86e5b48e01b996cadc001622fb5e363b421"
    assert ordered_root([]) == EMPTY_ROOT


def test_trie_root_changes_with_any_item_and_order() -> None:
    values = [bytes([i]) * (i + 1) for i in range(140)]  # past 128 so keys need two bytes
    root = ordered_root(values)
    assert ordered_root(list(values)) == root
    assert ordered_root(values[:-1]) != root
    swapped = values[:]
    swapped[3], swapped[4] = swapped[4], swapped[3]
    assert ordered_root(swapped) != root


def test_secp256k1_sign_and_recover() -> None:
    digest = keccak(b"indexer-lab")
    secret = 0xC0FFEE
    recid, r, s = secp256k1.sign(digest, secret, 12345)
    assert s <= secp256k1.N // 2
    assert secp256k1.recover(digest, recid, r, s) == secp256k1.public_key(secret)
    assert secp256k1.recover(digest, recid ^ 1, r, s) != secp256k1.public_key(secret)
    for bad in ((2, r, s), (recid, 0, s), (recid, r, secp256k1.N)):
        with pytest.raises(secp256k1.SignatureError):
            secp256k1.recover(digest, *bad)
