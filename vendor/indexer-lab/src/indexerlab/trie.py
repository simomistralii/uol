"""The root of an ordered Merkle Patricia trie, as block headers commit to.

``transactionsRoot``, ``receiptsRoot`` and ``withdrawalsRoot`` are each the
root of a trie whose keys are ``rlp(index)`` and whose values are the encoded
items. Recomputing the root from what a node returned, and comparing it with
the header, proves the node returned exactly the committed items.
"""

from __future__ import annotations

from collections.abc import Sequence

from indexerlab import rlp
from indexerlab.hashing import keccak

EMPTY_ROOT = keccak(rlp.encode(b""))


def _nibbles(key: bytes) -> list[int]:
    out: list[int] = []
    for byte in key:
        out.extend((byte >> 4, byte & 0x0F))
    return out


def _hex_prefix(nibbles: Sequence[int], leaf: bool) -> bytes:
    flag = 2 if leaf else 0
    if len(nibbles) % 2:
        packed = [(flag + 1) << 4 | nibbles[0]]
        rest = nibbles[1:]
    else:
        packed = [flag << 4]
        rest = nibbles
    for i in range(0, len(rest), 2):
        packed.append(rest[i] << 4 | rest[i + 1])
    return bytes(packed)


def _reference(node: rlp.Item) -> rlp.Item:
    """A child as its parent stores it: inline if under 32 bytes, else its hash."""
    encoded = rlp.encode(node)
    return node if len(encoded) < 32 else keccak(encoded)


def _build(pairs: Sequence[tuple[list[int], bytes]], depth: int) -> rlp.Item:
    if len(pairs) == 1:
        key, value = pairs[0]
        return [_hex_prefix(key[depth:], True), value]
    # Longest common prefix beyond depth -> extension node.
    first = pairs[0][0]
    shared = 0
    while True:
        index = depth + shared
        if index >= len(first) or any(index >= len(k) or k[index] != first[index] for k, _ in pairs):
            break
        shared += 1
    if shared:
        child = _build(pairs, depth + shared)
        return [_hex_prefix(first[depth : depth + shared], False), _reference(child)]
    branch: list[rlp.Item] = [b""] * 17
    for nibble in range(16):
        group = [(k, v) for k, v in pairs if len(k) > depth and k[depth] == nibble]
        if group:
            branch[nibble] = _reference(_build(group, depth + 1))
    for key, value in pairs:
        if len(key) == depth:
            branch[16] = value
    return branch


def ordered_root(values: Sequence[bytes]) -> bytes:
    """Root of the trie mapping ``rlp(i)`` to ``values[i]``."""
    if not values:
        return EMPTY_ROOT
    pairs = sorted((_nibbles(rlp.encode(rlp.int_bytes(i))), v) for i, v in enumerate(values))
    return keccak(rlp.encode(_build(pairs, 0)))
