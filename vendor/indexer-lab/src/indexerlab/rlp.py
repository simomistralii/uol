"""Recursive Length Prefix encoding, the serialisation Ethereum hashes.

Only what the indexer needs: encode bytes and nested lists, and decode them
back (the tests compare against raw encodings a real node returned).
"""

from __future__ import annotations

from collections.abc import Sequence
from typing import Union

Item = Union[bytes, Sequence["Item"]]  # noqa: UP007 - a recursive alias needs Union


class RlpError(ValueError):
    pass


def _length_prefix(length: int, offset: int) -> bytes:
    if length < 56:
        return bytes([offset + length])
    encoded = length.to_bytes((length.bit_length() + 7) // 8, "big")
    return bytes([offset + 55 + len(encoded)]) + encoded


def encode(item: Item) -> bytes:
    if isinstance(item, (bytes, bytearray)):
        data = bytes(item)
        if len(data) == 1 and data[0] < 0x80:
            return data
        return _length_prefix(len(data), 0x80) + data
    if isinstance(item, (list, tuple)):
        body = b"".join(encode(x) for x in item)
        return _length_prefix(len(body), 0xC0) + body
    raise TypeError(f"cannot RLP-encode {type(item).__name__}")


def int_bytes(value: int) -> bytes:
    """An integer as RLP wants it: big-endian, no leading zeros, zero is empty."""
    if value < 0:
        raise RlpError("RLP integers are unsigned")
    return b"" if value == 0 else value.to_bytes((value.bit_length() + 7) // 8, "big")


def _decode_at(data: bytes, pos: int) -> tuple[Item, int]:
    if pos >= len(data):
        raise RlpError("truncated RLP")
    first = data[pos]
    if first < 0x80:
        return data[pos : pos + 1], pos + 1
    if first < 0xB8:
        end = pos + 1 + first - 0x80
        if end > len(data):
            raise RlpError("truncated RLP string")
        return data[pos + 1 : end], end
    if first < 0xC0:
        size = first - 0xB7
        length = int.from_bytes(data[pos + 1 : pos + 1 + size], "big")
        start = pos + 1 + size
        if start + length > len(data):
            raise RlpError("truncated RLP string")
        return data[start : start + length], start + length
    if first < 0xF8:
        start, length = pos + 1, first - 0xC0
    else:
        size = first - 0xF7
        length = int.from_bytes(data[pos + 1 : pos + 1 + size], "big")
        start = pos + 1 + size
    end = start + length
    if end > len(data):
        raise RlpError("truncated RLP list")
    items: list[Item] = []
    cursor = start
    while cursor < end:
        item, cursor = _decode_at(data, cursor)
        items.append(item)
    if cursor != end:
        raise RlpError("RLP list length does not match its contents")
    return items, end


def decode(data: bytes) -> Item:
    item, end = _decode_at(bytes(data), 0)
    if end != len(data):
        raise RlpError("trailing bytes after RLP item")
    return item
