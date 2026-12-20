"""Token transfers decoded from receipt logs.

The event signatures come from registry-lab's ERC-20, ERC-721 and ERC-1155
ABIs, so the topics here are computed, not pasted. ERC-20 and ERC-721 share one
``Transfer`` signature; they differ in how many arguments are indexed, so the
number of topics decides which one a log is. A log that matches a signature
but not its shape (a non-standard token) is counted and skipped, never guessed.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from registrylab import load
from registrylab.encoding import topic

from indexerlab.evm import EncodingError, hexstr, to_bytes


def _signature(entry: Mapping[str, Any]) -> str:
    return f"{entry['name']}({','.join(i['type'] for i in entry['inputs'])})"


def _event_topics() -> dict[str, str]:
    registry = load()
    found: dict[str, str] = {}
    for abi_name, event in (("erc20", "Transfer"), ("erc1155", "TransferSingle"), ("erc1155", "TransferBatch")):
        for entry in registry.abi(abi_name):
            if entry.get("type") == "event" and entry.get("name") == event:
                found[event] = topic(_signature(entry))
    return found


_TOPICS = _event_topics()
TRANSFER = _TOPICS["Transfer"]
TRANSFER_SINGLE = _TOPICS["TransferSingle"]
TRANSFER_BATCH = _TOPICS["TransferBatch"]
TOKEN_TOPICS = frozenset(_TOPICS.values())


@dataclass(frozen=True)
class TokenTransfer:
    standard: str  # erc20, erc721, erc1155
    token: str
    sender: str
    recipient: str
    value: int  # amount; 1 for an ERC-721 token
    token_id: int | None
    log_index: int  # position of the log in the block
    batch_index: int = 0  # position inside an ERC-1155 batch


class Malformed(ValueError):
    pass


def _address(word: bytes) -> str:
    if len(word) != 32 or any(word[:12]):
        raise Malformed("an address argument is not a left-padded 20-byte word")
    return hexstr(word[12:])


def _word(data: bytes, index: int) -> int:
    chunk = data[index * 32 : index * 32 + 32]
    if len(chunk) != 32:
        raise Malformed("data is shorter than its arguments")
    return int.from_bytes(chunk, "big")


def _uint_array(data: bytes, offset: int) -> list[int]:
    if offset % 32 or offset + 32 > len(data):
        raise Malformed("array offset out of range")
    length = int.from_bytes(data[offset : offset + 32], "big")
    start = offset + 32
    if length > (len(data) - start) // 32:
        raise Malformed("array runs past the data")
    return [int.from_bytes(data[start + 32 * i : start + 32 * i + 32], "big") for i in range(length)]


def decode_log(log: Mapping[str, Any], log_index: int) -> list[TokenTransfer]:
    """Token transfers in one log; ``[]`` if it is not one. Raises :class:`Malformed`."""
    topics = [str(t).lower() for t in log.get("topics") or []]
    if not topics or topics[0] not in TOKEN_TOPICS:
        return []
    try:
        data = to_bytes(log.get("data", "0x"))
        words = [to_bytes(t) for t in topics]
    except EncodingError as exc:
        raise Malformed(str(exc)) from None
    token = str(log.get("address", "")).lower()
    if topics[0] == TRANSFER:
        if len(topics) == 3 and len(data) == 32:
            return [
                TokenTransfer("erc20", token, _address(words[1]), _address(words[2]), _word(data, 0), None, log_index)
            ]
        if len(topics) == 4 and not data:
            token_id = int.from_bytes(words[3], "big")
            return [TokenTransfer("erc721", token, _address(words[1]), _address(words[2]), 1, token_id, log_index)]
        raise Malformed(
            f"Transfer with {len(topics)} topics and {len(data)} data bytes fits neither ERC-20 nor ERC-721"
        )
    if len(topics) != 4:
        raise Malformed("ERC-1155 events have exactly four topics")
    sender, recipient = _address(words[2]), _address(words[3])
    if topics[0] == TRANSFER_SINGLE:
        if len(data) != 64:
            raise Malformed("TransferSingle data is not two words")
        return [TokenTransfer("erc1155", token, sender, recipient, _word(data, 1), _word(data, 0), log_index)]
    ids = _uint_array(data, _word(data, 0))
    values = _uint_array(data, _word(data, 1))
    if len(ids) != len(values):
        raise Malformed("TransferBatch has different numbers of ids and values")
    return [
        TokenTransfer("erc1155", token, sender, recipient, v, i, log_index, n)
        for n, (i, v) in enumerate(zip(ids, values))
    ]


def decode_receipts(receipts: Sequence[Mapping[str, Any]]) -> tuple[list[list[TokenTransfer]], int]:
    """Per transaction, its token transfers; and how many logs were malformed."""
    out: list[list[TokenTransfer]] = []
    malformed = 0
    position = 0
    for receipt in receipts:
        found: list[TokenTransfer] = []
        for log in receipt.get("logs") or []:
            try:
                found.extend(decode_log(log, position))
            except Malformed:
                malformed += 1
            position += 1
        out.append(found)
    return out, malformed
