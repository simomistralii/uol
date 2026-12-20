"""Solana blocks: parse transactions, check signatures, read balance changes.

``getBlock`` with ``encoding: "base64"`` returns each transaction as the bytes
its signers signed. Each signature is checked here against those bytes and the
signer's key, so a node cannot change who signed or what was signed. What a
transaction *did* (the ``meta``: fee, error, balances before and after) is
the node's report: nothing in the block can be checked against it locally.
With two or more nodes, ``content_quorum`` compares it across nodes; without,
it is taken as told, and the index records that.

History is kept as balance changes, the way Solana explorers show it: lamports
per account (the fee apart), SPL token amounts per token account and its
owner, and rewards.
"""

from __future__ import annotations

import base64
import hashlib
import json
from collections.abc import Mapping, Sequence
from dataclasses import asdict, dataclass, field
from typing import Any

from registrylab.encoding import b58decode, b58encode

from indexerlab import ed25519
from indexerlab.evm import Report


class ParseError(ValueError):
    pass


@dataclass(frozen=True)
class Message:
    version: str  # "legacy" or "0"
    required_signatures: int
    keys: tuple[str, ...]  # the static account keys, base58
    recent_blockhash: str
    lookups: int  # address-table lookups (v0); their addresses come from meta
    looked_up: tuple[int, int] = (0, 0)  # how many writable and read-only addresses the lookups load


@dataclass(frozen=True)
class Transaction:
    signatures: tuple[bytes, ...]
    message_bytes: bytes
    message: Message

    @property
    def signature(self) -> str:
        return b58encode(self.signatures[0])


class _Reader:
    def __init__(self, data: bytes) -> None:
        self.data, self.pos = data, 0

    def take(self, n: int) -> bytes:
        if self.pos + n > len(self.data):
            raise ParseError("ran out of bytes")
        out = self.data[self.pos : self.pos + n]
        self.pos += n
        return out

    def byte(self) -> int:
        return self.take(1)[0]

    def compact(self) -> int:
        value = shift = 0
        for _ in range(3):
            b = self.byte()
            value |= (b & 0x7F) << shift
            if not b & 0x80:
                return value
            shift += 7
        raise ParseError("compact-u16 longer than three bytes")


def parse_transaction(raw: bytes) -> Transaction:
    r = _Reader(raw)
    signatures = tuple(r.take(64) for _ in range(r.compact()))
    message_start = r.pos
    first = r.data[r.pos] if r.pos < len(raw) else None
    if first is None:
        raise ParseError("no message")
    version = "legacy"
    if first & 0x80:
        if first & 0x7F != 0:
            raise ParseError(f"message version {first & 0x7F} is not one this indexer reads")
        version = "0"
        r.byte()
    required, _, _ = r.byte(), r.byte(), r.byte()
    keys = tuple(b58encode(r.take(32)) for _ in range(r.compact()))
    blockhash = b58encode(r.take(32))
    for _ in range(r.compact()):
        r.byte()
        r.take(r.compact())
        r.take(r.compact())
    lookups = writable = readonly = 0
    if version == "0":
        lookups = r.compact()
        for _ in range(lookups):
            r.take(32)
            n = r.compact()
            writable += len(r.take(n))
            n = r.compact()
            readonly += len(r.take(n))
    if r.pos != len(raw):
        raise ParseError("bytes left over after the message")
    if not signatures or len(signatures) != required or required > len(keys):
        raise ParseError(f"{len(signatures)} signatures for {required} required signers")
    return Transaction(
        signatures, raw[message_start:], Message(version, required, keys, blockhash, lookups, (writable, readonly))
    )


def signatures_ok(tx: Transaction) -> bool:
    return all(
        ed25519.verify(b58decode(key), tx.message_bytes, sig)
        for key, sig in zip(tx.message.keys[: tx.message.required_signatures], tx.signatures)
    )


@dataclass(frozen=True)
class Change:
    tx_index: int | None  # None for a block reward
    signature: str | None
    kind: str  # sol, fee, spl, reward
    wallet: str  # the account for SOL; the token account's owner for SPL
    account: str
    mint: str | None
    delta: int


@dataclass(frozen=True)
class TxRow:
    signature: str
    tx_index: int
    signer: str
    fee: int
    failed: bool
    version: str


@dataclass
class SolBlock:
    report: Report
    slot: int
    blockhash: str
    previous: str
    parent_slot: int
    time: int
    txs: list[TxRow] = field(default_factory=list)
    changes: list[Change] = field(default_factory=list)

    def digest(self) -> str:
        """What the node said the block did, as one string, to compare across nodes."""
        rows = [[asdict(t) for t in self.txs], [asdict(c) for c in self.changes]]
        return hashlib.sha256(json.dumps(rows, sort_keys=True).encode()).hexdigest()


def _amount(entry: Mapping[str, Any]) -> int:
    return int(str((entry.get("uiTokenAmount") or {}).get("amount", "0")))


def read_block(block: Mapping[str, Any], slot: int, *, check_signatures: bool = True) -> SolBlock:
    blockhash = str(block.get("blockhash", ""))
    report = Report(slot, blockhash)
    out = SolBlock(
        report,
        slot,
        blockhash,
        str(block.get("previousBlockhash", "")),
        int(block.get("parentSlot", -1)),
        int(block.get("blockTime") or 0),
    )
    conserved = True
    for index, item in enumerate(block.get("transactions") or []):
        label = f"transaction {index}"
        encoded = item.get("transaction")
        if not (isinstance(encoded, list) and len(encoded) == 2 and encoded[1] == "base64"):
            raise ParseError("getBlock must be asked with encoding base64")
        try:
            tx = parse_transaction(base64.b64decode(encoded[0], validate=True))
        except (ParseError, ValueError) as exc:
            report.problems.append(f"{label} does not parse: {exc}")
            return out
        if check_signatures and not signatures_ok(tx):
            report.problems.append(f"{label}: a signature does not match its signer and message")
            return out
        meta = item.get("meta") or {}
        loaded = meta.get("loadedAddresses") or {}
        keys = list(tx.message.keys) + list(loaded.get("writable") or []) + list(loaded.get("readonly") or [])
        counts = (len(loaded.get("writable") or []), len(loaded.get("readonly") or []))
        if counts != tx.message.looked_up:
            report.problems.append(
                f"{label}: {counts[0]}+{counts[1]} loaded addresses where its lookups load "
                f"{tx.message.looked_up[0]}+{tx.message.looked_up[1]}"
            )
            return out
        pre, post = meta.get("preBalances") or [], meta.get("postBalances") or []
        if len(pre) != len(keys) or len(post) != len(keys):
            report.problems.append(f"{label}: {len(pre)}/{len(post)} balances for {len(keys)} accounts")
            return out
        fee = int(meta.get("fee") or 0)
        signature = tx.signature
        out.txs.append(TxRow(signature, index, keys[0], fee, meta.get("err") is not None, tx.message.version))
        if sum(post) - sum(pre) != -fee:
            conserved = False
        for i, (before, after) in enumerate(zip(pre, post)):
            delta = int(after) - int(before)
            if i == 0 and fee:
                out.changes.append(Change(index, signature, "fee", keys[0], keys[0], None, -fee))
                delta += fee
            if delta:
                out.changes.append(Change(index, signature, "sol", keys[i], keys[i], None, delta))
        tokens: dict[int, dict[str, Any]] = {}
        for side, entries in (
            ("pre", meta.get("preTokenBalances") or []),
            ("post", meta.get("postTokenBalances") or []),
        ):
            for entry in entries:
                position = int(entry["accountIndex"])
                if not 0 <= position < len(keys):
                    report.problems.append(f"{label}: a token balance names account {position}")
                    return out
                slot_entry = tokens.setdefault(position, {"mint": entry.get("mint"), "owner": entry.get("owner")})
                slot_entry[side] = _amount(entry)
                slot_entry["owner"] = slot_entry.get("owner") or entry.get("owner")
        for position in sorted(tokens):
            entry = tokens[position]
            delta = entry.get("post", 0) - entry.get("pre", 0)
            if delta:
                account = keys[position]
                out.changes.append(
                    Change(
                        index,
                        signature,
                        "spl",
                        str(entry.get("owner") or account),
                        account,
                        str(entry.get("mint")),
                        delta,
                    )
                )
    for reward in block.get("rewards") or []:
        lamports = int(reward.get("lamports") or 0)
        if lamports:
            out.changes.append(
                Change(None, None, "reward", str(reward["pubkey"]), str(reward["pubkey"]), None, lamports)
            )
    if check_signatures:
        report.checked.append("signatures")
    if not conserved:
        report.unchecked.append("lamports moved in some transaction do not add up to minus its fee")
    report.unchecked.append("transaction results (meta) are the node's report; no hash commits to them")
    return out


def encode_message(
    version: str,
    required: int,
    readonly_signed: int,
    readonly_unsigned: int,
    keys: Sequence[bytes],
    blockhash: bytes,
    instructions: Sequence[tuple[int, Sequence[int], bytes]],
    lookups: Sequence[tuple[bytes, Sequence[int], Sequence[int]]] = (),
) -> bytes:
    """Serialise a message (used to build test fixtures)."""

    def compact(n: int) -> bytes:
        out = bytearray()
        while True:
            b = n & 0x7F
            n >>= 7
            if n:
                out.append(b | 0x80)
            else:
                out.append(b)
                return bytes(out)

    body = bytearray(b"\x80" if version == "0" else b"")
    body += bytes([required, readonly_signed, readonly_unsigned]) + compact(len(keys)) + b"".join(keys) + blockhash
    body += compact(len(instructions))
    for program, accounts, data in instructions:
        body += bytes([program]) + compact(len(accounts)) + bytes(accounts) + compact(len(data)) + data
    if version == "0":
        body += compact(len(lookups))
        for table, writable, readonly in lookups:
            body += table + compact(len(writable)) + bytes(writable) + compact(len(readonly)) + bytes(readonly)
    return bytes(body)


def encode_transaction(signatures: Sequence[bytes], message: bytes) -> bytes:
    if len(signatures) > 127:
        raise ValueError("too many signatures for a one-byte length")
    return bytes([len(signatures)]) + b"".join(signatures) + message
