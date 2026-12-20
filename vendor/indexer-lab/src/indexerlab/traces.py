"""Native value moved inside transactions, read from call traces.

``eth_getLogs`` cannot see these: a contract that forwards ether emits no log.
Only a node's tracer can, through ``debug_traceBlockByHash`` with geth's
``callTracer`` (geth, reth, erigon, nethermind, anvil) or OpenEthereum-style
``trace_block`` (erigon, reth, nethermind, anvil). Nothing in a block header
commits to a trace, so the indexer checks each trace against the transaction
it belongs to (already verified by its hash) and, when several nodes can
trace, compares their answers.

What counts as a transfer: a ``CALL``, ``CREATE``, ``CREATE2`` or
``SELFDESTRUCT`` frame with a non-zero value whose frame and every enclosing
frame succeeded. ``DELEGATECALL`` and ``CALLCODE`` report a value but move none;
``STATICCALL`` cannot move any. The outermost frame is the transaction itself
and is indexed from the transaction, not from here.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping, Sequence
from dataclasses import asdict, dataclass
from typing import Any

from indexerlab.evm import EncodingError, to_int

MOVES_VALUE = frozenset({"CALL", "CREATE", "CREATE2", "SELFDESTRUCT"})


class TraceError(ValueError):
    """A trace that does not fit the block it claims to describe."""


@dataclass(frozen=True)
class Internal:
    tx_index: int
    path: tuple[int, ...]  # position in the call tree, outermost call's children are (0,), (1,), ...
    kind: str  # call, create, create2, selfdestruct
    sender: str
    recipient: str
    value: int


@dataclass(frozen=True)
class Reward:
    """A block or uncle reward (only OpenEthereum-style traces report these)."""

    recipient: str
    value: int
    reward_type: str


def _lower(value: Any) -> str:
    return str(value or "").lower()


def _check_top(
    tx: Mapping[str, Any], frame_from: str, frame_to: str, value: int, failed: bool, status: int | None, index: int
) -> None:
    if frame_from != _lower(tx.get("from")):
        raise TraceError(f"trace {index}: the outer call is from {frame_from}, the transaction from {tx.get('from')}")
    if tx.get("to") is not None and frame_to != _lower(tx.get("to")):
        raise TraceError(f"trace {index}: the outer call goes to {frame_to}, the transaction to {tx.get('to')}")
    if value != to_int(tx.get("value", "0x0")):
        raise TraceError(f"trace {index}: the outer call moves {value}, the transaction {tx.get('value')}")
    if status is not None and failed != (status == 0):
        raise TraceError(
            f"trace {index}: the trace says {'failed' if failed else 'succeeded'}, the receipt the opposite"
        )


def from_call_tracer(
    results: Sequence[Any],
    txs: Sequence[Mapping[str, Any]],
    statuses: Sequence[int | None],
) -> list[Internal]:
    """Flatten ``debug_traceBlockByHash(hash, {"tracer": "callTracer"})``."""
    if len(results) != len(txs):
        raise TraceError(f"{len(results)} traces for {len(txs)} transactions")
    found: list[Internal] = []
    for index, (item, tx) in enumerate(zip(results, txs)):
        if not isinstance(item, Mapping):
            raise TraceError(f"trace {index} is not an object")
        if "txHash" in item and _lower(item["txHash"]) != _lower(tx.get("hash")):
            raise TraceError(f"trace {index} is for transaction {item['txHash']}, not {tx.get('hash')}")
        if item.get("error") and "result" not in item:
            raise TraceError(f"trace {index}: the node could not trace it: {item['error']}")
        top = item.get("result", item)
        if not isinstance(top, Mapping):
            raise TraceError(f"trace {index} has no call frame")
        try:
            _check_top(
                tx,
                _lower(top.get("from")),
                _lower(top.get("to")),
                to_int(top.get("value", "0x0")),
                bool(top.get("error")),
                statuses[index],
                index,
            )
        except EncodingError as exc:
            raise TraceError(f"trace {index}: {exc}") from None
        if top.get("error"):
            continue  # a failed transaction moves no value inside it

        def walk(frame: Mapping[str, Any], path: tuple[int, ...], index: int = index) -> None:
            for n, child in enumerate(frame.get("calls") or []):
                if not isinstance(child, Mapping):
                    raise TraceError(f"trace {index}: a call frame is not an object")
                if child.get("error"):
                    continue  # reverted, with everything under it
                here = (*path, n)
                kind = str(child.get("type", "")).upper()
                try:
                    value = to_int(child.get("value", "0x0")) if child.get("value") is not None else 0
                except EncodingError as exc:
                    raise TraceError(f"trace {index}: {exc}") from None
                if kind in MOVES_VALUE and value:
                    found.append(
                        Internal(index, here, kind.lower(), _lower(child.get("from")), _lower(child.get("to")), value)
                    )
                walk(child, here, index)

        walk(top, ())
    return found


def from_parity(
    traces: Sequence[Any],
    block_hash: str,
    txs: Sequence[Mapping[str, Any]],
    statuses: Sequence[int | None],
) -> tuple[list[Internal], list[Reward]]:
    """Flatten ``trace_block``."""
    by_tx: dict[int, list[Mapping[str, Any]]] = {}
    rewards: list[Reward] = []
    for trace in traces:
        if not isinstance(trace, Mapping):
            raise TraceError("a trace is not an object")
        if _lower(trace.get("blockHash")) != block_hash.lower():
            raise TraceError(f"a trace is for block {trace.get('blockHash')}, not {block_hash}")
        action = trace.get("action") or {}
        if trace.get("type") == "reward":
            rewards.append(
                Reward(
                    _lower(action.get("author")), to_int(action.get("value", "0x0")), str(action.get("rewardType", ""))
                )
            )
            continue
        position = trace.get("transactionPosition")
        if not isinstance(position, int) or not 0 <= position < len(txs):
            raise TraceError(f"a trace names transaction position {position!r}")
        if _lower(trace.get("transactionHash")) not in ("", _lower(txs[position].get("hash"))):
            raise TraceError(f"trace for position {position} names another transaction")
        by_tx.setdefault(position, []).append(trace)
    if sorted(by_tx) != list(range(len(txs))):
        raise TraceError(f"traces cover {len(by_tx)} of {len(txs)} transactions")
    found: list[Internal] = []
    for index in range(len(txs)):
        failed_paths: list[tuple[int, ...]] = []
        entries = by_tx[index]
        for trace in entries:
            if trace.get("error"):
                failed_paths.append(tuple(trace.get("traceAddress") or ()))
        for trace in entries:
            path = tuple(trace.get("traceAddress") or ())
            kind = str(trace.get("type"))
            action = trace.get("action") or {}
            if not path:
                to = action.get("to") if kind == "call" else (trace.get("result") or {}).get("address")
                _check_top(
                    txs[index],
                    _lower(action.get("from")),
                    _lower(to),
                    to_int(action.get("value", "0x0")),
                    bool(trace.get("error")),
                    statuses[index],
                    index,
                )
                continue
            if any(path[: len(p)] == p for p in failed_paths):
                continue
            if kind == "call":
                call_type = str(action.get("callType", "call")).upper()
                if call_type not in MOVES_VALUE:
                    continue
                value = to_int(action.get("value", "0x0"))
                if value:
                    found.append(
                        Internal(index, path, "call", _lower(action.get("from")), _lower(action.get("to")), value)
                    )
            elif kind == "create":
                value = to_int(action.get("value", "0x0"))
                address = _lower((trace.get("result") or {}).get("address"))
                create_kind = "create2" if str(action.get("creationMethod", "")).lower() == "create2" else "create"
                if value:
                    found.append(Internal(index, path, create_kind, _lower(action.get("from")), address, value))
            elif kind == "suicide":
                value = to_int(action.get("balance", "0x0"))
                if value:
                    found.append(
                        Internal(
                            index,
                            path,
                            "selfdestruct",
                            _lower(action.get("address")),
                            _lower(action.get("refundAddress")),
                            value,
                        )
                    )
    return found, rewards


def failed_transactions(method: str, answer: Sequence[Any]) -> set[int]:
    """Indexes of the transactions whose outer call failed, by the trace."""
    failed: set[int] = set()
    if method == "callTracer":
        for index, item in enumerate(answer):
            top = item.get("result", item) if isinstance(item, Mapping) else None
            if isinstance(top, Mapping) and top.get("error"):
                failed.add(index)
        return failed
    for trace in answer:
        if isinstance(trace, Mapping) and not trace.get("traceAddress") and trace.get("error"):
            position = trace.get("transactionPosition")
            if isinstance(position, int):
                failed.add(position)
    return failed


def digest(internals: Sequence[Internal]) -> str:
    """One string per answer, so answers from several nodes can be compared.

    Paths are left out: the two trace formats number the tree the same way for
    calls but not for every node's handling of precompiles, and what matters
    is who moved what to whom, in order.
    """
    rows = [[i.tx_index, i.kind, i.sender, i.recipient, str(i.value)] for i in internals]
    return hashlib.sha256(json.dumps(rows).encode()).hexdigest()


def as_dicts(internals: Sequence[Internal]) -> list[dict[str, Any]]:
    return [asdict(i) for i in internals]
