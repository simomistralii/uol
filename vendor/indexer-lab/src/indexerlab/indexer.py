"""Sync: read blocks from your own nodes, check them, and write the index.

One step of :meth:`Indexer.sync`:

1. ask rpc-mesh for the head, and stop ``confirmations`` blocks short of it;
2. fetch the next blocks with their full transactions, in one batch;
3. check each block against its own hash (:func:`indexerlab.evm.verify_block`)
   and that each links to the one before it, and to the stored tip;
4. fetch the receipts and check them against ``receiptsRoot``;
5. fetch call traces, check each against its transaction (and, with
   ``trace_quorum``, against other nodes' traces);
6. with two or more nodes, ask every node for the hash of the last block of
   the batch: if a majority agrees with ours, every block linked below it is
   anchored;
7. write the batch in one transaction.

A node whose answer fails a check is quarantined in the mesh (rpc-mesh's own
health state) and the batch is fetched again from another node. If the next
block does not link to the stored tip, the indexer walks back to the last
block the nodes still agree on, deletes everything above it, records the
reorg, and carries on.
"""

from __future__ import annotations

import logging
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

from rpcmesh import Mesh
from rpcmesh.errors import MeshError, RpcError, TransportError
from rpcmesh.transport import unpack

from indexerlab import evm, tokens, traces
from indexerlab.store import BlockData, BlockRow, Store, TransferRow, TxRow

log = logging.getLogger("indexerlab")

VERIFY_MODES = ("full", "best", "off")
INTERNAL_MODES = ("auto", "require", "off")
ANCHOR_MODES = ("auto", "off")
METHOD_NOT_FOUND = -32601
GWEI = 10**9


class SyncError(RuntimeError):
    """Sync cannot go on without someone looking at it."""


class ReorgTooDeep(SyncError):
    pass


@dataclass
class Settings:
    start_block: int = 0
    confirmations: int = 0
    batch_size: int = 10
    verify: str = "full"
    senders: bool = True
    anchor: str = "auto"
    internal: str = "auto"
    trace_quorum: bool = False
    content_quorum: bool = False
    max_reorg_depth: int = 64

    def __post_init__(self) -> None:
        if self.verify not in VERIFY_MODES:
            raise ValueError(f"verify must be one of {', '.join(VERIFY_MODES)}")
        if self.internal not in INTERNAL_MODES:
            raise ValueError(f"internal must be one of {', '.join(INTERNAL_MODES)}")
        if self.anchor not in ANCHOR_MODES:
            raise ValueError(f"anchor must be one of {', '.join(ANCHOR_MODES)}")
        for name in ("start_block", "confirmations"):
            if getattr(self, name) < 0:
                raise ValueError(f"{name} must be 0 or more")
        if not 1 <= self.batch_size <= 500:
            raise ValueError("batch_size must be between 1 and 500")
        if self.max_reorg_depth < 1:
            raise ValueError("max_reorg_depth must be at least 1")


@dataclass
class SyncReport:
    start: int | None = None
    end: int | None = None
    blocks: int = 0
    reorgs: list[dict[str, Any]] = field(default_factory=list)
    rejected: list[dict[str, str]] = field(default_factory=list)
    stopped: str = ""

    def as_dict(self) -> dict[str, Any]:
        return {
            "from": self.start,
            "to": self.end,
            "blocks": self.blocks,
            "reorgs": self.reorgs,
            "rejected": self.rejected,
            "stopped": self.stopped,
        }


class _Retry(Exception):
    """This batch is no good; fetch it again (from another node)."""


@dataclass
class _Fetched:
    block: Mapping[str, Any]
    report: evm.Report
    receipts: list[Mapping[str, Any]] | None = None
    internals: list[traces.Internal] = field(default_factory=list)
    rewards: list[traces.Reward] = field(default_factory=list)
    trace_kind: str = "off"
    trace_agreement: int = 0
    trace_failed: set[int] = field(default_factory=set)
    source: str = ""

    @property
    def parent(self) -> str:
        return str(self.block.get("parentHash", "")).lower()


def _number(block: Mapping[str, Any]) -> int:
    return evm.to_int(block["number"])


class Indexer:
    """Sync one chain into one index. ``Indexer(mesh, store)`` picks the class for the chain's family."""

    #: Whether block numbers may skip (Solana slots can be skipped; blocks cannot).
    gaps = False

    def __new__(cls, mesh: Mesh, *args: Any, **kwargs: Any) -> Indexer:
        if cls is Indexer:
            from indexerlab.families import SolanaIndexer, UtxoIndexer

            family = mesh.chain.family
            chosen: type[Indexer] = {"evm": EvmIndexer, "bitcoin": UtxoIndexer, "solana": SolanaIndexer}.get(
                family, EvmIndexer
            )
            return super().__new__(chosen)
        return super().__new__(cls)

    def __init__(
        self,
        mesh: Mesh,
        store: Store,
        settings: Settings | None = None,
        *,
        on_batch: Callable[[int, int], None] | None = None,
    ) -> None:
        if mesh.chain.family not in ("evm", "bitcoin", "solana"):
            raise ValueError(f"indexer-lab does not index {mesh.chain.family} chains")
        self.mesh = mesh
        self.store = store
        self.settings = settings or Settings()
        self.on_batch = on_batch
        identity = {"chain": mesh.chain.key, "family": mesh.chain.family}
        if mesh.chain.chain_id is not None:
            identity["chain_id"] = str(mesh.chain.chain_id)
        store.bind_chain(identity)
        with store.db:
            if store.get_meta("start_block") is None:
                store.set_meta("start_block", str(self.settings.start_block))
        self._setup()

    def _setup(self) -> None:
        """Read what earlier syncs learned about the nodes."""

    # -- what each family provides ------------------------------------------------------
    def head(self) -> int:
        raise NotImplementedError

    def _fetch(self, start: int, end: int) -> tuple[list[Any], str]:
        """Fetched and checked blocks from ``start`` (in order, linked), and who served them."""
        raise NotImplementedError

    def _enrich(self, items: list[Any]) -> None:
        """Whatever else a block needs before it can be stored (receipts, traces)."""

    def _canonical(self, number: int) -> tuple[str | None, int, list[str]]:
        """The hash most nodes give for ``number``, how many gave it, and who disagreed."""
        raise NotImplementedError

    def _rows(self, item: Any) -> BlockData:
        raise NotImplementedError

    def _majority(self, number: int, groups: dict[str, list[str]]) -> tuple[str | None, int, list[str]]:
        valid = {k: v for k, v in groups.items() if k != "invalid"}
        if not valid:
            return None, 0, groups.get("invalid", [])
        best = max(valid, key=lambda k: len(valid[k]))
        voters = sum(len(v) for v in valid.values())
        tied = sum(len(v) == len(valid[best]) for v in valid.values()) > 1
        if tied or len(valid[best]) * 2 <= voters:
            raise SyncError(f"nodes disagree on block {number}: {sorted(valid.items())}")
        others = [label for k, v in groups.items() if k != best for label in v]
        return best, len(valid[best]), others

    # -- talking to nodes ---------------------------------------------------------------
    def _quarantine(self, label: str | None, reason: str, report: SyncReport) -> None:
        report.rejected.append({"node": label or "?", "reason": reason})
        log.warning("rejecting %s: %s", label, reason)
        for node in self.mesh.nodes:
            if node.label == label:
                node.quarantine = reason
        if label is None:
            raise SyncError(reason)

    def _remember(self, key: str, value: str) -> None:
        setattr(self, "_" + key, value)
        if self.store.get_meta(key) != value:
            with self.store.db:
                self.store.set_meta(key, value)

    def _ask_each(self, method: str, params: Sequence[Any]) -> list[tuple[str, Any]]:
        """Ask every healthy node the same thing, one at a time; skip those that fail."""
        order, _ = self.mesh.plan()
        answers: list[tuple[str, Any]] = []
        for node in order:
            payload = {"jsonrpc": "2.0", "id": 1, "method": method, "params": list(params)}
            try:
                answers.append((node.label, unpack(self.mesh.transports[node.index].post(payload), method)))
            except (RpcError, TransportError):
                continue
        return answers

    # -- the loop -------------------------------------------------------------------------
    def _handle_reorg(self, tip: tuple[int, str], source: str, report: SyncReport) -> None:
        number, stored = tip
        canonical, agree, _ = self._canonical(number)
        if canonical is None:
            raise _Retry(None, f"no node returned block {number}")
        if canonical == stored:
            raise _Retry(source, f"served block {number + 1} on a branch the other nodes do not have")
        below = self.store.numbers_below(number, self.settings.max_reorg_depth)
        for h in below:
            canonical, agree, _ = self._canonical(h)
            if canonical is not None and canonical == self.store.block_hash(h):
                removed = self.store.rollback_to(h)
                entry = {"ancestor": h, "removed": [h + 1, number], "depth": len(removed), "agreed_by": agree}
                report.reorgs.append(entry)
                log.warning("reorg: rolled back blocks %d..%d", h + 1, number)
                return
        floor = below[-1] if below else number
        raise ReorgTooDeep(
            f"no stored block from {floor} to {number} is still on the nodes' chain "
            f"(max_reorg_depth={self.settings.max_reorg_depth}); nothing was deleted"
        )

    def _step(self, target: int, report: SyncReport) -> int:
        tip = self.store.tip()
        start = self.settings.start_block if tip is None else tip[0] + 1
        if start > target:
            return 0
        end = min(target, start + self.settings.batch_size - 1)
        self._target = target
        items, source = self._fetch(start, end)
        if not items:
            return 0
        if tip is not None and items[0].parent != tip[1]:
            self._handle_reorg(tip, source, report)
            return 0
        self._enrich(items)
        anchored = 0
        last = items[-1].report
        if self.settings.anchor == "auto" and len(self.mesh.nodes) > 1:
            canonical, agree, others = self._canonical(last.number)
            if canonical is not None and canonical != last.hash:
                raise _Retry(source, f"served block {last.number} as {last.hash}; the majority has {canonical}")
            for label in others:
                self._quarantine(label, f"disagreed with the majority on block {last.number}", report)
            anchored = agree
        rows = [self._rows(f) for f in items]
        self.store.write_blocks(rows, gaps=self.gaps)
        if anchored:
            self.store.mark_anchored(last.number, anchored, since=self.store.first() or 0)
        elif len(self.mesh.nodes) == 1:
            self.store.mark_anchored(last.number, 1, since=items[0].report.number)
        report.start = items[0].report.number if report.start is None else report.start
        report.end = last.number
        report.blocks += len(items)
        if self.on_batch:
            self.on_batch(items[0].report.number, last.number)
        return len(items)

    def sync(self, *, max_blocks: int | None = None, until: int | None = None) -> SyncReport:
        """Index up to the head (or ``until``); returns what happened."""
        report = SyncReport()
        target = self.head() - self.settings.confirmations
        if until is not None:
            target = min(target, until)
        attempts = 0
        while max_blocks is None or report.blocks < max_blocks:
            try:
                done = self._step(target, report)
            except _Retry as exc:
                label, reason = exc.args if len(exc.args) == 2 else (None, str(exc))
                attempts += 1
                if attempts > len(self.mesh.nodes) + 2:
                    raise SyncError(f"gave up after {attempts} attempts; last: {reason}") from None
                if label is None:
                    continue
                self._quarantine(label, reason, report)
                continue
            except MeshError as exc:
                report.stopped = f"nodes unavailable: {exc}"
                return report
            if done == 0:
                tip = self.store.tip()
                if tip is not None and tip[0] < target and report.reorgs:
                    attempts = 0
                    continue
                break
            attempts = 0
        tip = self.store.tip()
        if tip is not None and tip[0] >= target:
            report.stopped = f"at the target block {target}"
        elif not report.stopped:
            report.stopped = "stopped early"
        return report


class EvmIndexer(Indexer):
    """EVM chains: blocks, receipts and traces, checked against the block hash."""

    def _setup(self) -> None:
        self._receipts_method: str | None = self.store.get_meta("receipts_method")
        self._trace_method: str | None = self.store.get_meta("trace_method")

    def head(self) -> int:
        return evm.to_int(self.mesh.call("eth_blockNumber"))

    def _fetch(self, start: int, end: int) -> tuple[list[Any], str]:
        blocks, source = self._fetch_blocks(start, end)
        return (self._check_blocks(blocks, start, source) if blocks else []), source

    def _enrich(self, items: list[Any]) -> None:
        self._fetch_receipts(items)
        self._check_receipts(items)
        self._fetch_traces(items)

    # -- fetching and checking ---------------------------------------------------------
    def _fetch_blocks(self, start: int, end: int) -> tuple[list[Mapping[str, Any]], str]:
        calls = [("eth_getBlockByNumber", [hex(n), True]) for n in range(start, end + 1)]
        answers = self.mesh.batch(calls)
        source = self.mesh.answered_by or "?"
        blocks: list[Mapping[str, Any]] = []
        for answer in answers:
            if answer is None:
                break  # this node does not have it (yet)
            if not isinstance(answer, Mapping):
                raise _Retry(source, "answered a block request with something that is not a block")
            blocks.append(answer)
        return blocks, source

    def _check_blocks(self, blocks: Sequence[Mapping[str, Any]], start: int, source: str) -> list[_Fetched]:
        fetched: list[_Fetched] = []
        previous: str | None = None
        for offset, block in enumerate(blocks):
            if _number(block) != start + offset:
                raise _Retry(source, f"was asked for block {start + offset} and returned {block.get('number')}")
            if self.settings.verify == "off":
                report = evm.Report(_number(block), str(block.get("hash", "")).lower(), [], [], ["verification off"])
            else:
                try:
                    report = evm.verify_block(block, senders=self.settings.senders)
                except evm.EncodingError as exc:
                    raise _Retry(source, f"block {start + offset}: {exc}") from None
                if report.problems:
                    raise _Retry(source, f"block {report.number}: {report.problems[0]}")
                if self.settings.verify == "full" and report.unchecked:
                    raise SyncError(
                        f"block {report.number} could not be fully checked ({report.unchecked[0]}); "
                        "use verify=best to index it with what can be checked, and see the README"
                    )
            if previous is not None and str(block.get("parentHash", "")).lower() != previous:
                raise _Retry(source, f"block {report.number} does not link to the block before it")
            previous = str(block.get("hash", "")).lower()
            fetched.append(_Fetched(block, report, source=source))
        return fetched

    def _fetch_receipts(self, items: list[_Fetched]) -> None:
        method = self._receipts_method or "eth_getBlockReceipts"
        if method == "eth_getBlockReceipts":
            try:
                answers = self.mesh.batch([("eth_getBlockReceipts", [f.report.hash]) for f in items])
            except RpcError as exc:
                if exc.code != METHOD_NOT_FOUND:
                    raise
                method = "eth_getTransactionReceipt"
            else:
                self._remember("receipts_method", method)
                for f, receipts in zip(items, answers):
                    if receipts is None:
                        raise _Retry(self.mesh.answered_by, f"has no receipts for block {f.report.number}")
                    f.receipts = list(receipts)
                return
        self._remember("receipts_method", method)
        for f in items:
            txs = f.block.get("transactions") or []
            answers = self.mesh.batch([("eth_getTransactionReceipt", [t["hash"]]) for t in txs]) if txs else []
            if any(a is None for a in answers):
                raise _Retry(self.mesh.answered_by, f"is missing receipts for block {f.report.number}")
            f.receipts = list(answers)

    def _check_receipts(self, items: list[_Fetched]) -> None:
        for f in items:
            if self.settings.verify == "off":
                continue
            check = evm.Report(f.report.number, f.report.hash)
            evm._verify_receipts(f.block, f.block.get("transactions") or [], f.receipts or [], check)
            if check.problems:
                raise _Retry(self.mesh.answered_by, f"block {f.report.number}: {check.problems[0]}")
            if check.unchecked:
                if self.settings.verify == "full":
                    raise SyncError(f"receipts of block {f.report.number} could not be checked: {check.unchecked[0]}")
                f.report.unchecked.extend(check.unchecked)
            f.report.checked.extend(check.checked)

    def _statuses(self, f: _Fetched) -> list[int | None]:
        return [None if r.get("status") is None else evm.to_int(r["status"]) for r in f.receipts or []]

    def _trace_one(self, f: _Fetched, method: str, answer: Any) -> tuple[list[traces.Internal], list[traces.Reward]]:
        txs = f.block.get("transactions") or []
        if not isinstance(answer, list):
            raise traces.TraceError(f"the {method} answer is not a list")
        f.trace_failed = traces.failed_transactions(method, answer)
        if method == "callTracer":
            return traces.from_call_tracer(answer, txs, self._statuses(f)), []
        return traces.from_parity(answer, f.report.hash, txs, self._statuses(f))

    def _trace_request(self, method: str, f: _Fetched) -> tuple[str, list[Any]]:
        if method == "callTracer":
            return "debug_traceBlockByHash", [f.report.hash, {"tracer": "callTracer"}]
        return "trace_block", [hex(f.report.number)]

    def _detect_traces(self, sample: _Fetched) -> str:
        for method in ("callTracer", "parity"):
            rpc_method, params = self._trace_request(method, sample)
            try:
                self.mesh.call(rpc_method, *params)
            except RpcError as exc:
                if (
                    exc.code == METHOD_NOT_FOUND
                    or "not found" in exc.message.lower()
                    or "not available" in exc.message.lower()
                ):
                    continue
                raise
            return method
        return "none"

    def _fetch_traces(self, items: list[_Fetched]) -> None:
        if self.settings.internal == "off":
            return
        method = self._trace_method
        if method is None or method == "none":
            method = self._detect_traces(items[0])
            self._remember("trace_method", method)
        if method == "none":
            if self.settings.internal == "require":
                raise SyncError("internal=require, but no node answers debug_traceBlockByHash or trace_block")
            for f in items:
                f.trace_kind = "none"
            return
        for f in items:
            rpc_method, params = self._trace_request(method, f)
            if self.settings.trace_quorum:
                self._trace_by_quorum(f, method, rpc_method, params)
                continue
            try:
                answer = self.mesh.call(rpc_method, *params)
            except RpcError as exc:
                raise _Retry(self.mesh.answered_by, f"could not trace block {f.report.number}: {exc}") from None
            try:
                f.internals, f.rewards = self._trace_one(f, method, answer)
            except (traces.TraceError, evm.EncodingError) as exc:
                raise _Retry(self.mesh.answered_by, f"block {f.report.number}: {exc}") from None
            f.trace_kind, f.trace_agreement = method, 1

    def _trace_by_quorum(self, f: _Fetched, method: str, rpc_method: str, params: list[Any]) -> None:
        groups: dict[str, list[str]] = {}
        parsed: dict[str, tuple[list[traces.Internal], list[traces.Reward]]] = {}
        answers = self._ask_each(rpc_method, params)
        for label, answer in answers:
            try:
                result = self._trace_one(f, method, answer)
            except (traces.TraceError, evm.EncodingError):
                groups.setdefault("invalid", []).append(label)
                continue
            key = traces.digest(result[0])
            groups.setdefault(key, []).append(label)
            parsed[key] = result
        valid = {k: v for k, v in groups.items() if k != "invalid"}
        if not valid:
            raise SyncError(f"no node returned a usable trace of block {f.report.number}")
        best = max(valid, key=lambda k: len(valid[k]))
        need = len(answers) // 2 + 1
        if len(valid[best]) < need or sum(len(v) == len(valid[best]) for v in valid.values()) > 1:
            raise SyncError(f"nodes disagree on the traces of block {f.report.number}: {sorted(valid.values())}")
        f.internals, f.rewards = parsed[best]
        f.trace_kind, f.trace_agreement = method, len(valid[best])

    def _canonical(self, number: int) -> tuple[str | None, int, list[str]]:
        """The hash most nodes give for ``number``, how many gave it, and who disagreed."""
        answers = self._ask_each("eth_getBlockByNumber", [hex(number), False])
        groups: dict[str, list[str]] = {}
        for label, block in answers:
            if not isinstance(block, Mapping) or not block.get("hash"):
                continue
            claimed = str(block["hash"]).lower()
            try:
                if self.settings.verify != "off" and evm.hexstr(evm.header_hash(block)) != claimed:
                    groups.setdefault("invalid", []).append(label)
                    continue
            except evm.EncodingError:
                pass  # layouts this module cannot hash are compared by the claimed hash
            groups.setdefault(claimed, []).append(label)
        return self._majority(number, groups)

    # -- rows ------------------------------------------------------------------------------
    def _rows(self, f: _Fetched) -> BlockData:
        block = f.block
        txs = block.get("transactions") or []
        receipts = f.receipts or []
        per_tx_tokens, malformed = tokens.decode_receipts(receipts)
        if malformed:
            f.report.unchecked.append(f"{malformed} log(s) look like token events but are malformed; skipped")
        internals: dict[int, list[traces.Internal]] = {}
        for item in f.internals:
            internals.setdefault(item.tx_index, []).append(item)
        tx_rows: list[TxRow] = []
        transfers: list[TransferRow] = []
        seq = 0
        base_fee = evm.to_int(block["baseFeePerGas"]) if block.get("baseFeePerGas") is not None else None
        for i, (tx, receipt) in enumerate(zip(txs, receipts)):
            status = None if receipt.get("status") is None else evm.to_int(receipt["status"])
            value = evm.to_int(tx.get("value", "0x0"))
            data = evm.to_bytes(tx.get("input", "0x"))
            created = receipt.get("contractAddress") if tx.get("to") is None and status != 0 else None
            kind = evm.tx_type(tx)
            price = receipt.get("effectiveGasPrice")
            if price is None and kind in evm.KNOWN_TX_TYPES:
                price = evm.effective_gas_price(tx, base_fee)
            tx_rows.append(
                TxRow(
                    hash=str(tx["hash"]),
                    tx_index=i,
                    seq=seq,
                    type=kind,
                    sender=str(tx["from"]),
                    recipient=tx.get("to"),
                    created=created,
                    value=value,
                    nonce=evm.to_int(tx["nonce"]),
                    status=status,
                    gas_used=evm.to_int(receipt.get("gasUsed", "0x0")),
                    effective_gas_price=None if price is None else evm.to_int(price),
                    selector="0x" + data[:4].hex() if tx.get("to") is not None and len(data) >= 4 else None,
                )
            )
            seq += 1
            traced = f.trace_kind in ("callTracer", "parity")
            failed = status == 0 or (status is None and traced and i in f.trace_failed)
            succeeded = status == 1 or (status is None and traced and not failed)
            if value and not failed:
                transfers.append(
                    TransferRow(
                        seq,
                        str(tx["hash"]),
                        i,
                        "native",
                        None if succeeded else "status unknown (pre-Byzantium receipt)",
                        None,
                        None,
                        str(tx["from"]),
                        str(tx.get("to") or created or ""),
                        value,
                    )
                )
                seq += 1
            for item in internals.get(i, []):
                transfers.append(
                    TransferRow(
                        seq,
                        str(tx["hash"]),
                        i,
                        "internal",
                        item.kind,
                        None,
                        None,
                        item.sender,
                        item.recipient,
                        item.value,
                    )
                )
                seq += 1
            for t in per_tx_tokens[i]:
                detail = f"log {t.log_index}" + (f" item {t.batch_index}" if t.standard == "erc1155" else "")
                transfers.append(
                    TransferRow(
                        seq, str(tx["hash"]), i, t.standard, detail, t.token, t.token_id, t.sender, t.recipient, t.value
                    )
                )
                seq += 1
        for w in block.get("withdrawals") or []:
            transfers.append(
                TransferRow(
                    seq,
                    None,
                    None,
                    "withdrawal",
                    f"validator {evm.to_int(w['validatorIndex'])}",
                    None,
                    None,
                    None,
                    str(w["address"]),
                    evm.to_int(w["amount"]) * GWEI,
                )
            )
            seq += 1
        for reward in f.rewards:
            transfers.append(
                TransferRow(
                    seq, None, None, "reward", reward.reward_type, None, None, None, reward.recipient, reward.value
                )
            )
            seq += 1
        row = BlockRow(
            number=f.report.number,
            hash=f.report.hash,
            parent_hash=str(block["parentHash"]),
            timestamp=evm.to_int(block["timestamp"]),
            tx_count=len(txs),
            checked=sorted(set(f.report.checked)),
            unchecked=f.report.unchecked,
            traces=f.trace_kind,
            trace_agreement=f.trace_agreement,
            anchored=0,
            source=f.source,
        )
        return BlockData(row, tx_rows, transfers)
