"""Indexers for the Bitcoin family (Bitcoin, Litecoin, Dogecoin) and for Solana.

They share the EVM indexer's loop (:class:`indexerlab.indexer.Indexer`): fetch
a batch, check it, link it to the stored tip, anchor its last block on a
majority of nodes, write it in one transaction, roll back reorgs. What differs
is what a block is and how it is checked; see :mod:`indexerlab.utxo` and
:mod:`indexerlab.solana`.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any

import registrylab
from rpcmesh.errors import RpcError

from indexerlab import solana, utxo
from indexerlab.evm import Report
from indexerlab.indexer import Indexer, SyncError, _Retry
from indexerlab.store import (
    BlockData,
    BlockRow,
    ChangeRow,
    OutputRow,
    SolTxRow,
    SpendRow,
    UtxoTxRow,
)

SOLANA_BLOCK = {
    "encoding": "base64",
    "transactionDetails": "full",
    "maxSupportedTransactionVersion": 0,
    "rewards": True,
    "commitment": "finalized",
}
SOLANA_HASH_ONLY = {"transactionDetails": "none", "rewards": False, "commitment": "finalized"}


# -- Bitcoin family ------------------------------------------------------------------------------
@dataclass
class _UtxoItem:
    report: Report
    block: Mapping[str, Any]
    txs: list[utxo.Tx]
    source: str

    @property
    def parent(self) -> str:
        return str(self.block.get("previousblockhash") or "").lower()


class UtxoIndexer(Indexer):
    """Bitcoin, Litecoin and Dogecoin, from a Core-style node."""

    def _setup(self) -> None:
        entry = registrylab.load().get(self.mesh.chain.key)
        if entry is None or entry.bitcoin is None:
            raise ValueError(
                f"{self.mesh.chain.key}: indexer-lab needs the chain's address prefixes, and registry-lab does not "
                "list them for this chain"
            )
        self.params = utxo.AddressParams.of(entry)
        self._block_mode: str | None = self.store.get_meta("block_mode")

    def head(self) -> int:
        return int(self.mesh.call("getblockcount"))

    def _hashes(self, start: int, end: int) -> list[str]:
        try:
            answers = self.mesh.batch([("getblockhash", [n]) for n in range(start, end + 1)])
        except RpcError:
            answers = []
            for n in range(start, end + 1):
                try:
                    answers.append(self.mesh.call("getblockhash", n))
                except RpcError:
                    break
        return [str(a).lower() for a in answers if isinstance(a, str)]

    def _blocks(self, hashes: list[str]) -> tuple[list[tuple[Mapping[str, Any], list[str]]], str]:
        mode = self._block_mode or "verbose2"
        if mode == "verbose2":
            try:
                answers = self.mesh.batch([("getblock", [h, 2]) for h in hashes])
            except RpcError:
                if self._block_mode is not None:
                    raise
                mode = "rawtx"  # Dogecoin's getblock takes only true or false
            else:
                self._remember("block_mode", mode)
                out = []
                for block in answers:
                    if not isinstance(block, Mapping):
                        raise _Retry(self.mesh.answered_by, "answered getblock with something that is not a block")
                    raws = [str(t.get("hex", "")) for t in block.get("tx") or [] if isinstance(t, Mapping)]
                    out.append((block, raws))
                return out, self.mesh.answered_by or "?"
        self._remember("block_mode", mode)
        out = []
        source = "?"
        for h in hashes:
            block = self.mesh.call("getblock", h, True)
            source = self.mesh.answered_by or "?"
            if not isinstance(block, Mapping):
                raise _Retry(source, "answered getblock with something that is not a block")
            txids = [str(t) for t in block.get("tx") or []]
            raws = self.mesh.batch([("getrawtransaction", [t, False]) for t in txids]) if txids else []
            out.append((block, [str(r) for r in raws]))
        return out, source

    def _fetch(self, start: int, end: int) -> tuple[list[Any], str]:
        hashes = self._hashes(start, end)
        if not hashes:
            return [], "?"
        fetched, source = self._blocks(hashes)
        items: list[_UtxoItem] = []
        previous: str | None = None
        for offset, ((block, raws), wanted) in enumerate(zip(fetched, hashes)):
            number = start + offset
            if str(block.get("hash", "")).lower() != wanted or int(block.get("height", -1)) != number:
                raise _Retry(source, f"was asked for block {number} ({wanted}) and returned another")
            if self.settings.verify == "off":
                report = Report(number, wanted, [], [], ["verification off"])
                try:
                    checked = utxo.UtxoBlock(report, [utxo.parse_tx(bytes.fromhex(r)) for r in raws])
                except utxo.Unsupported as exc:
                    raise SyncError(f"block {number} cannot be read in full: {exc}") from None
                except ValueError as exc:
                    raise _Retry(source, f"block {number}: a transaction does not parse: {exc}") from None
            else:
                checked = utxo.verify_block(block, raws, self.mesh.chain.key)
                report = checked.report
                if report.problems:
                    raise _Retry(source, f"block {number}: {report.problems[0]}")
                blocking = [u for u in report.unchecked if not u.startswith(("proof of work", "mweb"))]
                if blocking:
                    # Leaving out a transaction would leave holes in every history it touches.
                    raise SyncError(f"block {number} cannot be read in full ({blocking[0]}); see the README's limits")
            item = _UtxoItem(report, block, checked.txs, source)
            if previous is not None and item.parent != previous:
                raise _Retry(source, f"block {number} does not link to the block before it")
            previous = wanted
            items.append(item)
        return items, source

    def _canonical(self, number: int) -> tuple[str | None, int, list[str]]:
        groups: dict[str, list[str]] = {}
        for label, answer in self._ask_each("getblockhash", [number]):
            if isinstance(answer, str):
                groups.setdefault(answer.lower(), []).append(label)
        return self._majority(number, groups)

    def _rows(self, item: _UtxoItem) -> BlockData:
        data = BlockData(
            BlockRow(
                number=item.report.number,
                hash=item.report.hash,
                parent_hash=item.parent or "0" * 64,
                timestamp=int(item.block.get("time", 0)),
                tx_count=len(item.txs),
                checked=sorted(set(item.report.checked)),
                unchecked=item.report.unchecked,
                traces="n/a",
                trace_agreement=0,
                anchored=0,
                source=item.source,
            )
        )
        seq = 0
        for index, tx in enumerate(item.txs):
            data.utxo_txs.append(UtxoTxRow(seq, tx.txid, index, tx.coinbase, len(tx.inputs), len(tx.outputs)))
            seq += 1
            if not tx.coinbase:
                for vin, txin in enumerate(tx.inputs):
                    data.spends.append(SpendRow(seq, tx.txid, vin, txin.prev_txid, txin.prev_n))
                    seq += 1
            for n, out in enumerate(tx.outputs):
                kind, address = utxo.classify(out.script, self.params)
                data.outputs.append(OutputRow(seq, tx.txid, n, address, kind, out.value))
                seq += 1
        return data


# -- Solana -------------------------------------------------------------------------------------
@dataclass
class _SolItem:
    report: Report
    block: solana.SolBlock
    source: str
    agreement: int = 1
    extra: dict[str, Any] = field(default_factory=dict)

    @property
    def parent(self) -> str:
        return self.block.previous


class SolanaIndexer(Indexer):
    """Solana, from your own validator's or RPC node's finalized blocks."""

    gaps = True

    def head(self) -> int:
        return int(self.mesh.call("getSlot", {"commitment": "finalized"}))

    def _read(self, answer: Any, slot: int, source: str) -> solana.SolBlock:
        if not isinstance(answer, Mapping):
            raise _Retry(source, f"answered getBlock({slot}) with something that is not a block")
        try:
            block = solana.read_block(answer, slot, check_signatures=self.settings.verify != "off")
        except solana.ParseError as exc:
            raise _Retry(source, f"slot {slot}: {exc}") from None
        if block.report.problems:
            raise _Retry(source, f"slot {slot}: {block.report.problems[0]}")
        return block

    def _fetch(self, start: int, end: int) -> tuple[list[Any], str]:
        target = getattr(self, "_target", end)
        slots = self.mesh.call("getBlocksWithLimit", start, self.settings.batch_size, {"commitment": "finalized"})
        slots = [int(s) for s in slots or [] if int(s) <= target]
        if not slots:
            return [], "?"
        answers = self.mesh.batch([("getBlock", [s, SOLANA_BLOCK]) for s in slots])
        source = self.mesh.answered_by or "?"
        items: list[_SolItem] = []
        for slot, answer in zip(slots, answers):
            block = self._read(answer, slot, source)
            if items and (block.parent_slot != items[-1].block.slot or block.previous != items[-1].block.blockhash):
                raise _Retry(source, f"slot {slot} does not link to slot {items[-1].block.slot}")
            items.append(_SolItem(block.report, block, source))
        return items, source

    def _enrich(self, items: list[Any]) -> None:
        if not self.settings.content_quorum or len(self.mesh.nodes) < 2:
            return
        for item in items:
            groups: dict[str, list[str]] = {}
            answers = self._ask_each("getBlock", [item.block.slot, SOLANA_BLOCK])
            for label, answer in answers:
                try:
                    block = self._read(answer, item.block.slot, label)
                except _Retry:
                    groups.setdefault("invalid", []).append(label)
                    continue
                groups.setdefault(block.digest(), []).append(label)
            best, agree, _ = self._majority(item.block.slot, groups)
            if best != item.block.digest():
                raise _Retry(
                    item.source, f"slot {item.block.slot}: its transaction results differ from what most nodes report"
                )
            item.agreement = agree

    def _canonical(self, number: int) -> tuple[str | None, int, list[str]]:
        groups: dict[str, list[str]] = {}
        for label, answer in self._ask_each("getBlock", [number, SOLANA_HASH_ONLY]):
            if isinstance(answer, Mapping) and answer.get("blockhash"):
                groups.setdefault(str(answer["blockhash"]), []).append(label)
        return self._majority(number, groups)

    def _rows(self, item: _SolItem) -> BlockData:
        block = item.block
        data = BlockData(
            BlockRow(
                number=block.slot,
                hash=block.blockhash,
                parent_hash=block.previous,
                timestamp=block.time,
                tx_count=len(block.txs),
                checked=sorted(set(block.report.checked)),
                unchecked=block.report.unchecked,
                traces="meta",
                trace_agreement=item.agreement,
                anchored=0,
                source=item.source,
            )
        )
        by_tx: dict[int | None, list[solana.Change]] = {}
        for change in block.changes:
            by_tx.setdefault(change.tx_index, []).append(change)
        seq = 0
        for tx in block.txs:
            data.sol_txs.append(SolTxRow(seq, tx.signature, tx.tx_index, tx.signer, tx.fee, tx.failed, tx.version))
            seq += 1
            for c in by_tx.get(tx.tx_index, []):
                data.changes.append(
                    ChangeRow(seq, c.signature, c.tx_index, c.kind, c.wallet, c.account, c.mint, c.delta)
                )
                seq += 1
        for c in by_tx.get(None, []):
            data.changes.append(ChangeRow(seq, None, None, c.kind, c.wallet, c.account, c.mint, c.delta))
            seq += 1
        return data
