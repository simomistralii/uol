"""The local index: one SQLite file per chain.

Every row belongs to a block, and every block row records what was checked
about it, so a query can always say how far its answer can be trusted. A
reorg deletes the orphaned blocks and, through foreign keys, everything that
came from them, in one transaction.

Amounts are stored as decimal text: uint256 does not fit in SQLite's integers.
"""

from __future__ import annotations

import json
import sqlite3
import time
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

SCHEMA_VERSION = 2

SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS blocks (
    number INTEGER PRIMARY KEY,
    hash TEXT NOT NULL UNIQUE,
    parent_hash TEXT NOT NULL,
    timestamp INTEGER NOT NULL,
    tx_count INTEGER NOT NULL,
    checked TEXT NOT NULL,      -- JSON list: header, transactions, senders, receipts, withdrawals
    unchecked TEXT NOT NULL,    -- JSON list of what could not be checked, and why
    traces TEXT NOT NULL,       -- callTracer, parity, none, off
    trace_agreement INTEGER NOT NULL,  -- nodes whose traces agreed (0: not traced)
    anchored INTEGER NOT NULL,  -- nodes that agreed on this block's hash, or on a later block it links to
    source TEXT NOT NULL,       -- the node that served the block
    indexed_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS transactions (
    hash TEXT PRIMARY KEY,
    block_number INTEGER NOT NULL REFERENCES blocks(number) ON DELETE CASCADE,
    tx_index INTEGER NOT NULL,
    seq INTEGER NOT NULL,
    type INTEGER NOT NULL,
    sender TEXT NOT NULL,
    recipient TEXT,
    created TEXT,
    value TEXT NOT NULL,
    nonce INTEGER NOT NULL,
    status INTEGER,             -- NULL before Byzantium: the receipt does not say
    gas_used INTEGER NOT NULL,
    effective_gas_price TEXT,
    selector TEXT
);
CREATE TABLE IF NOT EXISTS transfers (
    block_number INTEGER NOT NULL REFERENCES blocks(number) ON DELETE CASCADE,
    seq INTEGER NOT NULL,
    tx_hash TEXT,
    tx_index INTEGER,
    kind TEXT NOT NULL,         -- native, internal, withdrawal, reward, erc20, erc721, erc1155
    detail TEXT,                -- call/create/create2/selfdestruct, reward type, log index
    token TEXT,
    token_id TEXT,
    sender TEXT,
    recipient TEXT NOT NULL,
    value TEXT NOT NULL,
    PRIMARY KEY (block_number, seq)
);
CREATE TABLE IF NOT EXISTS reorgs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    seen_at REAL NOT NULL,
    ancestor INTEGER NOT NULL,
    removed_from INTEGER NOT NULL,
    removed_to INTEGER NOT NULL,
    removed_hashes TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS utxo_txs (
    block_number INTEGER NOT NULL REFERENCES blocks(number) ON DELETE CASCADE,
    seq INTEGER NOT NULL,
    txid TEXT NOT NULL,
    tx_index INTEGER NOT NULL,
    coinbase INTEGER NOT NULL,
    inputs INTEGER NOT NULL,
    outputs INTEGER NOT NULL,
    PRIMARY KEY (block_number, seq)
);
CREATE TABLE IF NOT EXISTS utxo_outputs (
    block_number INTEGER NOT NULL REFERENCES blocks(number) ON DELETE CASCADE,
    seq INTEGER NOT NULL,
    txid TEXT NOT NULL,
    n INTEGER NOT NULL,
    address TEXT,               -- worked out from the script; NULL for OP_RETURN and non-standard scripts
    script_type TEXT NOT NULL,
    value TEXT NOT NULL,        -- satoshis (or litoshis, koinus)
    PRIMARY KEY (block_number, seq)
);
CREATE TABLE IF NOT EXISTS utxo_spends (
    block_number INTEGER NOT NULL REFERENCES blocks(number) ON DELETE CASCADE,
    seq INTEGER NOT NULL,
    txid TEXT NOT NULL,
    vin INTEGER NOT NULL,
    prev_txid TEXT NOT NULL,
    prev_n INTEGER NOT NULL,
    PRIMARY KEY (block_number, seq)
);
CREATE TABLE IF NOT EXISTS sol_txs (
    block_number INTEGER NOT NULL REFERENCES blocks(number) ON DELETE CASCADE,
    seq INTEGER NOT NULL,
    signature TEXT NOT NULL,
    tx_index INTEGER NOT NULL,
    signer TEXT NOT NULL,
    fee TEXT NOT NULL,
    failed INTEGER NOT NULL,
    version TEXT NOT NULL,
    PRIMARY KEY (block_number, seq)
);
CREATE TABLE IF NOT EXISTS sol_changes (
    block_number INTEGER NOT NULL REFERENCES blocks(number) ON DELETE CASCADE,
    seq INTEGER NOT NULL,
    signature TEXT,
    tx_index INTEGER,
    kind TEXT NOT NULL,         -- sol, fee, spl, reward
    wallet TEXT NOT NULL,       -- the account itself for SOL; the token account's owner for SPL
    account TEXT NOT NULL,
    mint TEXT,
    delta TEXT NOT NULL,        -- signed: lamports, or the token's smallest unit
    PRIMARY KEY (block_number, seq)
);
CREATE INDEX IF NOT EXISTS utxo_txid ON utxo_txs(txid);
CREATE INDEX IF NOT EXISTS utxo_out_address ON utxo_outputs(address, block_number);
CREATE INDEX IF NOT EXISTS utxo_out_point ON utxo_outputs(txid, n);
CREATE INDEX IF NOT EXISTS utxo_spend_point ON utxo_spends(prev_txid, prev_n);
CREATE INDEX IF NOT EXISTS sol_sig ON sol_txs(signature);
CREATE INDEX IF NOT EXISTS sol_signer ON sol_txs(signer, block_number);
CREATE INDEX IF NOT EXISTS sol_wallet ON sol_changes(wallet, block_number);
CREATE INDEX IF NOT EXISTS sol_account ON sol_changes(account, block_number);
CREATE INDEX IF NOT EXISTS sol_change_sig ON sol_changes(signature);
CREATE INDEX IF NOT EXISTS tx_sender ON transactions(sender, block_number);
CREATE INDEX IF NOT EXISTS tx_recipient ON transactions(recipient, block_number);
CREATE INDEX IF NOT EXISTS tx_created ON transactions(created, block_number);
CREATE INDEX IF NOT EXISTS tx_block ON transactions(block_number);
CREATE INDEX IF NOT EXISTS tr_sender ON transfers(sender, block_number);
CREATE INDEX IF NOT EXISTS tr_recipient ON transfers(recipient, block_number);
CREATE INDEX IF NOT EXISTS tr_token ON transfers(token, block_number);
CREATE INDEX IF NOT EXISTS tr_tx ON transfers(tx_hash);
"""

TRANSFER_KINDS = ("native", "internal", "withdrawal", "reward", "erc20", "erc721", "erc1155")
ENTRY_KINDS = ("transaction", *TRANSFER_KINDS)
UTXO_KINDS = ("received", "spent")
SOLANA_KINDS = ("transaction", "sol", "fee", "spl", "reward")


class StoreError(RuntimeError):
    pass


@dataclass
class BlockRow:
    number: int
    hash: str
    parent_hash: str
    timestamp: int
    tx_count: int
    checked: list[str]
    unchecked: list[str]
    traces: str
    trace_agreement: int
    anchored: int
    source: str


@dataclass
class TxRow:
    hash: str
    tx_index: int
    seq: int
    type: int
    sender: str
    recipient: str | None
    created: str | None
    value: int
    nonce: int
    status: int | None
    gas_used: int
    effective_gas_price: int | None
    selector: str | None


@dataclass
class TransferRow:
    seq: int
    tx_hash: str | None
    tx_index: int | None
    kind: str
    detail: str | None
    token: str | None
    token_id: int | None
    sender: str | None
    recipient: str
    value: int


@dataclass
class OutputRow:
    seq: int
    txid: str
    n: int
    address: str | None
    script_type: str
    value: int


@dataclass
class SpendRow:
    seq: int
    txid: str
    vin: int
    prev_txid: str
    prev_n: int


@dataclass
class UtxoTxRow:
    seq: int
    txid: str
    tx_index: int
    coinbase: bool
    inputs: int
    outputs: int


@dataclass
class SolTxRow:
    seq: int
    signature: str
    tx_index: int
    signer: str
    fee: int
    failed: bool
    version: str


@dataclass
class ChangeRow:
    seq: int
    signature: str | None
    tx_index: int | None
    kind: str
    wallet: str
    account: str
    mint: str | None
    delta: int


@dataclass
class BlockData:
    block: BlockRow
    transactions: list[TxRow] = field(default_factory=list)
    transfers: list[TransferRow] = field(default_factory=list)
    utxo_txs: list[UtxoTxRow] = field(default_factory=list)
    outputs: list[OutputRow] = field(default_factory=list)
    spends: list[SpendRow] = field(default_factory=list)
    sol_txs: list[SolTxRow] = field(default_factory=list)
    changes: list[ChangeRow] = field(default_factory=list)


def _addr(value: str | None) -> str | None:
    return value.lower() if isinstance(value, str) else None


class Store:
    def __init__(self, path: str | Path, *, readonly: bool = False) -> None:
        self.path = str(path)
        if readonly:
            if not Path(self.path).expanduser().is_file():
                raise StoreError(f"{self.path} does not exist; run indexer-lab sync first")
            uri = Path(self.path).expanduser().resolve().as_uri() + "?mode=ro"
            self.db = sqlite3.connect(uri, uri=True, check_same_thread=False)
        else:
            self.db = sqlite3.connect(self.path, check_same_thread=False)
            self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute("PRAGMA foreign_keys=ON")
        self.db.row_factory = sqlite3.Row
        if not readonly:
            with self.db:
                self.db.executescript(SCHEMA)
                current = self.get_meta("schema_version")
                if current is None:
                    self.set_meta("schema_version", str(SCHEMA_VERSION))
                elif current == "1":
                    self.set_meta("schema_version", str(SCHEMA_VERSION))  # version 2 only added tables
                elif current != str(SCHEMA_VERSION):
                    raise StoreError(f"{self.path} uses index schema {current}; this indexer writes {SCHEMA_VERSION}")

    def close(self) -> None:
        self.db.close()

    # -- meta -------------------------------------------------------------------------
    def get_meta(self, key: str) -> str | None:
        row = self.db.execute("SELECT value FROM meta WHERE key = ?", (key,)).fetchone()
        return None if row is None else str(row[0])

    def set_meta(self, key: str, value: str) -> None:
        self.db.execute("INSERT OR REPLACE INTO meta(key, value) VALUES (?, ?)", (key, value))

    def meta(self) -> dict[str, str]:
        return {r["key"]: r["value"] for r in self.db.execute("SELECT key, value FROM meta ORDER BY key")}

    def bind_chain(self, identity: Mapping[str, str]) -> None:
        """Refuse to write one chain's blocks into another chain's index."""
        with self.db:
            for key, value in identity.items():
                stored = self.get_meta(key)
                if stored is None:
                    self.set_meta(key, value)
                elif stored.lower() != value.lower():
                    raise StoreError(f"{self.path} indexes {key}={stored}, not {value}; use another database")

    # -- blocks ------------------------------------------------------------------------
    def tip(self) -> tuple[int, str] | None:
        row = self.db.execute("SELECT number, hash FROM blocks ORDER BY number DESC LIMIT 1").fetchone()
        return None if row is None else (int(row["number"]), str(row["hash"]))

    def first(self) -> int | None:
        row = self.db.execute("SELECT MIN(number) FROM blocks").fetchone()
        return None if row[0] is None else int(row[0])

    def numbers_below(self, number: int, limit: int) -> list[int]:
        """Stored block numbers under ``number``, highest first, at most ``limit``."""
        rows = self.db.execute(
            "SELECT number FROM blocks WHERE number < ? ORDER BY number DESC LIMIT ?", (number, limit)
        ).fetchall()
        return [int(r[0]) for r in rows]

    @property
    def family(self) -> str:
        return self.get_meta("family") or "evm"

    def block_hash(self, number: int) -> str | None:
        row = self.db.execute("SELECT hash FROM blocks WHERE number = ?", (number,)).fetchone()
        return None if row is None else str(row[0])

    def write_blocks(self, items: Sequence[BlockData], *, gaps: bool = False) -> None:
        """Append blocks after the tip, all or nothing. ``gaps``: numbers may skip (Solana slots)."""
        tip = self.tip()
        fold = (lambda x: x) if self.family == "solana" else str.lower
        with self.db:
            for data in items:
                b = data.block
                if tip is not None:
                    if b.number != tip[0] + 1 and not (gaps and b.number > tip[0]):
                        raise StoreError(f"block {b.number} does not follow the tip {tip[0]}")
                    if fold(b.parent_hash) != fold(tip[1]):
                        raise StoreError(f"block {b.number} does not link to the stored block {tip[0]}")
                self.db.execute(
                    "INSERT INTO blocks VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
                    (
                        b.number,
                        fold(b.hash),
                        fold(b.parent_hash),
                        b.timestamp,
                        b.tx_count,
                        json.dumps(b.checked),
                        json.dumps(b.unchecked),
                        b.traces,
                        b.trace_agreement,
                        b.anchored,
                        b.source,
                        time.time(),
                    ),
                )
                self.db.executemany(
                    "INSERT INTO transactions VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    [
                        (
                            t.hash.lower(),
                            b.number,
                            t.tx_index,
                            t.seq,
                            t.type,
                            t.sender.lower(),
                            _addr(t.recipient),
                            _addr(t.created),
                            str(t.value),
                            t.nonce,
                            t.status,
                            t.gas_used,
                            None if t.effective_gas_price is None else str(t.effective_gas_price),
                            t.selector,
                        )
                        for t in data.transactions
                    ],
                )
                self.db.executemany(
                    "INSERT INTO transfers VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                    [
                        (
                            b.number,
                            r.seq,
                            None if r.tx_hash is None else r.tx_hash.lower(),
                            r.tx_index,
                            r.kind,
                            r.detail,
                            _addr(r.token),
                            None if r.token_id is None else str(r.token_id),
                            _addr(r.sender),
                            r.recipient.lower(),
                            str(r.value),
                        )
                        for r in data.transfers
                    ],
                )
                self.db.executemany(
                    "INSERT INTO utxo_txs VALUES (?,?,?,?,?,?,?)",
                    [
                        (b.number, t.seq, t.txid, t.tx_index, int(t.coinbase), t.inputs, t.outputs)
                        for t in data.utxo_txs
                    ],
                )
                self.db.executemany(
                    "INSERT INTO utxo_outputs VALUES (?,?,?,?,?,?,?)",
                    [(b.number, o.seq, o.txid, o.n, o.address, o.script_type, str(o.value)) for o in data.outputs],
                )
                self.db.executemany(
                    "INSERT INTO utxo_spends VALUES (?,?,?,?,?,?)",
                    [(b.number, x.seq, x.txid, x.vin, x.prev_txid, x.prev_n) for x in data.spends],
                )
                self.db.executemany(
                    "INSERT INTO sol_txs VALUES (?,?,?,?,?,?,?,?)",
                    [
                        (b.number, t.seq, t.signature, t.tx_index, t.signer, str(t.fee), int(t.failed), t.version)
                        for t in data.sol_txs
                    ],
                )
                self.db.executemany(
                    "INSERT INTO sol_changes VALUES (?,?,?,?,?,?,?,?,?)",
                    [
                        (b.number, c.seq, c.signature, c.tx_index, c.kind, c.wallet, c.account, c.mint, str(c.delta))
                        for c in data.changes
                    ],
                )
                tip = (b.number, b.hash)

    def mark_anchored(self, up_to: int, nodes: int, *, since: int) -> None:
        """A block hash agreed by ``nodes`` nodes anchors every block linked below it."""
        with self.db:
            self.db.execute(
                "UPDATE blocks SET anchored = MAX(anchored, ?) WHERE number BETWEEN ? AND ?", (nodes, since, up_to)
            )

    def rollback_to(self, ancestor: int) -> list[str]:
        """Delete every block above ``ancestor``; return their hashes (lowest first)."""
        rows = self.db.execute(
            "SELECT number, hash FROM blocks WHERE number > ? ORDER BY number", (ancestor,)
        ).fetchall()
        if not rows:
            return []
        hashes = [str(r["hash"]) for r in rows]
        with self.db:
            self.db.execute("DELETE FROM blocks WHERE number > ?", (ancestor,))
            self.db.execute(
                "INSERT INTO reorgs(seen_at, ancestor, removed_from, removed_to, removed_hashes) VALUES (?,?,?,?,?)",
                (time.time(), ancestor, int(rows[0]["number"]), int(rows[-1]["number"]), json.dumps(hashes)),
            )
        return hashes

    # -- queries ----------------------------------------------------------------------
    def block(self, number: int) -> dict[str, Any] | None:
        row = self.db.execute("SELECT * FROM blocks WHERE number = ?", (number,)).fetchone()
        return None if row is None else _block_dict(row)

    def transaction(self, tx_hash: str) -> dict[str, Any] | None:
        if self.family == "bitcoin":
            return self._utxo_transaction(tx_hash.lower())
        if self.family == "solana":
            return self._sol_transaction(tx_hash)
        row = self.db.execute("SELECT * FROM transactions WHERE hash = ?", (tx_hash.lower(),)).fetchone()
        if row is None:
            return None
        out = _tx_dict(row)
        out["transfers"] = [
            _transfer_dict(r)
            for r in self.db.execute(
                "SELECT * FROM transfers WHERE tx_hash = ? ORDER BY block_number, seq", (tx_hash.lower(),)
            )
        ]
        block = self.block(int(row["block_number"]))
        out["block"] = block
        return out

    def history(
        self,
        address: str,
        *,
        limit: int = 50,
        before: tuple[int, int] | None = None,
        kinds: Iterable[str] | None = None,
        token: str | None = None,
    ) -> list[dict[str, Any]]:
        """Everything that involves ``address``, newest first.

        Transactions it sent, received or created, and every transfer it is on
        either side of. ``before`` is the (block, seq) of the last entry of the
        previous page.
        """
        if not 1 <= limit <= 1000:
            raise StoreError("limit must be between 1 and 1000")
        if self.family == "bitcoin":
            if token is not None:
                raise StoreError("Bitcoin-family chains have no tokens to filter by")
            return self._utxo_history(address, limit, before, kinds)
        if self.family == "solana":
            return self._sol_history(address, limit, before, kinds, token)
        a = address.lower()
        wanted = set(kinds or ENTRY_KINDS)
        unknown = wanted - set(ENTRY_KINDS)
        if unknown:
            raise StoreError(f"unknown kind(s): {', '.join(sorted(unknown))}")
        if not 1 <= limit <= 1000:
            raise StoreError("limit must be between 1 and 1000")
        cut_block, cut_seq = before if before is not None else (2**62, 0)
        parts: list[str] = []
        params: list[Any] = []
        page = "(block_number < ? OR (block_number = ? AND seq < ?))"
        if "transaction" in wanted and token is None:
            for column in ("sender", "recipient", "created"):
                parts.append(
                    f"SELECT 'transaction' AS entry, block_number, seq, hash AS ref FROM transactions "
                    f"WHERE {column} = ? AND {page}"
                )
                params += [a, cut_block, cut_block, cut_seq]
        transfer_kinds = sorted(wanted - {"transaction"})
        if transfer_kinds:
            marks = ",".join("?" for _ in transfer_kinds)
            token_clause = " AND token = ?" if token is not None else ""
            for column in ("sender", "recipient"):
                parts.append(
                    f"SELECT 'transfer' AS entry, block_number, seq, NULL AS ref FROM transfers "
                    f"WHERE {column} = ? AND kind IN ({marks}){token_clause} AND {page}"
                )
                params += [
                    a,
                    *transfer_kinds,
                    *([token.lower()] if token is not None else []),
                    cut_block,
                    cut_block,
                    cut_seq,
                ]
        if not parts:
            return []
        sql = (
            f"SELECT DISTINCT entry, block_number, seq, ref FROM ({' UNION ALL '.join(parts)}) "
            "ORDER BY block_number DESC, seq DESC LIMIT ?"
        )
        rows = self.db.execute(sql, (*params, limit)).fetchall()
        out: list[dict[str, Any]] = []
        for row in rows:
            if row["entry"] == "transaction":
                tx = self.db.execute("SELECT * FROM transactions WHERE hash = ?", (row["ref"],)).fetchone()
                item = {"entry": "transaction", **_tx_dict(tx)}
            else:
                tr = self.db.execute(
                    "SELECT * FROM transfers WHERE block_number = ? AND seq = ?", (row["block_number"], row["seq"])
                ).fetchone()
                item = {"entry": "transfer", **_transfer_dict(tr)}
            item["cursor"] = f"{row['block_number']}:{row['seq']}"
            out.append(item)
        return out

    def summary(self, address: str) -> dict[str, Any]:
        if self.family == "bitcoin":
            return self._utxo_summary(address)
        if self.family == "solana":
            return self._sol_summary(address)
        a = address.lower()
        counts: dict[str, int] = {}
        for row in self.db.execute(
            "SELECT kind, COUNT(*) AS n FROM transfers WHERE sender = ? OR recipient = ? GROUP BY kind", (a, a)
        ):
            counts[str(row["kind"])] = int(row["n"])
        tx = self.db.execute(
            "SELECT COUNT(*) AS n, MIN(block_number) AS lo, MAX(block_number) AS hi FROM transactions "
            "WHERE sender = ? OR recipient = ? OR created = ?",
            (a, a, a),
        ).fetchone()
        tr = self.db.execute(
            "SELECT MIN(block_number) AS lo, MAX(block_number) AS hi FROM transfers WHERE sender = ? OR recipient = ?",
            (a, a),
        ).fetchone()
        sent = self.db.execute("SELECT COUNT(*) FROM transactions WHERE sender = ?", (a,)).fetchone()[0]
        lows = [x for x in (tx["lo"], tr["lo"]) if x is not None]
        highs = [x for x in (tx["hi"], tr["hi"]) if x is not None]
        tokens = [
            {"token": r["token"], "standard": r["kind"], "transfers": int(r["n"])}
            for r in self.db.execute(
                "SELECT token, kind, COUNT(*) AS n FROM transfers "
                "WHERE token IS NOT NULL AND (sender = ? OR recipient = ?) "
                "GROUP BY token, kind ORDER BY n DESC, token",
                (a, a),
            )
        ]
        return {
            "address": a,
            "transactions": int(tx["n"]),
            "sent": int(sent),
            "transfers": counts,
            "first_block": min(lows) if lows else None,
            "last_block": max(highs) if highs else None,
            "tokens": tokens,
        }

    def coverage(self) -> dict[str, Any]:
        first, tip = self.first(), self.tip()
        out: dict[str, Any] = {
            "chain": self.get_meta("chain"),
            "chain_id": self.get_meta("chain_id"),
            "first_block": first,
            "last_block": None if tip is None else tip[0],
            "blocks": self.db.execute("SELECT COUNT(*) FROM blocks").fetchone()[0],
            "family": self.family,
        }
        out.update(self._counts())
        out["traces"] = _ranges(self.db.execute("SELECT number, traces FROM blocks ORDER BY number"), "traces")
        out["anchored"] = _ranges(
            self.db.execute(
                "SELECT number, CASE WHEN anchored >= 2 THEN 'quorum' WHEN anchored = 1 THEN 'one node' "
                "ELSE 'not yet' END AS a FROM blocks ORDER BY number"
            ),
            "a",
        )
        out["checks"] = _ranges(self.db.execute("SELECT number, checked FROM blocks ORDER BY number"), "checked")
        unchecked = self.db.execute("SELECT COUNT(*) FROM blocks WHERE unchecked != '[]'").fetchone()[0]
        out["blocks_with_unchecked_parts"] = unchecked
        out["reorgs"] = [
            {
                "ancestor": r["ancestor"],
                "removed": [r["removed_from"], r["removed_to"]],
                "removed_hashes": json.loads(r["removed_hashes"]),
                "seen_at": r["seen_at"],
            }
            for r in self.db.execute("SELECT * FROM reorgs ORDER BY id")
        ]
        return out

    def _counts(self) -> dict[str, Any]:
        one = lambda sql: self.db.execute(sql).fetchone()[0]  # noqa: E731
        if self.family == "bitcoin":
            return {
                "transactions": one("SELECT COUNT(*) FROM utxo_txs"),
                "outputs": one("SELECT COUNT(*) FROM utxo_outputs"),
                "spends": one("SELECT COUNT(*) FROM utxo_spends"),
                "spends_of_unindexed_outputs": one(
                    "SELECT COUNT(*) FROM utxo_spends s WHERE NOT EXISTS "
                    "(SELECT 1 FROM utxo_outputs o WHERE o.txid = s.prev_txid AND o.n = s.prev_n)"
                ),
            }
        if self.family == "solana":
            return {
                "transactions": one("SELECT COUNT(*) FROM sol_txs"),
                "changes": {
                    r["kind"]: r["n"]
                    for r in self.db.execute("SELECT kind, COUNT(*) AS n FROM sol_changes GROUP BY kind ORDER BY kind")
                },
            }
        return {
            "transactions": one("SELECT COUNT(*) FROM transactions"),
            "transfers": {
                r["kind"]: r["n"]
                for r in self.db.execute("SELECT kind, COUNT(*) AS n FROM transfers GROUP BY kind ORDER BY kind")
            },
        }

    # -- Bitcoin family ------------------------------------------------------------------
    def _utxo_history(
        self, address: str, limit: int, before: tuple[int, int] | None, kinds: Iterable[str] | None
    ) -> list[dict[str, Any]]:
        wanted = set(kinds or UTXO_KINDS)
        unknown = wanted - set(UTXO_KINDS)
        if unknown:
            raise StoreError(f"unknown kind(s): {', '.join(sorted(unknown))}; use {', '.join(UTXO_KINDS)}")
        cut_block, cut_seq = before if before is not None else (2**62, 0)
        page = "(b < ? OR (b = ? AND q < ?))"
        parts: list[str] = []
        params: list[Any] = []
        if "received" in wanted:
            parts.append(
                "SELECT * FROM (SELECT 'received' AS kind, o.block_number AS b, o.seq AS q, o.txid AS txid, o.n AS n, "
                "o.value AS value, o.script_type AS script_type, NULL AS spent_txid, NULL AS spent_vin "
                f"FROM utxo_outputs o WHERE o.address = ?) WHERE {page}"
            )
            params += [address, cut_block, cut_block, cut_seq]
        if "spent" in wanted:
            parts.append(
                "SELECT * FROM (SELECT 'spent' AS kind, s.block_number AS b, s.seq AS q, s.txid AS txid, s.vin AS n, "
                "o.value AS value, o.script_type AS script_type, o.txid AS spent_txid, o.n AS spent_vin "
                "FROM utxo_outputs o JOIN utxo_spends s ON s.prev_txid = o.txid AND s.prev_n = o.n "
                f"WHERE o.address = ?) WHERE {page}"
            )
            params += [address, cut_block, cut_block, cut_seq]
        if not parts:
            return []
        rows = self.db.execute(
            " UNION ALL ".join(parts) + " ORDER BY b DESC, q DESC LIMIT ?", (*params, limit)
        ).fetchall()
        out = []
        for r in rows:
            item: dict[str, Any] = {
                "entry": "utxo",
                "kind": r["kind"],
                "block_number": r["b"],
                "seq": r["q"],
                "txid": r["txid"],
                "value": int(r["value"]),
                "script_type": r["script_type"],
                "cursor": f"{r['b']}:{r['q']}",
            }
            if r["kind"] == "received":
                item["output"] = r["n"]
            else:
                item["input"] = r["n"]
                item["spends"] = {"txid": r["spent_txid"], "output": r["spent_vin"]}
            out.append(item)
        return out

    def _utxo_summary(self, address: str) -> dict[str, Any]:
        received = self.db.execute(
            "SELECT COUNT(*) AS n, MIN(block_number) AS lo, MAX(block_number) AS hi"
            " FROM utxo_outputs WHERE address = ?",
            (address,),
        ).fetchone()
        values = [
            (int(r["value"]), r["spent"])
            for r in self.db.execute(
                "SELECT o.value AS value, EXISTS (SELECT 1 FROM utxo_spends s WHERE s.prev_txid = o.txid "
                "AND s.prev_n = o.n) AS spent FROM utxo_outputs o WHERE o.address = ?",
                (address,),
            )
        ]
        start = int(self.get_meta("start_block") or 0)
        return {
            "address": address,
            "outputs_received": int(received["n"]),
            "outputs_spent": sum(1 for _, spent in values if spent),
            "received_value": sum(v for v, _ in values),
            "unspent_value": sum(v for v, spent in values if not spent),
            "first_block": received["lo"],
            "last_block": received["hi"],
            "complete": start == 0,
            "note": None if start == 0 else f"outputs created before block {start} are not indexed",
        }

    def _utxo_transaction(self, txid: str) -> dict[str, Any] | None:
        row = self.db.execute("SELECT * FROM utxo_txs WHERE txid = ? ORDER BY block_number DESC", (txid,)).fetchone()
        if row is None:
            return None
        out = dict(row)
        out["coinbase"] = bool(out["coinbase"])
        out["outputs"] = [
            {**dict(o), "value": int(o["value"])}
            for o in self.db.execute(
                "SELECT n, address, script_type, value FROM utxo_outputs"
                " WHERE txid = ? AND block_number = ? ORDER BY n",
                (txid, row["block_number"]),
            )
        ]
        out["inputs"] = []
        for s in self.db.execute(
            "SELECT vin, prev_txid, prev_n FROM utxo_spends WHERE txid = ? AND block_number = ? ORDER BY vin",
            (txid, row["block_number"]),
        ):
            prev = self.db.execute(
                "SELECT address, value FROM utxo_outputs WHERE txid = ? AND n = ?", (s["prev_txid"], s["prev_n"])
            ).fetchone()
            out["inputs"].append(
                {
                    **dict(s),
                    "address": None if prev is None else prev["address"],
                    "value": None if prev is None else int(prev["value"]),
                }
            )
        out["block"] = self.block(int(row["block_number"]))
        return out

    # -- Solana --------------------------------------------------------------------------
    def _sol_history(
        self,
        address: str,
        limit: int,
        before: tuple[int, int] | None,
        kinds: Iterable[str] | None,
        token: str | None,
    ) -> list[dict[str, Any]]:
        wanted = set(kinds or SOLANA_KINDS)
        unknown = wanted - set(SOLANA_KINDS)
        if unknown:
            raise StoreError(f"unknown kind(s): {', '.join(sorted(unknown))}; use {', '.join(SOLANA_KINDS)}")
        cut_block, cut_seq = before if before is not None else (2**62, 0)
        page = "(block_number < ? OR (block_number = ? AND seq < ?))"
        parts: list[str] = []
        params: list[Any] = []
        change_kinds = sorted(wanted - {"transaction"})
        if change_kinds:
            marks = ",".join("?" for _ in change_kinds)
            mint = " AND mint = ?" if token is not None else ""
            for column in ("wallet", "account"):
                parts.append(
                    f"SELECT 'change' AS entry, block_number, seq FROM sol_changes WHERE {column} = ? "
                    f"AND kind IN ({marks}){mint} AND {page}"
                )
                params += [
                    address,
                    *change_kinds,
                    *([token] if token is not None else []),
                    cut_block,
                    cut_block,
                    cut_seq,
                ]
        if "transaction" in wanted and token is None:
            parts.append(f"SELECT 'transaction' AS entry, block_number, seq FROM sol_txs WHERE signer = ? AND {page}")
            params += [address, cut_block, cut_block, cut_seq]
        if not parts:
            return []
        rows = self.db.execute(
            f"SELECT DISTINCT entry, block_number, seq FROM ({' UNION ALL '.join(parts)}) "
            "ORDER BY block_number DESC, seq DESC LIMIT ?",
            (*params, limit),
        ).fetchall()
        out = []
        for r in rows:
            table = "sol_changes" if r["entry"] == "change" else "sol_txs"
            row = dict(
                self.db.execute(
                    f"SELECT * FROM {table} WHERE block_number = ? AND seq = ?", (r["block_number"], r["seq"])
                ).fetchone()
            )
            if r["entry"] == "change":
                row["delta"] = int(row["delta"])
            else:
                row["fee"], row["failed"], row["kind"] = int(row["fee"]), bool(row["failed"]), "transaction"
            row["entry"] = r["entry"]
            row["cursor"] = f"{r['block_number']}:{r['seq']}"
            out.append(row)
        return out

    def _sol_summary(self, address: str) -> dict[str, Any]:
        counts = {
            r["kind"]: int(r["n"])
            for r in self.db.execute(
                "SELECT kind, COUNT(*) AS n FROM sol_changes WHERE wallet = ? OR account = ? GROUP BY kind",
                (address, address),
            )
        }
        sol = sum(
            int(r[0])
            for r in self.db.execute(
                "SELECT delta FROM sol_changes WHERE account = ? AND kind IN ('sol', 'fee', 'reward')", (address,)
            )
        )
        tokens: dict[str, int] = {}
        for r in self.db.execute("SELECT mint, delta FROM sol_changes WHERE wallet = ? AND kind = 'spl'", (address,)):
            tokens[str(r["mint"])] = tokens.get(str(r["mint"]), 0) + int(r["delta"])
        span = self.db.execute(
            "SELECT MIN(block_number) AS lo, MAX(block_number) AS hi FROM sol_changes WHERE wallet = ? OR account = ?",
            (address, address),
        ).fetchone()
        signed = self.db.execute("SELECT COUNT(*) FROM sol_txs WHERE signer = ?", (address,)).fetchone()[0]
        return {
            "address": address,
            "fee_payer_of": int(signed),
            "changes": counts,
            "lamports_change": sol,
            "token_changes": [{"mint": m, "change": d} for m, d in sorted(tokens.items())],
            "first_slot": span["lo"],
            "last_slot": span["hi"],
            "note": "changes over the indexed slots only, not balances",
        }

    def _sol_transaction(self, signature: str) -> dict[str, Any] | None:
        row = self.db.execute("SELECT * FROM sol_txs WHERE signature = ?", (signature,)).fetchone()
        if row is None:
            return None
        out = dict(row)
        out["fee"], out["failed"] = int(out["fee"]), bool(out["failed"])
        out["changes"] = [
            {**dict(c), "delta": int(c["delta"])}
            for c in self.db.execute(
                "SELECT kind, wallet, account, mint, delta FROM sol_changes WHERE signature = ? ORDER BY seq",
                (signature,),
            )
        ]
        out["block"] = self.block(int(row["block_number"]))
        return out


def _ranges(rows: Iterable[sqlite3.Row], column: str) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for row in rows:
        value = row[column]
        number = int(row["number"])
        if column == "checked":
            value = ", ".join(json.loads(value)) or "nothing"
        if out and out[-1]["value"] == value and out[-1]["to"] == number - 1:
            out[-1]["to"] = number
        else:
            out.append({"from": number, "to": number, "value": value})
    return out


def _block_dict(row: sqlite3.Row) -> dict[str, Any]:
    out = dict(row)
    out["checked"] = json.loads(out["checked"])
    out["unchecked"] = json.loads(out["unchecked"])
    return out


def _tx_dict(row: sqlite3.Row) -> dict[str, Any]:
    out = dict(row)
    out["value"] = int(out["value"])
    if out["effective_gas_price"] is not None:
        out["effective_gas_price"] = int(out["effective_gas_price"])
    return out


def _transfer_dict(row: sqlite3.Row) -> dict[str, Any]:
    out = dict(row)
    out["value"] = int(out["value"])
    if out["token_id"] is not None:
        out["token_id"] = int(out["token_id"])
    return out
