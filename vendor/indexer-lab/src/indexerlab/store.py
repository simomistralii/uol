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
from dataclasses import dataclass
from pathlib import Path
from typing import Any

SCHEMA_VERSION = 1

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
class BlockData:
    block: BlockRow
    transactions: list[TxRow]
    transfers: list[TransferRow]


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

    def block_hash(self, number: int) -> str | None:
        row = self.db.execute("SELECT hash FROM blocks WHERE number = ?", (number,)).fetchone()
        return None if row is None else str(row[0])

    def write_blocks(self, items: Sequence[BlockData]) -> None:
        """Append consecutive blocks after the tip, all or nothing."""
        tip = self.tip()
        with self.db:
            for data in items:
                b = data.block
                if tip is not None:
                    if b.number != tip[0] + 1:
                        raise StoreError(f"block {b.number} does not follow the tip {tip[0]}")
                    if b.parent_hash.lower() != tip[1].lower():
                        raise StoreError(f"block {b.number} does not link to the stored block {tip[0]}")
                self.db.execute(
                    "INSERT INTO blocks VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
                    (
                        b.number,
                        b.hash.lower(),
                        b.parent_hash.lower(),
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
            "transactions": self.db.execute("SELECT COUNT(*) FROM transactions").fetchone()[0],
            "transfers": {
                r["kind"]: r["n"]
                for r in self.db.execute("SELECT kind, COUNT(*) AS n FROM transfers GROUP BY kind ORDER BY kind")
            },
        }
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
