"""Address history from a local indexer-lab database.

What this is: indexer-lab walks blocks from your own nodes, checks each block
against its own hashes, and stores every address's history in SQLite. UOL does
not index anything itself; it reads that database, read-only, and refuses when
there is nothing honest to read.

What it is not: a node call. A history comes from a local file, so the result
says so (`source: "indexer:<path>"`) and carries the indexer's coverage window
instead of a per-node provenance array. A history that looked like a node answer
would be worse than no history at all.

Scope: indexer-lab indexes the EVM chains, the Bitcoin family (Bitcoin, Litecoin,
Dogecoin) and Solana. A family it does not cover is refused by name
(UOL-HIST-001), and so is an index that holds a different family from the chain
asked for, because "no transactions" and "not indexed" must never look the same.
"""

from __future__ import annotations

import os
import sys

_HERE = os.path.dirname(os.path.abspath(__file__))
_VENDOR = os.path.abspath(os.path.join(_HERE, "..", "vendor"))
for _sub in ("rpc-mesh", "registry-lab", "indexer-lab"):
    _path = os.path.join(_VENDOR, _sub, "src")
    if os.path.isdir(_path) and _path not in sys.path:
        sys.path.insert(0, _path)

try:  # pragma: no cover - import guard
    from indexerlab.store import ENTRY_KINDS, SOLANA_KINDS, UTXO_KINDS, Store, StoreError

    AVAILABLE = True
except Exception:  # noqa: BLE001
    Store = None
    StoreError = Exception
    ENTRY_KINDS = ("transaction", "native", "erc20", "erc721", "erc1155", "withdrawal", "internal")
    UTXO_KINDS = ("received", "spent")
    SOLANA_KINDS = ("transaction", "sol", "fee", "spl", "reward")
    AVAILABLE = False

#: UOL chain family -> the family indexer-lab indexes. A chain whose family is
#: not here is the only case UOL-HIST-001 still covers.
FAMILY_OF = {
    "eth": "evm", "bnb": "evm", "polygon": "evm", "arbitrum": "evm", "optimism": "evm",
    "base": "evm", "avalanche": "evm",
    "btc": "bitcoin", "ltc": "bitcoin", "doge": "bitcoin",
    "sol": "solana",
}
#: what indexer-lab covers, for the refusal message
COVERED = ("evm (eth, bnb, polygon, arbitrum, optimism, base, avalanche)",
           "bitcoin (btc, ltc, doge)", "solana (sol)")
KINDS_BY_FAMILY = {"evm": ENTRY_KINDS, "bitcoin": UTXO_KINDS, "solana": SOLANA_KINDS}
KINDS = ENTRY_KINDS


class HistoryRefused(Exception):
    def __init__(self, code: str, message: str):
        super().__init__("%s: %s" % (code, message))
        self.code = code


def database_path(explicit: str | None = None) -> str:
    """Where the index lives: the argument, or UOL_INDEXER_DB, never a guess."""
    path = explicit or os.environ.get("UOL_INDEXER_DB")
    if not path:
        raise HistoryRefused(
            "UOL-HIST-002",
            "no indexer database configured; set UOL_INDEXER_DB to the SQLite file indexer-lab wrote",
        )
    if not os.path.exists(path):
        raise HistoryRefused("UOL-HIST-002", "indexer database %s does not exist" % path)
    return path


def _registry_identity(chain: str) -> dict:
    """What registry-lab says this chain is: the other half of the check."""
    import uol_mesh

    key = uol_mesh.mesh_key(chain)
    info = None
    try:
        # the same registry the node checks use, including UOL's devnet overlay
        info = uol_mesh.registry().get(key)
    except Exception:  # noqa: BLE001 - an unanswerable identity is not a pass
        return {}
    if info is None:
        return {}
    out = {}
    if getattr(info, "chain_id", None) is not None:
        out["chain_id"] = str(info.chain_id)
    if getattr(info, "genesis_hash", None):
        out["genesis_hash"] = info.genesis_hash
    return out


def _check_identity(store, chain: str, path: str) -> dict:
    """Ask the store which chain it is bound to, through its own API, and
    compare that with the chain the caller named. Never inferred from a table
    name or a row: the store is the authority on itself.

    indexer-lab binds a store to a chain key and a family (and, for EVM, a chain
    ID). UOL compares those with registry-lab's key for the chain the program
    asked for, so the two sides are named, not guessed.
    """
    import uol_mesh

    bound = store.meta()
    try:
        expected_key = uol_mesh.mesh_key(chain)
    except uol_mesh.MeshRefused as exc:
        raise HistoryRefused("UOL-CHAIN-004", str(exc)) from None
    if "chain" not in bound and "chain_id" not in bound:
        raise HistoryRefused(
            "UOL-HIST-003",
            "the index at %s does not say which chain it holds; refusing to guess" % path,
        )
    if "chain" in bound and str(bound["chain"]).lower() != expected_key.lower():
        raise HistoryRefused(
            "UOL-HIST-003",
            "the index at %s holds chain %r but %s is %r"
            % (path, bound["chain"], chain, expected_key),
        )
    entry = uol_mesh.registry().get(expected_key)
    if "chain_id" in bound and entry is not None and entry.chain_id is not None:
        if str(bound["chain_id"]) != str(entry.chain_id):
            raise HistoryRefused(
                "UOL-HIST-003",
                "the index at %s holds chain_id=%s but %s is chain_id=%s"
                % (path, bound["chain_id"], chain, entry.chain_id),
            )
    return {k: v for k, v in bound.items() if k in ("chain", "chain_id", "family")}


def history(chain: str, address: str, database: str | None = None, limit: int = 50,
            kinds: list | None = None, before: str | None = None) -> dict:
    """Read one address's history from the index. Never writes, never syncs."""
    family = chain.strip().lower().split("-", 1)[0]
    indexed = FAMILY_OF.get(family)
    if indexed is None:
        raise HistoryRefused(
            "UOL-HIST-001",
            "indexer-lab does not index %r; it covers %s" % (family, ", ".join(COVERED)),
        )
    if chain.strip().lower().endswith("-mainnet"):
        raise HistoryRefused("UOL-HIST-004", "refusing mainnet history: UOL is testnet, regtest and devnet only")
    if not AVAILABLE:
        raise HistoryRefused("UOL-HIST-005", "indexer-lab is not available in this build")
    allowed = KINDS_BY_FAMILY.get(indexed, ENTRY_KINDS)
    if kinds:
        unknown = [k for k in kinds if k not in allowed]
        if unknown:
            raise HistoryRefused(
                "UOL-HIST-006",
                "unknown kind(s) %s for a %s chain; known: %s"
                % (", ".join(unknown), indexed, ", ".join(allowed)),
            )
    path = database_path(database)
    store = Store(path, readonly=True)
    try:
        bound = _check_identity(store, chain, path)
        # the index holds one family; asking it for another chain's history is a
        # mismatch, not an empty answer
        holds = store.coverage().get("family")
        if holds and holds != indexed:
            raise HistoryRefused(
                "UOL-HIST-003",
                "the index at %s holds %s, but %s is a %s chain" % (path, holds, chain, indexed),
            )
        cursor = None
        if before:
            try:
                block, seq = before.split(":", 1)
                cursor = (int(block), int(seq))
            except ValueError:
                raise HistoryRefused("UOL-HIST-007", "before must look like <block>:<seq>") from None
        entries = store.history(address, limit=int(limit), before=cursor, kinds=kinds or None)
        return {
            "chain": chain,
            "address": address,
            "entries": entries,
            "coverage": store.coverage(),
            "bound_to": bound,
            "source": "indexer:%s" % path,
        }
    except StoreError as exc:
        raise HistoryRefused("UOL-HIST-008", str(exc)) from None
    finally:
        store.close()
