"""Address history from a local indexer-lab database.

What this is: indexer-lab walks blocks from your own nodes, checks each block
against its own hashes, and stores every address's history in SQLite. UOL does
not index anything itself; it reads that database, read-only, and refuses when
there is nothing honest to read.

What it is not: a node call. A history comes from a local file, so the result
says so (`source: "indexer:<path>"`) and carries the indexer's coverage window
instead of a per-node provenance array. A history that looked like a node answer
would be worse than no history at all.

Scope: indexer-lab indexes EVM chains only. Every other family is refused by
name (UOL-HIST-001) rather than answered with an empty list, because "no
transactions" and "not indexed" must never look the same.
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
    from indexerlab.store import Store, StoreError

    AVAILABLE = True
except Exception:  # noqa: BLE001
    Store = None
    StoreError = Exception
    AVAILABLE = False

EVM_FAMILIES = ("eth", "bnb", "polygon", "arbitrum", "optimism", "base", "avalanche")
KINDS = ("transaction", "native", "erc20", "erc721", "erc1155", "withdrawal", "internal")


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
        import registrylab

        info = registrylab.load().chain(key)
    except Exception:  # noqa: BLE001 - registry-lab has no entry for a local devnet
        try:
            from rpcmesh.chains import builtin_registry

            info = builtin_registry().get(key)
        except Exception:  # noqa: BLE001 - an unanswerable identity is not a pass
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
    name or a row: the store is the authority on itself."""
    bound = store.meta()
    expected = _registry_identity(chain)
    keys = ("chain_id", "genesis_hash")
    if not any(k in bound for k in keys):
        raise HistoryRefused(
            "UOL-HIST-003",
            "the index at %s does not say which chain it holds; refusing to guess" % path,
        )
    if not expected:
        raise HistoryRefused(
            "UOL-HIST-003",
            "registry-lab cannot say what %s is, so the index cannot be checked against it" % chain,
        )
    for key in keys:
        if key in bound and key in expected and str(bound[key]).lower() != str(expected[key]).lower():
            raise HistoryRefused(
                "UOL-HIST-003",
                "the index at %s holds %s=%s but %s is %s=%s"
                % (path, key, bound[key], chain, key, expected[key]),
            )
    return {k: bound[k] for k in keys if k in bound}


def history(chain: str, address: str, database: str | None = None, limit: int = 50,
            kinds: list | None = None, before: str | None = None) -> dict:
    """Read one address's history from the index. Never writes, never syncs."""
    family = chain.strip().lower().split("-", 1)[0]
    if family not in EVM_FAMILIES:
        raise HistoryRefused(
            "UOL-HIST-001",
            "indexer-lab indexes EVM chains only; %s history is not available in this build" % family,
        )
    if chain.strip().lower().endswith("-mainnet"):
        raise HistoryRefused("UOL-HIST-004", "refusing mainnet history: UOL is testnet, regtest and devnet only")
    if not AVAILABLE:
        raise HistoryRefused("UOL-HIST-005", "indexer-lab is not available in this build")
    if kinds:
        unknown = [k for k in kinds if k not in KINDS]
        if unknown:
            raise HistoryRefused(
                "UOL-HIST-006",
                "unknown kind(s) %s; known: %s" % (", ".join(unknown), ", ".join(KINDS)),
            )
    path = database_path(database)
    store = Store(path, readonly=True)
    try:
        bound = _check_identity(store, chain, path)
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
