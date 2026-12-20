"""indexer-lab: a self-hosted EVM indexer that reads only your own nodes.

It builds a local SQLite index of every address's history (native transfers,
internal transfers from call traces, ERC-20/721/1155 transfers, withdrawals),
checks every block against its own hashes before storing it, survives reorgs
and resumes where it stopped. Nodes are reached through rpc-mesh; chain
identity and token ABIs come from registry-lab.

    from indexerlab import Indexer, Settings, Store
    from indexerlab.config import load
    cfg = load("indexer.json")
    Indexer(cfg.build_mesh(), Store(cfg.database), cfg.settings).sync()
"""

from __future__ import annotations

__version__ = "0.2.0"

from indexerlab.indexer import Indexer, ReorgTooDeep, Settings, SyncError, SyncReport
from indexerlab.store import Store, StoreError

__all__ = ["Indexer", "ReorgTooDeep", "Settings", "Store", "StoreError", "SyncError", "SyncReport", "__version__"]
