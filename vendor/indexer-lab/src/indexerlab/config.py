"""The config file: which chain, which nodes, where the index goes, how strict.

.. code-block:: json

    {
      "chain": "ethereum",
      "endpoints": ["http://127.0.0.1:8545", "http://127.0.0.1:8546"],
      "database": "ethereum.sqlite",
      "start_block": 21000000,
      "confirmations": 2,
      "mesh": {"strategy": "fastest", "max_lag": 5}
    }

``chain`` is looked up in registry-lab (chain ID and genesis hash, which
rpc-mesh then checks every node against), then in rpc-mesh's built-in list
(which has ``anvil``). ``chain_info`` declares a chain neither knows, such as
``{"family": "evm", "chain_id": 1337}``. EVM, Bitcoin-family (Bitcoin,
Litecoin, Dogecoin and their test networks) and Solana chains are indexed; a
Bitcoin-family chain must be one registry-lab lists, because its address
prefixes come from there. ``mesh`` takes rpc-mesh's per-chain
settings unchanged (``allow_nonlocal``, ``strategy``, ``max_lag``,
``timeout``, ``username``, ``password_env``, ``cookie_file``, ...), so the same
rules apply: hosted RPC providers are refused, and a node off this machine
needs ``allow_nonlocal``. ``INDEXERLAB_ENDPOINTS`` (comma separated) replaces
the endpoint list. Unknown keys are refused, so a typo cannot drop a setting.
"""

from __future__ import annotations

import json
import os
from collections.abc import Mapping
from dataclasses import dataclass, fields
from pathlib import Path
from typing import Any

import registrylab
from rpcmesh import Mesh
from rpcmesh.chains import ChainInfo, builtin_registry, chain_from
from rpcmesh.config import parse_config
from rpcmesh.errors import ConfigError

from indexerlab.indexer import Settings

#: The chain families the indexer reads (rpc-mesh's family names).
INDEXED_FAMILIES = ("evm", "bitcoin", "solana")

_SETTING_KEYS = {f.name for f in fields(Settings)}
_TOP_KEYS = {"chain", "chain_info", "endpoints", "database", "mesh"} | _SETTING_KEYS


def resolve_chain(key: str, inline: Mapping[str, Any] | None = None) -> tuple[ChainInfo, Any]:
    """rpc-mesh's view of the chain, and registry-lab's entry for it (or None)."""
    if inline is not None:
        return chain_from({"key": key, **inline}), None
    entry = registrylab.load().get(key)
    if entry is not None:
        return chain_from(entry), entry
    try:
        return builtin_registry().get(key), None
    except ConfigError:
        raise ConfigError(
            f"chain {key!r} is neither in registry-lab nor in rpc-mesh's built-in list; "
            'declare it with chain_info, e.g. {"family": "evm", "chain_id": 1337}'
        ) from None


@dataclass
class IndexConfig:
    chain: ChainInfo
    registry_entry: Any
    endpoints: list[str]
    database: Path
    settings: Settings
    mesh_options: dict[str, Any]

    def build_mesh(self) -> Mesh:
        raw = {
            "chain": {
                "family": self.chain.family,
                "chain_id": self.chain.chain_id,
                "genesis_hash": self.chain.genesis_hash,
                "name": self.chain.name,
                "identity_checks": [
                    {"method": c.method, "params": list(c.params), "expect": c.expect, "field": c.field}
                    for c in self.chain.identity_checks()
                ],
            },
            "endpoints": self.endpoints,
            **self.mesh_options,
        }
        return parse_config({"chains": {self.chain.key: raw}}, environ={}).mesh(self.chain.key)


def parse(data: Any, *, base_dir: Path | None = None, environ: Mapping[str, str] | None = None) -> IndexConfig:
    if not isinstance(data, Mapping):
        raise ConfigError("the config must be a JSON object")
    unknown = set(data) - _TOP_KEYS
    if unknown:
        raise ConfigError(f"unknown setting(s) {', '.join(sorted(unknown))}")
    key = data.get("chain")
    if not isinstance(key, str) or not key:
        raise ConfigError('chain is required, e.g. "ethereum"')
    inline = data.get("chain_info")
    if inline is not None and not isinstance(inline, Mapping):
        raise ConfigError("chain_info must be an object")
    info, entry = resolve_chain(key, inline)
    if info.family not in INDEXED_FAMILIES:
        raise ConfigError(f"{key} is a {info.family} chain; indexer-lab indexes {', '.join(INDEXED_FAMILIES)} chains")
    if info.family == "bitcoin" and getattr(entry, "bitcoin", None) is None:
        raise ConfigError(
            f"{key}: a Bitcoin-family chain needs its address prefixes, which come from registry-lab; "
            "use a chain registry-lab lists (bitcoin, bitcoin-testnet, bitcoin-regtest, litecoin, dogecoin, ...)"
        )
    env = os.environ if environ is None else environ
    endpoints: Any = data.get("endpoints")
    if env.get("INDEXERLAB_ENDPOINTS"):
        endpoints = [p.strip() for p in env["INDEXERLAB_ENDPOINTS"].split(",") if p.strip()]
    if not isinstance(endpoints, list) or not endpoints or not all(isinstance(e, str) for e in endpoints):
        raise ConfigError("endpoints must be a non-empty list of URLs of nodes you run")
    database = data.get("database", f"{key}.sqlite")
    if not isinstance(database, str) or not database:
        raise ConfigError("database must be a file path")
    db_path = Path(database).expanduser()
    if not db_path.is_absolute() and base_dir is not None:
        db_path = base_dir / db_path
    mesh = data.get("mesh", {})
    if not isinstance(mesh, Mapping):
        raise ConfigError("mesh must be an object of rpc-mesh chain settings")
    if "endpoints" in mesh or "chain" in mesh:
        raise ConfigError("put endpoints and the chain at the top level, not under mesh")
    values: dict[str, Any] = {}
    for name in _SETTING_KEYS & set(data):
        values[name] = data[name]
    try:
        settings = Settings(**values)
    except (TypeError, ValueError) as exc:
        raise ConfigError(str(exc)) from None
    config = IndexConfig(info, entry, list(endpoints), db_path, settings, dict(mesh))
    # Let rpc-mesh validate its own settings and the endpoint policy now, not mid-sync.
    config.build_mesh()
    return config


def load(path: str | Path, *, environ: Mapping[str, str] | None = None) -> IndexConfig:
    file = Path(path).expanduser()
    try:
        data = json.loads(file.read_text(encoding="utf-8"))
    except OSError as exc:
        raise ConfigError(f"cannot read config file {file}: {exc}") from None
    except ValueError as exc:
        raise ConfigError(f"config file {file} is not valid JSON: {exc}") from None
    return parse(data, base_dir=file.parent, environ=environ)
