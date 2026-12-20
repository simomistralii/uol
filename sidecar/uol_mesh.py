"""One place where UOL's nodes are configured and queried: rpc-mesh.

Before this, the sidecar had its own sequential fallback and its own provenance
list. Two fallback implementations can disagree, so this module replaces the
sidecar's own and delegates to `rpcmesh.Mesh`: fallback, rotation, health checks
(right chain by chain id or genesis hash, height lag, circuit breaker), quorum
with liars quarantined, and a send that never re-sends after an ambiguous
failure.

The chain identity comes from the vendored `registry-lab` through rpc-mesh's own
registry, so the mainnet guard and the identity checks read the same pinned,
cited data instead of a hand-maintained list.

What stays UOL's, and is not reimplemented here: the language-level egress rule
(the compiler refuses a non-local endpoint before any of this runs), the refusal
of mainnet, and the shape of the provenance UOL prints (`url`, `ok`, `ms`,
`error`), which is mapped from rpc-mesh's attempts.
"""

from __future__ import annotations

import os
import sys

_HERE = os.path.dirname(os.path.abspath(__file__))
_VENDOR = os.path.join(_HERE, "..", "vendor")
for _sub in ("rpc-mesh", "registry-lab"):
    _path = os.path.abspath(os.path.join(_VENDOR, _sub, "src"))
    if os.path.isdir(_path) and _path not in sys.path:
        sys.path.insert(0, _path)

try:  # pragma: no cover - exercised by the import guard test
    import rpcmesh
    from rpcmesh import Mesh
    from rpcmesh.chains import builtin_registry

    AVAILABLE = True
    VERSION = getattr(rpcmesh, "__version__", "unknown")
except Exception:  # noqa: BLE001
    Mesh = None
    builtin_registry = None
    AVAILABLE = False
    VERSION = None


class MeshRefused(Exception):
    """A documented refusal: the call cannot be made through the mesh."""

    def __init__(self, code: str, message: str):
        super().__init__("%s: %s" % (code, message))
        self.code = code


# UOL chain key + network -> the chain rpc-mesh knows. UOL refuses rather than
# guessing: an unknown pair is UOL-CHAIN-004, never a default.
_MAP = {
    ("btc", "mainnet"): "bitcoin",
    ("btc", "testnet"): "bitcoin-testnet4",
    ("btc", "regtest"): "bitcoin-regtest",
    ("btc-regtest", None): "bitcoin-regtest",
    ("btc-testnet", None): "bitcoin-testnet4",
    ("ltc", "mainnet"): "litecoin",
    ("doge", "mainnet"): "dogecoin",
    ("eth", "mainnet"): "ethereum",
    ("eth", "testnet"): "sepolia",
    ("eth", "devnet"): "anvil",
    ("bnb", "mainnet"): "bnb",
    ("bnb", "testnet"): "bnb-testnet",
    ("polygon", "mainnet"): "polygon",
    ("polygon", "testnet"): "polygon-amoy",
    ("arbitrum", "mainnet"): "arbitrum",
    ("optimism", "mainnet"): "optimism",
    ("base", "mainnet"): "base",
    ("avalanche", "mainnet"): "avalanche",
    ("avalanche", "testnet"): "avalanche-fuji",
    ("sol", "mainnet"): "solana",
    ("sol", "testnet"): "solana-testnet",
    ("sol", "devnet"): "solana-devnet",
}

# networks UOL treats as the same thing as "no network declared"
_DEFAULT_NETWORK = {"btc": "mainnet", "ltc": "mainnet", "doge": "mainnet", "eth": "mainnet",
                    "bnb": "mainnet", "polygon": "mainnet", "arbitrum": "mainnet",
                    "optimism": "mainnet", "base": "mainnet", "avalanche": "mainnet",
                    "sol": "mainnet"}

_CACHE = {}


def available() -> bool:
    return AVAILABLE


def mesh_key(chain: str, network: str | None = None) -> str:
    """The rpc-mesh chain for this UOL chain key, or a refusal. The network is
    part of the key: a bare family name is refused, as it is everywhere."""
    key = chain.lower()
    if "-" in key:
        family, _, net = key.partition("-")
        net = net or None
        if (family, net) in _MAP:
            return _MAP[(family, net)]
        if (key, None) in _MAP:
            return _MAP[(key, None)]
        raise MeshRefused(
            "UOL-CHAIN-004",
            "rpc-mesh has no chain identity for %s; add it to the registry rather than guessing" % chain,
        )
    net = (network or "").lower() or None
    if (key, net) in _MAP:
        return _MAP[(key, net)]
    if net is None and (key, _DEFAULT_NETWORK.get(key)) in _MAP:
        return _MAP[(key, _DEFAULT_NETWORK[key])]
    if net is not None and (key, net) in _MAP:
        return _MAP[(key, net)]
    raise MeshRefused(
        "UOL-CHAIN-004",
        "rpc-mesh has no chain identity for %s on %s; add it to the registry rather than guessing"
        % (chain, network or "an undeclared network"),
    )


def mesh_for(chain: str, network: str | None, urls: list, timeout: float = 5.0):
    """One Mesh per (chain, network, endpoints): the only place nodes are built."""
    if not AVAILABLE:
        raise MeshRefused("UOL-RPC-012", "rpc-mesh is not available in this build")
    if not urls:
        raise MeshRefused("UOL-RPC-013", "no endpoint configured for %s" % chain)
    key = mesh_key(chain, network)
    cache_key = (key, tuple(urls), timeout)
    if cache_key not in _CACHE:
        registry = builtin_registry()
        _CACHE[cache_key] = Mesh.from_urls(
            registry.get(key), list(urls), allow_nonlocal=True, timeout=timeout
        )
    return _CACHE[cache_key]


def _provenance(mesh, urls: list) -> tuple[list, str | None]:
    prov = mesh.provenance()
    # rpc-mesh labels an endpoint by its host:port; UOL prints the URL it was
    # configured with, which is what the user recognises
    by_label = {}
    for url in urls:
        label = url.split("://", 1)[-1].rstrip("/")
        by_label[label] = url
    entries = []
    for attempt in prov.get("attempts", []):
        label = attempt.get("endpoint")
        entries.append({
            "url": by_label.get(label, label),
            "ok": bool(attempt.get("ok")),
            "ms": attempt.get("ms", 0.0),
            "error": attempt.get("error") or attempt.get("skipped"),
        })
    return entries, prov.get("answered_by")


def call(chain: str, network: str | None, urls: list, method: str, params: list,
         timeout: float = 5.0) -> dict:
    """A read through the mesh: first healthy node, full provenance."""
    mesh = mesh_for(chain, network, urls, timeout)
    result = mesh.call(method, *params)
    provenance, answered_by = _provenance(mesh, urls)
    return {"result": result, "source": answered_by or (urls[0] if urls else ""), "provenance": provenance}


def quorum(chain: str, network: str | None, urls: list, method: str, params: list,
           timeout: float = 5.0) -> dict:
    """Ask several nodes the same question and believe the majority."""
    mesh = mesh_for(chain, network, urls, timeout)
    answer = mesh.quorum(method, *params)
    provenance, answered_by = _provenance(mesh, urls)
    return {
        "result": answer.value,
        "source": answered_by or "",
        "provenance": provenance,
        "quorum": answer.as_dict(),
    }


def status(chain: str, network: str | None, urls: list, timeout: float = 5.0) -> dict:
    """What the mesh thinks of each node: identity, height, breaker state."""
    mesh = mesh_for(chain, network, urls, timeout)
    return {"chain": mesh.chain.key, "nodes": mesh.status()}
