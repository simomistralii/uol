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
    from rpcmesh.chains import from_registry

    AVAILABLE = True
    VERSION = getattr(rpcmesh, "__version__", "unknown")
except Exception:  # noqa: BLE001
    Mesh = None
    from_registry = None
    AVAILABLE = False
    VERSION = None

try:  # the identity data itself: registry-lab, not rpc-mesh's built-in list
    import registrylab

    REGISTRY_AVAILABLE = True
except Exception:  # noqa: BLE001
    registrylab = None
    REGISTRY_AVAILABLE = False

_REGISTRY = None
_MESH_REGISTRY = None


def registry():
    """registry-lab's checked data: the one place a chain identity comes from.

    rpc-mesh ships its own short built-in list, and reading that instead would
    mean two registries again. Every identity here is a cited fact in
    registry-lab; a chain it does not carry is refused, never guessed.
    """
    global _REGISTRY
    if not REGISTRY_AVAILABLE:
        raise MeshRefused("UOL-RPC-014", "registry-lab is not available in this build")
    if _REGISTRY is None:
        # the bundled registry-lab data, plus UOL's overlay for the local devnet
        # it proves against. An overlay is registry-lab's own mechanism for a
        # chain that no upstream source can cite (a devnet you just started).
        overlay = os.path.join(_HERE, "registry-overlay")
        _REGISTRY = registrylab.load(overlay, strict=False)
    return _REGISTRY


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
    ("ltc", "testnet"): "litecoin-testnet",
    ("doge", "mainnet"): "dogecoin",
    ("doge", "testnet"): "dogecoin-testnet",
    ("eth", "mainnet"): "ethereum",
    ("eth", "testnet"): "ethereum-sepolia",
    ("eth", "holesky"): "ethereum-hoodi",
    ("eth", "devnet"): "anvil",
    ("eth", "gethdev"): "geth-dev",
    ("bnb", "mainnet"): "bnb",
    ("bnb", "testnet"): "bnb-testnet",
    ("polygon", "mainnet"): "polygon",
    ("polygon", "testnet"): "polygon-amoy",
    ("polygon", "amoy"): "polygon-amoy",
    ("arbitrum", "mainnet"): "arbitrum",
    ("arbitrum", "testnet"): "arbitrum-sepolia",
    ("optimism", "mainnet"): "optimism",
    ("optimism", "testnet"): "optimism-sepolia",
    ("base", "mainnet"): "base",
    ("base", "testnet"): "base-sepolia",
    ("avalanche", "mainnet"): "avalanche",
    ("avalanche", "testnet"): "avalanche-fuji",
    ("avalanche", "fuji"): "avalanche-fuji",
    ("sol", "mainnet"): "solana",
    ("sol", "testnet"): "solana-testnet",
    ("sol", "devnet"): "solana-devnet",
    # a local validator's genesis is created on first start, so no bundled
    # registry can carry it. orchestra-lab records it in its own overlay under
    # this name, which is why the mapping points there rather than at the public
    # devnet cluster.
    ("sol", "local"): "solana-local",
}

# networks UOL treats as the same thing as "no network declared"
_DEFAULT_NETWORK = {"btc": "mainnet", "ltc": "mainnet", "doge": "mainnet", "eth": "mainnet",
                    "bnb": "mainnet", "polygon": "mainnet", "arbitrum": "mainnet",
                    "optimism": "mainnet", "base": "mainnet", "avalanche": "mainnet",
                    "sol": "mainnet"}

_CACHE = {}


def available() -> bool:
    return AVAILABLE


def network_of(chain: str) -> str | None:
    """The network part of a chain key ("btc-regtest" -> "regtest"), or None."""
    key = (chain or "").lower()
    if "-" not in key:
        return None
    return key.split("-", 1)[1] or None


def mesh_registry():
    """registry-lab's data as rpc-mesh's registry, through rpc-mesh's adapter.

    One registry, one adapter: UOL never converts an entry by hand, so a field
    rpc-mesh learns to read from registry-lab is read here without an edit.
    """
    global _MESH_REGISTRY
    if _MESH_REGISTRY is None:
        _MESH_REGISTRY = from_registry(registry())
    return _MESH_REGISTRY


def is_mainnet(chain_id: int | None = None, key: str | None = None) -> bool:
    """Is this chain mainnet, according to registry-lab?

    The mainnet guard reads the registry instead of a hand-kept set of chain
    IDs: a chain added there as mainnet is refused here without anyone
    remembering to add its ID to a list in the sidecar.
    """
    try:
        reg = registry()
    except MeshRefused:
        return False
    if key is not None:
        entry = reg.get(key)
        return bool(entry is not None and entry.is_mainnet)
    if chain_id is not None:
        entry = reg.by_chain_id(chain_id)
        return bool(entry is not None and entry.is_mainnet)
    return False


def mainnet_genesis(family: str) -> str | None:
    """The genesis hash of the mainnet chain of a family, from registry-lab."""
    try:
        reg = registry()
    except MeshRefused:
        return None
    for entry in reg.chains(family=family, network="mainnet"):
        if entry.genesis_hash:
            return entry.genesis_hash
    return None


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
    if net is None:
        # a bare family name is not a chain: "bitcoin" with no network is how
        # someone signs on mainnet by accident, so it is refused, never defaulted
        raise MeshRefused(
            "UOL-CHAIN-005",
            "chain %r names no network; a chain is a family plus a network (for example %s-regtest)"
            % (chain, key),
        )
    if (key, net) in _MAP:
        return _MAP[(key, net)]
    raise MeshRefused(
        "UOL-CHAIN-004",
        "rpc-mesh has no chain identity for %s on %s; add it to the registry rather than guessing"
        % (chain, network or "an undeclared network"),
    )


def _family_chain(chain: str, network: str | None):
    """A chain with no identity checks, for the calls that are discovering
    identity themselves (asking a node which network it is). UOL's own guards
    stay the check there; nothing else uses this."""
    from rpcmesh.chains import ChainInfo

    key = chain.lower().split("-", 1)[0]
    family = "evm" if key in ("eth", "bnb", "polygon", "arbitrum", "optimism", "base", "avalanche") else (
        "solana" if key == "sol" else "bitcoin")
    return ChainInfo(key="%s-%s" % (key, network or "any"), family=family, name=key, network=network or "")


def _credentials(url: str):
    """Per-endpoint credentials from UOL_RPC_AUTH, as {"user": ..., "password": ...}.

    A Bitcoin Core node needs them; keeping them in the environment means a .uol
    file never carries a credential. rpc-mesh's transport takes them per endpoint,
    so this only translates the table it already reads.
    """
    import json
    import os

    raw = os.environ.get("UOL_RPC_AUTH")
    if not raw:
        return None
    try:
        value = json.loads(raw).get(url)
    except Exception:  # noqa: BLE001 - a broken table means no credentials, not a crash
        return None
    if not value or ":" not in value:
        return None
    user, password = value.split(":", 1)
    return {"username": user, "password": password}


def mesh_for(chain: str, network: str | None, urls: list, timeout: float = 5.0, verify_identity: bool = True):
    """One Mesh per (chain, network, endpoints): the only place nodes are built."""
    if not AVAILABLE:
        raise MeshRefused("UOL-RPC-012", "rpc-mesh is not available in this build")
    if not urls:
        raise MeshRefused("UOL-RPC-013", "no endpoint configured for %s" % chain)
    # rpc-mesh checks a Solana node's genesis the same way it checks an EVM chain
    # ID or a Bitcoin genesis, for every cluster a registry can name. The one
    # chain it cannot name is a local validator (sol-local): that ledger has a
    # genesis created on first start, so there is no hash to check against, and
    # UOL keeps its own mainnet-genesis refusal for that key alone.
    local_validator = chain.lower().endswith("-local")
    if verify_identity and not local_validator:
        key = mesh_key(chain, network)
        cache_key = (key, tuple(urls), timeout, True)
        if cache_key not in _CACHE:
            try:
                entry = mesh_registry().get(key)
            except Exception:  # noqa: BLE001 - rpc-mesh's ConfigError for an unknown key
                raise MeshRefused(
                    "UOL-CHAIN-004",
                    "registry-lab has no chain %r; add it there rather than guessing" % key,
                ) from None
            _CACHE[cache_key] = _build(entry, urls, timeout)
        return _CACHE[cache_key]
    cache_key = (chain.lower(), network, tuple(urls), timeout, False)
    if cache_key not in _CACHE:
        _CACHE[cache_key] = _build(_family_chain(chain, network), urls, timeout)
    return _CACHE[cache_key]


def _build(chain_info, urls: list, timeout: float):
    """A Mesh whose transports carry the credentials each endpoint needs."""
    from rpcmesh.transport import HttpTransport

    transports = []
    for url in urls:
        creds = _credentials(url) or {}
        transports.append(HttpTransport(url, allow_nonlocal=True, timeout=timeout, **creds))
    # "priority": the first healthy endpoint in the order the operator wrote it,
    # which is what the sidecar's own fallback did and what makes a run
    # reproducible. "fastest" would race two identical nodes and print whichever
    # won, so two runs of the same program could name different sources.
    return Mesh(chain_info, transports, strategy="priority", timeout=timeout)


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
         timeout: float = 5.0, verify_identity: bool = True) -> dict:
    """A read through the mesh: first healthy node, full provenance."""
    mesh = mesh_for(chain, network, urls, timeout, verify_identity)
    result = mesh.call(method, *params)
    provenance, answered_by = _provenance(mesh, urls)
    source = next((p["url"] for p in provenance if p["ok"] and p["url"]), None)
    if source is None and answered_by:
        source = next((u for u in urls if u.split("://", 1)[-1].rstrip("/") == answered_by), answered_by)
    return {"result": result, "source": source or (urls[0] if urls else ""), "provenance": provenance}


def send(chain: str, network: str | None, urls: list, method: str, params: list,
         timeout: float = 10.0) -> dict:
    """Broadcast a signed transaction through the mesh: one node, never re-sent
    after an ambiguous failure. That is rpc-mesh's rule and UOL's."""
    mesh = mesh_for(chain, network, urls, timeout)
    result = mesh.send(method, *params)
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
        "quorum": dict(answer.as_dict(), agreed=len(answer.agreeing), asked=len(answer.answers)),
    }


def status(chain: str, network: str | None, urls: list, timeout: float = 5.0) -> dict:
    """What the mesh thinks of each node: identity, height, breaker state."""
    mesh = mesh_for(chain, network, urls, timeout)
    return {"chain": mesh.chain.key, "nodes": mesh.status()}
