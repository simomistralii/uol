"""Adapters to the published lab packages.

UOL does not reimplement what the labs already do. Each adapter imports the
package if it is installed, and returns None when it is not, so the sidecar
keeps working on a bare Python install. When an adapter and the built-in
implementation disagree, the caller refuses the derivation instead of picking a
winner silently: a disagreement about an address is a bug, not a preference.

Installed packages and versions are pinned in requirements.lock.
"""

from __future__ import annotations

# hd-wallet-lab (module hdw): BIP-39/32/44/84 + SLIP-0010 derivation
try:  # pragma: no cover - import guard
    import hdw

    HDW_VERSION = getattr(hdw, "__version__", "installed")
except Exception:  # noqa: BLE001
    hdw = None
    HDW_VERSION = None

# chainlab: chain parameters (decimals, symbol, chain id, network)
try:  # pragma: no cover
    import chainlab

    CHAINLAB_VERSION = getattr(chainlab, "__version__", "installed")
except Exception:  # noqa: BLE001
    chainlab = None
    CHAINLAB_VERSION = None

# np-lab (module nplab) and ecdlp-lab (module ecdlp): Phase 4 agents use these;
# they are imported here so the environment is proven, not assumed.
try:  # pragma: no cover
    import nplab

    NPLAB_VERSION = getattr(nplab, "__version__", "installed")
except Exception:  # noqa: BLE001
    nplab = None
    NPLAB_VERSION = None

try:  # pragma: no cover
    import ecdlp

    ECDLP_VERSION = getattr(ecdlp, "__version__", "installed")
except Exception:  # noqa: BLE001
    ecdlp = None
    ECDLP_VERSION = None

try:  # pragma: no cover
    import watchlab

    WATCHLAB_VERSION = getattr(watchlab, "__version__", "installed")
except Exception:  # noqa: BLE001
    watchlab = None
    WATCHLAB_VERSION = None

try:  # pragma: no cover
    import pcc

    PCC_VERSION = getattr(pcc, "__version__", "installed")
except Exception:  # noqa: BLE001
    pcc = None
    PCC_VERSION = None


# chain -> (lab chain name, default path). hd-wallet-lab separates legacy
# Bitcoin (btc) from segwit (btc-segwit); UOL's btc is BIP-84, so segwit.
_LAB_CHAIN = {
    "btc": "btc-segwit",
    "eth": "eth",
    "bnb": "eth",
    "polygon": "eth",
    "sol": "sol",
}

# chainlab keys differ from UOL chain names
_CHAINLAB_KEY = {"btc": "bitcoin", "eth": "ethereum", "bnb": "bnb", "polygon": "ethereum", "sol": "solana"}


def status() -> dict:
    return {
        "hd-wallet-lab": HDW_VERSION,
        "chainlab": CHAINLAB_VERSION,
        "np-hard-lab": NPLAB_VERSION,
        "ecdlp-lab": ECDLP_VERSION,
        "watchlab": WATCHLAB_VERSION,
        "pcc-lab": PCC_VERSION,
        "curvecheck": None,  # not published on PyPI as of this build
    }


def derive(mnemonic: str, chain: str, path: str | None = None, passphrase: str = "") -> dict | None:
    """Derive one account through hd-wallet-lab, or return None if unavailable."""
    if hdw is None:
        return None
    # chains are family-network keys ("btc-regtest"); the lab knows families
    family = chain.split("-", 1)[0]
    lab_chain = _LAB_CHAIN.get(family)
    if lab_chain is None:
        return None
    # a caller-supplied legacy path must use the legacy chain entry
    if family == "btc" and path and path.lstrip("m/").startswith("44'"):
        lab_chain = "btc"
    wallet = hdw.Wallet(mnemonic, passphrase)
    key = wallet.derived(lab_chain, path) if path else wallet.derived(lab_chain)
    return {
        "chain": chain,
        "path": key.path,
        "address": key.address,
        "public_key": key.public_key,
        "backend": "hd-wallet-lab %s" % (HDW_VERSION or ""),
    }


def chain_params(chain: str) -> dict | None:
    """Decimals, unit and chain id from chainlab, or None if unavailable."""
    if chainlab is None:
        return None
    key = _CHAINLAB_KEY.get(chain)
    if key is None:
        return None
    try:
        spec = chainlab.get_chain_spec(key)
    except Exception:  # noqa: BLE001
        return None
    return {"decimals": spec.decimals, "unit": spec.symbol, "chain_id": spec.chain_id, "network": spec.network}
