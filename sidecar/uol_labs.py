"""Adapters to the published lab packages.

UOL does not reimplement what the labs already do. Each adapter imports the
package if it is installed, and returns None when it is not, so the sidecar
keeps working on a bare Python install. When an adapter and the built-in
implementation disagree, the caller refuses the derivation instead of picking a
winner silently: a disagreement about an address is a bug, not a preference.

Installed packages and versions are pinned in requirements.lock. curvecheck is
not installed but vendored (vendor/curvecheck, pinned in vendor/VENDOR.md), and
imported from there the way the sidecar imports rpc-mesh and indexer-lab.
"""

from __future__ import annotations

import os
import re
import sys

_HERE = os.path.dirname(os.path.abspath(__file__))
_VENDOR = os.path.abspath(os.path.join(_HERE, "..", "vendor"))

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

# curvecheck: the SafeCurves criteria, the X9.62 seed derivation and the cost of
# the best known attack, for the curves it carries. Vendored, so it is always
# here unless the directory was removed.
_CURVECHECK_SRC = os.path.join(_VENDOR, "curvecheck", "src")
if os.path.isdir(_CURVECHECK_SRC) and _CURVECHECK_SRC not in sys.path:
    sys.path.insert(0, _CURVECHECK_SRC)
try:  # pragma: no cover
    import curvecheck
    from curvecheck import verdict as _cc_verdict
    from curvecheck.curves import order_is_prime as _cc_order_is_prime

    CURVECHECK_VERSION = getattr(curvecheck, "__version__", "unknown")
except Exception:  # noqa: BLE001
    curvecheck = None
    _cc_verdict = None
    _cc_order_is_prime = None
    CURVECHECK_VERSION = None


def _vendored_commit(name: str) -> str | None:
    """The commit vendor/VENDOR.md pins `name` at: the one place a pin is written."""
    try:
        with open(os.path.join(_VENDOR, "VENDOR.md"), encoding="utf-8") as fh:
            text = fh.read()
    except OSError:
        return None
    row = re.search(r"^\| `%s/` \|[^\n]*?`([0-9a-f]{7,40})`" % re.escape(name), text, re.M)
    return row.group(1) if row else None


CURVECHECK_COMMIT = _vendored_commit("curvecheck") if curvecheck is not None else None
#: what an audit that ran through curvecheck reports as its backend
CURVECHECK_BACKEND = (
    "curvecheck %s @ %s" % (CURVECHECK_VERSION, (CURVECHECK_COMMIT or "unpinned")[:7])
    if curvecheck is not None else None
)

#: UOL's curve key -> curvecheck's name. curvecheck also carries P-384 and P-521,
#: which UOL does not sign with; it does not carry BN254 or BLS12-381.
CURVECHECK_NAMES = {"secp256k1": "secp256k1", "p256": "P-256", "ed25519": "Ed25519", "curve25519": "Curve25519"}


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
        "curvecheck": CURVECHECK_BACKEND,  # vendored: vendor/curvecheck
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


def curvecheck_curve(key: str):
    """curvecheck's own parameter set for a UOL curve key, or None.

    None when curvecheck is missing or does not carry the curve; the caller then
    reports the built-in audit alone and says so in its backend.
    """
    if curvecheck is None:
        return None
    name = CURVECHECK_NAMES.get(key)
    if name is None:
        return None
    return curvecheck.resolve(name)


def curvecheck_audit(curve) -> dict:
    """Run curvecheck's whole verdict on one of its `Curve` values.

    The curve is normally curvecheck's own (`curvecheck_curve`); a test passes a
    deliberately broken copy (`dataclasses.replace`) to show both audits flag it.
    The answer is curvecheck's own report, plus the two values UOL compares that
    the report holds only inside a check: whether n is prime, and the embedding
    degree of its own search.
    """
    verdict = _cc_verdict.build(curve).to_dict()
    published = curvecheck.CURVES.get(curve.name)
    verdict["published_parameters"] = published is not None and published == curve
    verdict["order_is_prime"] = _cc_order_is_prime(curve)
    verdict["parameters"] = {"p": curve.p, "n": curve.n, "h": curve.h, "a": curve.a, "b": curve.b,
                             "shape": curve.shape}
    verdict["backend"] = CURVECHECK_BACKEND
    return verdict
