"""registry-lab: one checked registry of chains, tokens and ABIs, with a source for every fact.

    from registrylab import load
    reg = load()
    reg.chain("polygon").chain_id          # 137
    reg.chain("solana").genesis_hash       # '5eykt4Us...'
    reg.token("base", "USDC").address
    reg.abi("erc20")

No network access, no dependencies. See README.md for the data format.
"""

from __future__ import annotations

from registrylab.model import (
    BITCOIN,
    EVM,
    FAMILIES,
    SOLANA,
    BitcoinParams,
    Chain,
    Citation,
    Endpoint,
    Genesis,
    IdentityCheck,
    Native,
    Source,
    Token,
    Unverified,
)
from registrylab.registry import Registry, RegistryError, load

__version__ = "0.1.0"

__all__ = [
    "BITCOIN",
    "EVM",
    "FAMILIES",
    "SOLANA",
    "BitcoinParams",
    "Chain",
    "Citation",
    "Endpoint",
    "Genesis",
    "IdentityCheck",
    "Native",
    "Registry",
    "RegistryError",
    "Source",
    "Token",
    "Unverified",
    "__version__",
    "load",
]
