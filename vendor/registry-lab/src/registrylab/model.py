"""What a chain, a token and a citation are, as frozen dataclasses.

The JSON files in ``data/`` are the registry; these classes are only the typed
view of them. ``Chain.from_dict`` does no checking of its own beyond types:
``registrylab.validate`` is where a file is judged, so the same rules apply to
the bundled data and to any overlay directory you add.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import asdict, dataclass, field
from typing import Any

BITCOIN = "bitcoin"
EVM = "evm"
SOLANA = "solana"
FAMILIES = (BITCOIN, EVM, SOLANA)
NETWORKS = ("mainnet", "testnet", "devnet")
RPC_KINDS = ("public", "local")


@dataclass(frozen=True)
class Citation:
    """One source that states a fact, and the exact text in it that does."""

    source: str
    quote: str


@dataclass(frozen=True)
class Unverified:
    field: str
    why: str


@dataclass(frozen=True)
class Genesis:
    number: int
    hash: str


@dataclass(frozen=True)
class Native:
    symbol: str
    name: str
    decimals: int
    base_unit: str


@dataclass(frozen=True)
class Endpoint:
    url: str
    kind: str
    label: str = ""


@dataclass(frozen=True)
class GenesisHeader:
    version: int
    prev_hash: str
    merkle_root: str
    time: int
    bits: int
    nonce: int


@dataclass(frozen=True)
class BitcoinParams:
    """Bitcoin-family parameters, named after the chainparams.cpp fields they come from."""

    chain_name: str
    p2pkh: int
    p2sh: int
    p2sh2: int | None
    wif: int
    xpub: str
    xprv: str
    bech32_hrp: str | None
    rpc_port: int
    genesis_header: GenesisHeader


@dataclass(frozen=True)
class IdentityCheck:
    """A read-only JSON-RPC call whose answer says which chain a node serves.

    ``field`` names the key to read when the result is an object (a block, or
    ``getblockchaininfo``); ``None`` means the result itself is the value.
    """

    method: str
    params: tuple[Any, ...]
    expect: str
    field: str | None = None
    what: str = ""

    def matches(self, result: Any) -> bool:
        value = result.get(self.field) if self.field and isinstance(result, Mapping) else result
        if self.method == "eth_chainId":
            try:
                return isinstance(value, str) and int(value, 16) == int(self.expect, 16)
            except ValueError:
                return False
        if not isinstance(value, str):
            return False
        if self.expect.startswith("0x") or self.method == "getblockhash":
            return value.lower() == self.expect.lower()
        return value == self.expect  # Base58 and chain names are case-sensitive

    def request(self, request_id: int = 1) -> dict[str, Any]:
        """The JSON-RPC 2.0 request body for this check."""
        return {"jsonrpc": "2.0", "id": request_id, "method": self.method, "params": list(self.params)}


@dataclass(frozen=True)
class Chain:
    key: str
    name: str
    family: str
    network: str
    parent: str | None
    aliases: tuple[str, ...]
    caip2: str
    chain_id: int | None
    genesis: Genesis | None
    native: Native
    slip44: int | None
    rpc: tuple[Endpoint, ...]
    bitcoin: BitcoinParams | None = None
    notes: tuple[str, ...] = ()
    unverified: tuple[Unverified, ...] = ()
    provenance: Mapping[str, tuple[Citation, ...]] = field(default_factory=dict)

    @property
    def genesis_hash(self) -> str | None:
        """Hash of block 0, or None when the registry could not pin it."""
        return self.genesis.hash if self.genesis and self.genesis.number == 0 else None

    @property
    def is_mainnet(self) -> bool:
        return self.network == "mainnet"

    def rpc_urls(self, kind: str | None = None) -> list[str]:
        """Endpoint URLs in preference order, optionally only ``public`` or ``local`` ones."""
        if kind is not None and kind not in RPC_KINDS:
            raise ValueError(f"kind must be one of {', '.join(RPC_KINDS)}, not {kind!r}")
        return [endpoint.url for endpoint in self.rpc if kind is None or endpoint.kind == kind]

    def identity_checks(self) -> list[IdentityCheck]:
        """The calls that prove a node serves this chain, strongest first.

        Every check is read-only. Ask all of them: a genesis hash alone is not
        enough where two chains share one (Ethereum and Ethereum Classic,
        Avalanche and Fuji), and a chain ID alone is just a number anyone can
        configure.
        """
        checks: list[IdentityCheck] = []
        if self.family == EVM:
            if self.chain_id is not None:
                checks.append(IdentityCheck("eth_chainId", (), hex(self.chain_id), what="chain ID (EIP-155)"))
            if self.genesis is not None:
                checks.append(
                    IdentityCheck(
                        "eth_getBlockByNumber",
                        (hex(self.genesis.number), False),
                        self.genesis.hash,
                        field="hash",
                        what=f"hash of block {self.genesis.number}",
                    )
                )
        elif self.family == BITCOIN:
            if self.genesis is not None:
                checks.append(IdentityCheck("getblockhash", (0,), self.genesis.hash, what="genesis block hash"))
            if self.bitcoin is not None:
                checks.append(
                    IdentityCheck("getblockchaininfo", (), self.bitcoin.chain_name, field="chain", what="network name")
                )
        elif self.family == SOLANA and self.genesis is not None:
            checks.append(IdentityCheck("getGenesisHash", (), self.genesis.hash, what="genesis hash"))
        return checks

    def is_unverified(self, name: str) -> bool:
        return any(item.field == name for item in self.unverified)

    def to_dict(self) -> dict[str, Any]:
        """The chain as plain JSON-ready data, in the same shape as its data file."""
        data = asdict(self)
        data["aliases"] = list(self.aliases)
        data["rpc"] = [asdict(endpoint) for endpoint in self.rpc]
        data["notes"] = list(self.notes)
        data["unverified"] = [asdict(item) for item in self.unverified]
        data["provenance"] = {key: [asdict(c) for c in cites] for key, cites in self.provenance.items()}
        return data

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> Chain:
        genesis = data.get("genesis")
        bitcoin = data.get("bitcoin")
        return cls(
            key=data["key"],
            name=data["name"],
            family=data["family"],
            network=data["network"],
            parent=data.get("parent"),
            aliases=tuple(data.get("aliases", ())),
            caip2=data["caip2"],
            chain_id=data.get("chain_id"),
            genesis=Genesis(**genesis) if genesis else None,
            native=Native(**data["native"]),
            slip44=data.get("slip44"),
            rpc=tuple(Endpoint(**endpoint) for endpoint in data.get("rpc", ())),
            bitcoin=(
                BitcoinParams(**{**bitcoin, "genesis_header": GenesisHeader(**bitcoin["genesis_header"])})
                if bitcoin
                else None
            ),
            notes=tuple(data.get("notes", ())),
            unverified=tuple(Unverified(**item) for item in data.get("unverified", ())),
            provenance={key: tuple(Citation(**c) for c in cites) for key, cites in data.get("provenance", {}).items()},
        )


@dataclass(frozen=True)
class Token:
    chain: str
    symbol: str
    name: str
    standard: str
    address: str
    decimals: int
    issuer: str = ""
    unverified: tuple[Unverified, ...] = ()
    provenance: Mapping[str, tuple[Citation, ...]] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["unverified"] = [asdict(item) for item in self.unverified]
        data["provenance"] = {key: [asdict(c) for c in cites] for key, cites in self.provenance.items()}
        return data

    @classmethod
    def from_dict(cls, chain: str, data: Mapping[str, Any]) -> Token:
        return cls(
            chain=chain,
            symbol=data["symbol"],
            name=data["name"],
            standard=data["standard"],
            address=data["address"],
            decimals=data["decimals"],
            issuer=data.get("issuer", ""),
            unverified=tuple(Unverified(**item) for item in data.get("unverified", ())),
            provenance={key: tuple(Citation(**c) for c in cites) for key, cites in data.get("provenance", {}).items()},
        )


@dataclass(frozen=True)
class Source:
    id: str
    kind: str
    title: str
    url: str
    repo: str = ""
    commit: str = ""
    path: str = ""
    raw: str = ""
    retrieved: str = ""
