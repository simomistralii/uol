"""Load the bundled data, lay your own files over it, and look things up.

    >>> from registrylab import load
    >>> reg = load()
    >>> reg.chain("eth").chain_id
    1
    >>> reg.by_chain_id(137).key
    'polygon'

Loading never touches the network. Every file is checked by
``registrylab.validate`` on the way in, so a registry you hold has passed the
same rules as the one the tests check, overlays included.
"""

from __future__ import annotations

import json
import sys
from collections.abc import Iterator, Mapping
from importlib import resources

if sys.version_info >= (3, 11):
    from importlib.resources.abc import Traversable
else:  # pragma: no cover - Python 3.10
    from importlib.abc import Traversable
from pathlib import Path
from typing import Any

from registrylab.model import Chain, Source, Token
from registrylab.validate import check_chain, check_registry, check_tokens


class RegistryError(ValueError):
    """A data file broke a rule. The message lists every problem found."""

    def __init__(self, problems: list[str]):
        self.problems = problems
        super().__init__("\n".join(problems))


def _data_root() -> Traversable:
    return resources.files("registrylab") / "data"


def _read_json(item: Traversable | Path) -> Any:
    try:
        return json.loads(item.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise RegistryError([f"{item.name}: not valid JSON ({exc.msg}, line {exc.lineno})"]) from None


def _json_files(folder: Traversable | Path) -> list[Traversable | Path]:
    if not folder.is_dir():
        return []
    return sorted((item for item in folder.iterdir() if item.name.endswith(".json")), key=lambda i: i.name)


class Registry:
    """An immutable set of chains, tokens, ABIs and the sources behind them."""

    def __init__(
        self,
        chains: Mapping[str, Mapping[str, Any]],
        tokens: Mapping[str, list[Mapping[str, Any]]],
        abis: Mapping[str, Mapping[str, Any]],
        sources: Mapping[str, Mapping[str, Any]],
    ):
        self._raw_chains = dict(chains)
        self._raw_tokens = {key: list(value) for key, value in tokens.items()}
        self._abis = dict(abis)
        self._sources = {sid: Source(id=sid, **body) for sid, body in sources.items()}
        self._chains = {key: Chain.from_dict(body) for key, body in self._raw_chains.items()}
        self._names: dict[str, str] = {}
        for chain in self._chains.values():
            for name in (chain.key, *chain.aliases):
                self._names[name] = chain.key
        self._tokens = {
            key: [Token.from_dict(key, body) for body in bodies] for key, bodies in self._raw_tokens.items()
        }

    # ------------------------------------------------------------------ chains

    def chain(self, name: str) -> Chain:
        """The chain called *name*: its key or an alias, any case, surrounding spaces ignored."""
        key = self._names.get(name.strip().lower())
        if key is None:
            raise KeyError(f"unknown chain {name!r}; known: {', '.join(sorted(self._chains))}")
        return self._chains[key]

    def get(self, name: str) -> Chain | None:
        key = self._names.get(name.strip().lower())
        return self._chains[key] if key else None

    def chains(self, *, family: str | None = None, network: str | None = None) -> list[Chain]:
        """All chains, mainnets first, then in key order; optionally only one family or network."""
        found = [
            chain
            for chain in self._chains.values()
            if (family is None or chain.family == family) and (network is None or chain.network == network)
        ]
        return sorted(found, key=lambda c: (not c.is_mainnet, c.family, c.key))

    def by_chain_id(self, chain_id: int | str) -> Chain:
        """The EVM chain with this EIP-155 chain ID (an int, or a 0x hex string as eth_chainId returns)."""
        wanted = int(chain_id, 16) if isinstance(chain_id, str) else chain_id
        for chain in self._chains.values():
            if chain.chain_id == wanted:
                return chain
        raise KeyError(f"no chain with chain ID {wanted}")

    def by_caip2(self, caip2: str) -> Chain:
        for chain in self._chains.values():
            if chain.caip2 == caip2.strip():
                return chain
        raise KeyError(f"no chain with CAIP-2 id {caip2!r}")

    def by_genesis(self, genesis_hash: str) -> list[Chain]:
        """Every chain whose block 0 has this hash. More than one is possible: see Avalanche and Fuji."""
        wanted = genesis_hash.strip()
        wanted_lower = wanted.lower()
        return [
            chain
            for chain in self.chains()
            if chain.genesis_hash is not None
            and (chain.genesis_hash == wanted if chain.family == "solana" else chain.genesis_hash == wanted_lower)
        ]

    def identify(self, *, chain_id: int | str | None = None, genesis_hash: str | None = None) -> list[Chain]:
        """The registered chains consistent with what a node reported.

        Give whatever you have. A chain ID narrows EVM chains, a genesis hash
        narrows any family, and both together are what ``identity_checks``
        asks for. An empty list means the node serves a chain the registry
        does not know (or lies about one).
        """
        found = self.chains()
        if chain_id is not None:
            wanted = int(chain_id, 16) if isinstance(chain_id, str) else chain_id
            found = [c for c in found if c.chain_id == wanted]
        if genesis_hash is not None:
            matching = {c.key for c in self.by_genesis(genesis_hash)}
            found = [c for c in found if c.key in matching]
        return found

    # ------------------------------------------------------------------ tokens, ABIs, sources

    def tokens(self, chain: str) -> list[Token]:
        return list(self._tokens.get(self.chain(chain).key, []))

    def token(self, chain: str, symbol_or_address: str) -> Token:
        """A token on *chain* by symbol (any case) or by address (any case for EVM)."""
        wanted = symbol_or_address.strip()
        for token in self.tokens(chain):
            if token.symbol.lower() == wanted.lower():
                return token
            if token.address == wanted or (token.address.startswith("0x") and token.address.lower() == wanted.lower()):
                return token
        raise KeyError(f"no token {wanted!r} on {self.chain(chain).key}")

    def abi_names(self) -> list[str]:
        return sorted(self._abis)

    def abi(self, name: str) -> list[dict[str, Any]]:
        """A standard ABI (erc20, erc165, erc721, erc1155) as the JSON ABI list a Web3 library takes."""
        try:
            entries = self._abis[name.strip().lower().replace("-", "")]["abi"]
        except KeyError:
            raise KeyError(f"unknown ABI {name!r}; known: {', '.join(self.abi_names())}") from None
        return [{k: v for k, v in entry.items() if k != "interface"} for entry in entries]

    def abi_document(self, name: str) -> dict[str, Any]:
        """The ABI file as shipped, with its source and the interface each entry belongs to."""
        copied: dict[str, Any] = json.loads(json.dumps(self._abis[name]))
        return copied

    def source(self, source_id: str) -> Source:
        return self._sources[source_id]

    def sources(self) -> list[Source]:
        return [self._sources[key] for key in sorted(self._sources)]

    # ------------------------------------------------------------------ export

    def export(self) -> dict[str, Any]:
        """Everything, as one JSON-ready document, for programs that are not Python."""
        from registrylab import __version__

        return {
            "format": "registry-lab/1",
            "version": __version__,
            "chains": [self._raw_chains[c.key] for c in self.chains()],
            "tokens": {key: {"chain": key, "tokens": value} for key, value in sorted(self._raw_tokens.items())},
            "abis": {key: self._abis[key] for key in sorted(self._abis)},
            "sources": {s.id: self._raw_source(s.id) for s in self.sources()},
        }

    def _raw_source(self, source_id: str) -> dict[str, Any]:
        source = self._sources[source_id]
        return {k: v for k, v in vars(source).items() if k != "id" and v != ""}

    def __len__(self) -> int:
        return len(self._chains)

    def __contains__(self, name: object) -> bool:
        return isinstance(name, str) and name.strip().lower() in self._names

    def __iter__(self) -> Iterator[Chain]:
        return iter(self.chains())


def _collect(
    root: Traversable | Path,
    chains: dict[str, dict[str, Any]],
    tokens: dict[str, list[Any]],
    abis: dict[str, Any],
    sources: dict[str, Any],
) -> None:
    sources_file = root / "sources.json"
    if sources_file.is_file():
        extra = _read_json(sources_file)
        if not isinstance(extra, dict):
            raise RegistryError([f"{root}/sources.json: must be an object of sources"])
        sources.update(extra)
    for item in _json_files(root / "chains"):
        body = _read_json(item)
        if not isinstance(body, dict) or "key" not in body:
            raise RegistryError([f"{item.name}: a chain file must be an object with a key"])
        if item.name != f"{body['key']}.json":
            raise RegistryError([f"{item.name}: file name must be the chain key ({body['key']}.json)"])
        chains[body["key"]] = body
    for item in _json_files(root / "tokens"):
        body = _read_json(item)
        if not isinstance(body, dict) or set(body) != {"chain", "tokens"}:
            raise RegistryError([f"{item.name}: a token file is an object with chain and tokens"])
        tokens[body["chain"]] = body["tokens"]
    for item in _json_files(root / "abis"):
        body = _read_json(item)
        if not isinstance(body, dict) or not isinstance(body.get("abi"), list):
            raise RegistryError([f"{item.name}: an ABI file is an object with an abi list"])
        abis[item.name[: -len(".json")]] = body


def load(*overlays: str | Path, bundled: bool = True, strict: bool | None = None) -> Registry:
    """The registry: the bundled data, then each overlay directory in order.

    An overlay is a directory shaped like the bundled ``data/`` folder
    (``chains/*.json``, ``tokens/*.json``, ``abis/*.json``, ``sources.json``),
    every part optional. A chain with an existing key replaces it whole;
    tokens replace that chain's token list. ``strict`` (on by default only
    when there are no overlays) requires every fact to be cited.
    """
    chains: dict[str, dict[str, Any]] = {}
    tokens: dict[str, list[Any]] = {}
    abis: dict[str, Any] = {}
    sources: dict[str, Any] = {}
    if bundled:
        _collect(_data_root(), chains, tokens, abis, sources)
    for overlay in overlays:
        path = Path(overlay)
        if not path.is_dir():
            raise RegistryError([f"overlay {str(path)!r} is not a directory"])
        _collect(path, chains, tokens, abis, sources)
    strict = (not overlays and bundled) if strict is None else strict
    problems: list[str] = []
    for body in chains.values():
        problems += check_chain(body, sources=sources, strict=strict)
    if not problems:
        problems += check_registry(chains.values())
    for key, token_list in tokens.items():
        if key not in chains:
            problems.append(f"tokens/{key}.json: no chain {key!r} in the registry")
            continue
        problems += check_tokens(key, chains[key]["family"], token_list, sources=sources, strict=strict)
    if problems:
        raise RegistryError(problems)
    return Registry(chains, tokens, abis, sources)
