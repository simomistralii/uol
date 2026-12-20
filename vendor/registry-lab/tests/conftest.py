from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[1]
DATA = ROOT / "src" / "registrylab" / "data"
SCHEMA = ROOT / "src" / "registrylab" / "schema"


def read(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


@pytest.fixture(scope="session")
def raw_chains() -> dict[str, dict[str, Any]]:
    return {path.stem: read(path) for path in sorted((DATA / "chains").glob("*.json"))}


@pytest.fixture(scope="session")
def raw_tokens() -> dict[str, dict[str, Any]]:
    return {path.stem: read(path) for path in sorted((DATA / "tokens").glob("*.json"))}


@pytest.fixture(scope="session")
def sources() -> dict[str, Any]:
    return read(DATA / "sources.json")  # type: ignore[no-any-return]


@pytest.fixture
def chain_copy(raw_chains: dict[str, dict[str, Any]]):  # type: ignore[no-untyped-def]
    """A deep copy of one bundled chain, safe to corrupt."""

    def make(key: str) -> dict[str, Any]:
        return copy.deepcopy(raw_chains[key])

    return make


def write_overlay(
    root: Path,
    chains: list[dict[str, Any]] = (),
    tokens: dict[str, list[Any]] | None = None,
    sources: dict[str, Any] | None = None,
) -> Path:  # type: ignore[assignment]
    (root / "chains").mkdir(parents=True, exist_ok=True)
    for chain in chains:
        (root / "chains" / f"{chain['key']}.json").write_text(json.dumps(chain), encoding="utf-8")
    if tokens:
        (root / "tokens").mkdir(exist_ok=True)
        for key, items in tokens.items():
            (root / "tokens" / f"{key}.json").write_text(json.dumps({"chain": key, "tokens": items}), encoding="utf-8")
    if sources:
        (root / "sources.json").write_text(json.dumps(sources), encoding="utf-8")
    return root


ANVIL = {
    "key": "anvil",
    "name": "Local anvil devnet",
    "family": "evm",
    "network": "devnet",
    "parent": None,
    "aliases": ["foundry"],
    "caip2": "eip155:31337",
    "chain_id": 31337,
    "genesis": None,
    "native": {"symbol": "ETH", "name": "Ether", "decimals": 18, "base_unit": "wei"},
    "slip44": None,
    "rpc": [{"url": "http://127.0.0.1:8545", "kind": "local", "label": "anvil"}],
    "bitcoin": None,
    "notes": [],
    "unverified": [],
    "provenance": {},
}
