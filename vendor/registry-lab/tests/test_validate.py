"""Each rule catches the mistake it exists for: corrupt a good file, expect a named problem."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

import pytest

from registrylab.validate import check_chain, check_registry, check_tokens

Mutation = Callable[[dict[str, Any]], None]


def set_path(path: str, value: Any) -> Mutation:
    def apply(body: dict[str, Any]) -> None:
        *parents, last = path.split(".")
        node = body
        for part in parents:
            node = node[part]
        node[last] = value

    return apply


def delete(path: str) -> Mutation:
    def apply(body: dict[str, Any]) -> None:
        *parents, last = path.split(".")
        node = body
        for part in parents:
            node = node[part]
        del node[last]

    return apply


CASES: list[tuple[str, Mutation, str]] = [
    ("bitcoin", set_path("bitcoin.genesis_header.nonce", 1), "genesis header hashes to"),
    ("bitcoin", set_path("genesis.hash", "00" * 32), "genesis header hashes to"),
    ("bitcoin", set_path("caip2", "bip122:000000000019d6689c085ae165831e94"), "CAIP-2 gives"),
    ("bitcoin", set_path("bitcoin.p2pkh", 256), "version byte"),
    ("bitcoin", set_path("bitcoin.p2sh2", "five"), "p2sh2 must be"),
    ("bitcoin", set_path("bitcoin.xpub", "0488B21E"), "4 bytes of lowercase hex"),
    ("bitcoin", set_path("bitcoin.bech32_hrp", "BC"), "bech32_hrp"),
    ("bitcoin", set_path("bitcoin.rpc_port", 70000), "TCP port"),
    ("bitcoin", set_path("bitcoin.genesis_header.prev_hash", "zz"), "wrong type"),
    ("bitcoin", delete("bitcoin.wif"), "bitcoin needs exactly"),
    ("bitcoin", delete("bitcoin.genesis_header.bits"), "genesis_header needs exactly"),
    ("bitcoin", set_path("genesis", None), "needs one"),
    ("bitcoin", set_path("chain_id", 1), "only EVM chains have a chain_id"),
    ("ethereum", set_path("bitcoin", {}), "only bitcoin-family chains"),
    ("ethereum", set_path("chain_id", 0), "positive integer chain_id"),
    ("ethereum", set_path("chain_id", True), "positive integer chain_id"),
    ("ethereum", set_path("caip2", "eip155:01"), "CAIP-2 gives"),
    ("ethereum", set_path("caip2", 1), "caip2 must be a string"),
    ("ethereum", set_path("genesis.hash", "0xD4E5" + "0" * 60), "0x and 64 lowercase hex"),
    ("ethereum", set_path("genesis.number", -1), "non-negative"),
    ("ethereum", set_path("genesis", {"hash": "0x"}), "exactly number and hash"),
    ("ethereum", set_path("family", "cosmos"), "family must be one of"),
    ("ethereum", set_path("network", "prod"), "network must be one of"),
    ("ethereum", set_path("key", "Ethereum"), "lowercase letters"),
    ("ethereum", set_path("aliases", ["ETH"]), "aliases must be"),
    ("ethereum", set_path("parent", "ethereum"), "parent must be another chain"),
    ("ethereum", set_path("native.decimals", 99), "decimals must be an integer"),
    ("ethereum", delete("native.base_unit"), "native needs exactly"),
    ("ethereum", set_path("slip44", -1), "slip44 must be"),
    ("ethereum", set_path("rpc", "https://x"), "rpc must be a list"),
    ("ethereum", set_path("rpc", [{"url": "http://ethereum-rpc.publicnode.com", "kind": "public"}]), "must use https"),
    ("ethereum", set_path("rpc", [{"url": "https://10.0.0.1", "kind": "local"}]), "must use http on 127.0.0.1"),
    ("ethereum", set_path("rpc", [{"url": "https://a b", "kind": "public"}]), "must use https"),
    ("ethereum", set_path("rpc", [{"url": "https://x", "kind": "vip"}]), "rpc kind must be"),
    ("ethereum", set_path("rpc", [{"url": "https://x"}]), "rpc entries need url and kind"),
    ("ethereum", set_path("rpc", [{"url": "https://x", "kind": "public"}] * 2), "listed twice"),
    ("ethereum", set_path("notes", "one note"), "notes must be a list"),
    ("ethereum", set_path("unverified", [{"field": "x"}]), "exactly field and why"),
    ("ethereum", set_path("unverified", {}), "unverified must be a list"),
    ("ethereum", set_path("provenance", []), "provenance must be an object"),
    ("ethereum", set_path("provenance.chain_id", []), "non-empty list"),
    ("ethereum", set_path("provenance.chain_id", [{"source": "geth-config"}]), "exactly source and quote"),
    ("ethereum", set_path("provenance.chain_id", [{"source": "geth-config", "quote": " "}]), "empty quote"),
    ("ethereum", set_path("provenance.chain_id", [{"source": "nowhere", "quote": "1"}]), "unknown source 'nowhere'"),
    ("ethereum", set_path("extra", 1), "unknown keys extra"),
    ("ethereum", delete("native"), "missing native"),
    ("solana", set_path("genesis.hash", "5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp"), "Base58 for 32 bytes"),
    ("solana", set_path("genesis.hash", "0OIl" * 11), "Base58 for 32 bytes"),
]


@pytest.mark.parametrize(("key", "mutate", "expected"), CASES, ids=[f"{k}:{e}" for k, _, e in CASES])
def test_mutation_is_caught(chain_copy, sources: dict[str, Any], key: str, mutate: Mutation, expected: str) -> None:  # type: ignore[no-untyped-def]
    body = chain_copy(key)
    assert check_chain(body, sources=sources) == []
    mutate(body)
    problems = check_chain(body, sources=sources)
    assert any(expected in problem for problem in problems), problems


@pytest.mark.parametrize("fact", ["chain_id", "genesis.hash", "native.symbol", "slip44", "rpc"])
def test_strict_mode_wants_a_citation_or_an_admission(chain_copy, sources: dict[str, Any], fact: str) -> None:  # type: ignore[no-untyped-def]
    body = chain_copy("polygon")
    del body["provenance"][fact]
    assert check_chain(body, sources=sources) == []
    assert any(f"{fact} is neither cited" in p for p in check_chain(body, sources=sources, strict=True))
    body["unverified"].append({"field": fact, "why": "for this test"})
    assert check_chain(body, sources=sources, strict=True) == []


def test_strict_mode_and_a_missing_genesis(chain_copy, sources: dict[str, Any]) -> None:  # type: ignore[no-untyped-def]
    body = chain_copy("arbitrum")
    body["genesis"] = None
    body["unverified"] = []
    assert any("genesis.hash is not listed" in p for p in check_chain(body, sources=sources, strict=True))


def test_non_object_entries() -> None:
    assert check_chain([]) == ["chain entry must be an object"]
    assert check_tokens("x", "evm", {}) == ["tokens on 'x': tokens must be a list"]
    assert check_tokens("x", "evm", [1])[0].endswith("each token needs symbol, name, standard, address, decimals")


TOKEN = {
    "symbol": "USDC",
    "name": "USD Coin",
    "standard": "erc20",
    "address": "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48",
    "decimals": 6,
}


@pytest.mark.parametrize(
    ("family", "change", "expected"),
    [
        ("evm", {"address": "0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48"}, "EIP-55"),
        ("evm", {"address": "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB4"}, "EIP-55"),
        ("evm", {"address": "0xA0b86991C6218b36c1d19D4a2e9Eb0cE3606eB48"}, "EIP-55"),
        ("evm", {"standard": "spl"}, "does not exist on a evm chain"),
        ("evm", {"decimals": -1}, "decimals must be"),
        ("evm", {"colour": "blue"}, "unknown keys colour"),
        ("evm", {"provenance": {"address": [{"source": "x", "quote": "y"}]}}, "unknown source 'x'"),
        ("solana", {"standard": "spl", "address": "EPjFWdd5AufqSSqeM2qN1xzybapC8G4w"}, "Base58 for 32 bytes"),
    ],
)
def test_token_rules(family: str, change: dict[str, Any], expected: str) -> None:
    problems = check_tokens("c", family, [{**TOKEN, **change}], sources={})
    assert any(expected in p for p in problems), problems


def test_token_duplicates_and_strict_citation() -> None:
    twice = check_tokens("c", "evm", [TOKEN, {**TOKEN, "symbol": "USDC2"}, {**TOKEN, "address": TOKEN["address"]}])
    assert any("address listed twice" in p for p in twice)
    assert any("symbol listed twice" in p for p in twice)
    assert any("not cited" in p for p in check_tokens("c", "evm", [TOKEN], strict=True))
    assert check_tokens("c", "evm", [TOKEN]) == []


def test_registry_rules(chain_copy) -> None:  # type: ignore[no-untyped-def]
    eth, sepolia = chain_copy("ethereum"), chain_copy("ethereum-sepolia")
    assert check_registry([eth, sepolia]) == []
    sepolia["parent"] = "ghost"
    assert check_registry([eth, sepolia]) == ["chain 'ethereum-sepolia': parent 'ghost' is not in the registry"]
    assert check_registry([sepolia]) != []
