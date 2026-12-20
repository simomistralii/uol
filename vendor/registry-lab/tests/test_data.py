"""The bundled data: every fact re-derived where it can be, cited where it cannot."""

from __future__ import annotations

from typing import Any

import jsonschema
import pytest

from registrylab import load
from registrylab.encoding import bitcoin_header_hash, is_eip55, is_solana_hash
from registrylab.validate import CITED_FACTS, check_chain, expected_caip2

from .conftest import SCHEMA, read

# Values checked here against an independent statement: the CAIP-2 namespace
# documents give these prefixes for these chains, and they must agree with the
# genesis hashes the client sources give.
CAIP2_DOCUMENTED = {
    "bitcoin": "bip122:000000000019d6689c085ae165831e93",
    "bitcoin-testnet3": "bip122:000000000933ea01ad0ee984209779ba",
    "litecoin": "bip122:12a765e31ffd4059bada1e25190f6e98",
    "litecoin-testnet": "bip122:4966625a4b2851d9fdee139e56211a0d",
    "dogecoin": "bip122:1a91e3dace36e2be3bf030a65679fe82",
    "dogecoin-testnet": "bip122:bb0a78264637406b6360aad926284d54",
    "solana": "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp",
    "solana-devnet": "solana:EtWTRABZaYq6iMfeYKouRu166VU2xqa1",
    "solana-testnet": "solana:4uhcVJyU9pJkvQyS88uRDiswHXSCkY3z",
}


def test_bundled_registry_loads_in_strict_mode() -> None:
    reg = load()
    assert len(reg) == 27
    assert {c.family for c in reg.chains()} == {"bitcoin", "evm", "solana"}


@pytest.mark.parametrize("name", ["chain", "tokens"])
def test_files_match_the_published_json_schema(
    name: str, raw_chains: dict[str, Any], raw_tokens: dict[str, Any]
) -> None:
    schema = read(SCHEMA / f"{name}.schema.json")
    jsonschema.Draft202012Validator.check_schema(schema)
    for body in (raw_chains if name == "chain" else raw_tokens).values():
        jsonschema.validate(body, schema)


def test_file_names_are_chain_keys(raw_chains: dict[str, Any], raw_tokens: dict[str, Any]) -> None:
    assert all(stem == body["key"] for stem, body in raw_chains.items())
    assert all(stem == body["chain"] for stem, body in raw_tokens.items())
    assert set(raw_tokens) <= set(raw_chains)


def test_every_chain_passes_strict_validation(raw_chains: dict[str, Any], sources: dict[str, Any]) -> None:
    for body in raw_chains.values():
        assert check_chain(body, sources=sources, strict=True) == []


@pytest.mark.parametrize(
    "key",
    ["bitcoin", "bitcoin-testnet3", "bitcoin-testnet4", "bitcoin-signet", "bitcoin-regtest", "litecoin", "dogecoin"],
)
def test_bitcoin_family_genesis_is_the_hash_of_its_header(raw_chains: dict[str, Any], key: str) -> None:
    body = raw_chains[key]
    assert bitcoin_header_hash(**body["bitcoin"]["genesis_header"]) == body["genesis"]["hash"]


def test_a_changed_nonce_no_longer_hashes_to_the_genesis(raw_chains: dict[str, Any]) -> None:
    header = dict(raw_chains["bitcoin"]["bitcoin"]["genesis_header"], nonce=2083236894)
    assert bitcoin_header_hash(**header) != raw_chains["bitcoin"]["genesis"]["hash"]


def test_caip2_ids_are_derived_from_chain_id_or_genesis(raw_chains: dict[str, Any]) -> None:
    for body in raw_chains.values():
        assert body["caip2"] == expected_caip2(body)


@pytest.mark.parametrize(("key", "caip2"), sorted(CAIP2_DOCUMENTED.items()))
def test_caip2_matches_the_namespace_documents(raw_chains: dict[str, Any], key: str, caip2: str) -> None:
    assert raw_chains[key]["caip2"] == caip2


def test_evm_genesis_hashes_are_lowercase_and_solana_hashes_are_32_bytes(raw_chains: dict[str, Any]) -> None:
    for body in raw_chains.values():
        if body["family"] == "solana":
            assert is_solana_hash(body["genesis"]["hash"])
        elif body["genesis"] is not None and body["family"] == "evm":
            assert body["genesis"]["hash"] == body["genesis"]["hash"].lower()


def test_token_addresses_carry_their_checksums(raw_chains: dict[str, Any], raw_tokens: dict[str, Any]) -> None:
    for key, body in raw_tokens.items():
        family = raw_chains[key]["family"]
        for token in body["tokens"]:
            if family == "evm":
                assert is_eip55(token["address"]), token
            else:
                assert is_solana_hash(token["address"]), token


def test_every_citation_names_a_source_and_every_source_is_cited(
    raw_chains: dict[str, Any], raw_tokens: dict[str, Any], sources: dict[str, Any]
) -> None:
    cited: set[str] = set()
    provenances = [body["provenance"] for body in raw_chains.values()]
    provenances += [token["provenance"] for body in raw_tokens.values() for token in body["tokens"]]
    for provenance in provenances:
        for cites in provenance.values():
            for cite in cites:
                assert cite["source"] in sources
                assert cite["quote"].strip()
                cited.add(cite["source"])
    abi_sources = {"erc-20", "erc-165", "erc-721", "erc-1155"}
    assert set(sources) == cited | abi_sources


def test_git_sources_are_pinned_to_full_commits(sources: dict[str, Any]) -> None:
    for sid, source in sources.items():
        if source["kind"] == "git":
            assert len(source["commit"]) == 40 and int(source["commit"], 16) >= 0, sid
            assert source["url"] == f"https://github.com/{source['repo']}/blob/{source['commit']}/{source['path']}"
            assert source["raw"].startswith(f"https://raw.githubusercontent.com/{source['repo']}/{source['commit']}/")
        else:
            assert source["kind"] in ("web", "live") and source["url"].startswith("https://") and source["retrieved"]


def test_the_quote_for_a_genesis_hash_contains_the_hash(raw_chains: dict[str, Any]) -> None:
    """A citation that does not contain the value it backs would prove nothing."""
    for body in raw_chains.values():
        if body["genesis"] is None:
            continue
        quotes = " ".join(c["quote"] for c in body["provenance"]["genesis.hash"])
        if body["key"] == "base":
            assert body["genesis"]["hash"] in quotes and "number = 0" in quotes
        else:
            assert body["genesis"]["hash"].removeprefix("0x") in quotes


def test_the_quote_for_a_chain_id_contains_it(raw_chains: dict[str, Any]) -> None:
    for body in raw_chains.values():
        if body["chain_id"] is not None:
            assert all(str(body["chain_id"]) in c["quote"] for c in body["provenance"]["chain_id"])


def test_every_public_endpoint_is_quoted_by_its_source(raw_chains: dict[str, Any]) -> None:
    for body in raw_chains.values():
        quotes = " ".join(c["quote"] for c in body["provenance"].get("rpc", []))
        for endpoint in body["rpc"]:
            if endpoint["kind"] == "public":
                assert endpoint["url"] in quotes, (body["key"], endpoint["url"])


def test_unverified_fields_name_real_facts(raw_chains: dict[str, Any]) -> None:
    for body in raw_chains.values():
        for item in body["unverified"]:
            assert item["field"] in (*CITED_FACTS[body["family"]], "native.base_unit")
            assert len(item["why"]) > 10


def test_live_readings_are_in_the_shape_the_verifier_repeats(
    raw_chains: dict[str, Any], raw_tokens: dict[str, Any]
) -> None:
    import sys

    from .conftest import ROOT

    sys.path.insert(0, str(ROOT / "tools"))
    import verify_sources

    quotes = [
        c["quote"]
        for b in raw_chains.values()
        for cs in b["provenance"].values()
        for c in cs
        if c["source"] == "live-check"
    ]
    quotes += [
        c["quote"]
        for b in raw_tokens.values()
        for t in b["tokens"]
        for cs in t["provenance"].values()
        for c in cs
        if c["source"] == "live-check"
    ]
    assert len(quotes) == 15  # 4 block-0 readings (Arbitrum, OP) and 11 token decimals
    for quote in quotes:
        assert verify_sources._LIVE_BLOCK.fullmatch(quote) or verify_sources._LIVE_DECIMALS.fullmatch(quote), quote


def test_shared_genesis_hashes_are_the_documented_pairs(raw_chains: dict[str, Any]) -> None:
    """Avalanche and Fuji share block 0; nothing else in the registry may."""
    seen: dict[str, list[str]] = {}
    for body in raw_chains.values():
        if body["genesis"]:
            seen.setdefault(body["genesis"]["hash"], []).append(body["key"])
    shared = [sorted(keys) for keys in seen.values() if len(keys) > 1]
    assert shared == [["avalanche", "avalanche-fuji"]]


def test_testnets_point_at_their_mainnet(raw_chains: dict[str, Any]) -> None:
    for body in raw_chains.values():
        if body["network"] == "mainnet":
            assert body["parent"] is None
        else:
            assert raw_chains[body["parent"]]["network"] == "mainnet"
            assert raw_chains[body["parent"]]["family"] == body["family"]


def test_the_chains_the_other_labs_read_are_all_here() -> None:
    """watchlab, chainlab, explorerlab and walletlab between them read these."""
    reg = load()
    for name in (
        "btc",
        "eth",
        "bsc",
        "matic",
        "arb",
        "base",
        "op",
        "avax",
        "sol",
        "ltc",
        "doge",
        "sepolia",
        "bsc-testnet",
        "amoy",
        "sol-devnet",
        "testnet3",
        "regtest",
    ):
        assert name in reg, name
