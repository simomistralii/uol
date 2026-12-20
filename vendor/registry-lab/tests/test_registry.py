"""The Python API other labs build on."""

from __future__ import annotations

import copy
import json
from pathlib import Path

import pytest

from registrylab import Chain, IdentityCheck, RegistryError, load

from .conftest import ANVIL, write_overlay

ETH_GENESIS = "0xd4e56740f876aef8c010b86a40d5f56745a118d0906a34e69aec8c0db1cb8fa3"
AVAX_GENESIS = "0x31ced5b9beb7f8782b014660da0cb18cc409f121f408186886e1ca3e8eeca96b"


@pytest.fixture(scope="module")
def reg():  # type: ignore[no-untyped-def]
    return load()


def test_lookup_by_key_alias_any_case_and_spaces(reg) -> None:  # type: ignore[no-untyped-def]
    assert reg.chain("ethereum") is reg.chain(" ETH ") is reg.chain("Eth")
    assert reg.chain("bsc").key == "bnb"
    assert reg.chain("mainnet-beta").key == "solana"
    assert reg.get("nope") is None
    with pytest.raises(KeyError, match="known: arbitrum"):
        reg.chain("nope")


def test_by_chain_id_takes_ints_and_eth_chainid_hex(reg) -> None:  # type: ignore[no-untyped-def]
    assert reg.by_chain_id(137).key == "polygon"
    assert reg.by_chain_id("0x89").key == "polygon"
    assert reg.by_chain_id("0xa4b1").key == "arbitrum"
    with pytest.raises(KeyError):
        reg.by_chain_id(31337)


def test_by_caip2(reg) -> None:  # type: ignore[no-untyped-def]
    assert reg.by_caip2("eip155:8453").key == "base"
    assert reg.by_caip2("bip122:000000000019d6689c085ae165831e93").key == "bitcoin"
    with pytest.raises(KeyError):
        reg.by_caip2("eip155:0")


def test_chains_filters_and_order(reg) -> None:  # type: ignore[no-untyped-def]
    evm_mainnets = [c.key for c in reg.chains(family="evm", network="mainnet")]
    assert evm_mainnets == ["arbitrum", "avalanche", "base", "bnb", "ethereum", "optimism", "polygon"]
    everything = reg.chains()
    assert all(c.is_mainnet for c in everything[:11]) and not any(c.is_mainnet for c in everything[11:])
    assert [c.key for c in reg] == [c.key for c in everything]


def test_identify_shared_genesis_needs_the_chain_id(reg) -> None:  # type: ignore[no-untyped-def]
    assert [c.key for c in reg.identify(genesis_hash=AVAX_GENESIS)] == ["avalanche", "avalanche-fuji"]
    assert [c.key for c in reg.identify(genesis_hash=AVAX_GENESIS.upper().replace("0X", "0x"), chain_id="0xa869")] == [
        "avalanche-fuji"
    ]
    assert reg.identify(genesis_hash=ETH_GENESIS, chain_id=137) == []
    assert [c.key for c in reg.identify(chain_id=56)] == ["bnb"]


def test_solana_genesis_lookup_is_case_sensitive(reg) -> None:  # type: ignore[no-untyped-def]
    genesis = reg.chain("solana").genesis_hash
    assert [c.key for c in reg.by_genesis(genesis)] == ["solana"]
    assert reg.by_genesis(genesis.lower()) == []


def test_identity_checks_per_family(reg) -> None:  # type: ignore[no-untyped-def]
    eth = reg.chain("ethereum").identity_checks()
    assert [(c.method, c.params, c.field) for c in eth] == [
        ("eth_chainId", (), None),
        ("eth_getBlockByNumber", ("0x0", False), "hash"),
    ]
    btc = reg.chain("bitcoin").identity_checks()
    assert [(c.method, c.params, c.expect) for c in btc] == [
        ("getblockhash", (0,), "000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f"),
        ("getblockchaininfo", (), "main"),
    ]
    sol = reg.chain("solana-devnet").identity_checks()
    assert [(c.method, c.expect) for c in sol] == [("getGenesisHash", "EtWTRABZaYq6iMfeYKouRu166VU2xqa1wcaWoxPkrZBG")]


def test_identity_check_matching(reg) -> None:  # type: ignore[no-untyped-def]
    chain_id, genesis = reg.chain("polygon").identity_checks()
    assert chain_id.matches("0x89") and chain_id.matches("0x0089")
    assert not chain_id.matches("0x1") and not chain_id.matches("polygon") and not chain_id.matches(137)
    block = {"number": "0x0", "hash": genesis.expect.upper().replace("0X", "0x")}
    assert genesis.matches(block)
    assert not genesis.matches({"hash": ETH_GENESIS}) and not genesis.matches(None) and not genesis.matches([])
    (sol,) = reg.chain("solana").identity_checks()
    assert sol.matches(sol.expect) and not sol.matches(sol.expect.lower())
    name = reg.chain("bitcoin-testnet4").identity_checks()[1]
    assert name.matches({"chain": "testnet4"}) and not name.matches({"chain": "test"})
    assert chain_id.request(7) == {"jsonrpc": "2.0", "id": 7, "method": "eth_chainId", "params": []}


def test_optimism_checks_its_block_zero(reg) -> None:  # type: ignore[no-untyped-def]
    op = reg.chain("optimism")
    assert op.genesis_hash == op.genesis.hash
    assert not op.is_unverified("genesis.hash")
    assert {c.source for c in op.provenance["genesis.hash"]} == {"foundry-cast", "live-check"}


def test_rpc_urls(reg) -> None:  # type: ignore[no-untyped-def]
    eth = reg.chain("ethereum")
    assert eth.rpc_urls("public")[0] == "https://ethereum-rpc.publicnode.com"
    assert eth.rpc_urls("local") == ["http://127.0.0.1:8545"]
    assert eth.rpc_urls() == eth.rpc_urls("public") + eth.rpc_urls("local")
    assert reg.chain("bitcoin").rpc_urls("public") == []
    assert reg.chain("base").rpc_urls("public")[0] == "https://mainnet.base.org"
    with pytest.raises(ValueError, match="public, local"):
        eth.rpc_urls("private")


def test_tokens(reg) -> None:  # type: ignore[no-untyped-def]
    usdc = reg.token("base", "usdc")
    assert usdc.address == "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913" and usdc.decimals == 6
    assert reg.token("base", usdc.address.lower()) is usdc
    assert reg.token("sol", "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v").symbol == "USDC"
    with pytest.raises(KeyError):
        reg.token("sol", "epjfwdd5aufqssqem2qn1xzybapc8g4wegGkzwytdt1v")
    assert [t.symbol for t in reg.tokens("ethereum")] == ["USDC", "USDT"]
    assert reg.tokens("bitcoin") == []
    with pytest.raises(KeyError):
        reg.token("ethereum", "DAI")


def test_round_trip_through_dicts(reg) -> None:  # type: ignore[no-untyped-def]
    for chain in reg.chains():
        assert Chain.from_dict(chain.to_dict()) == chain
        json.dumps(chain.to_dict())
    for token in reg.tokens("ethereum"):
        assert json.loads(json.dumps(token.to_dict()))["address"] == token.address


def test_export_holds_everything_and_reloads(reg, tmp_path: Path) -> None:  # type: ignore[no-untyped-def]
    document = reg.export()
    assert document["format"] == "registry-lab/1"
    assert len(document["chains"]) == len(reg)
    assert set(document["abis"]) == {"erc20", "erc165", "erc721", "erc1155"}
    root = tmp_path / "exported"
    write_overlay(
        root,
        chains=document["chains"],
        tokens={k: v["tokens"] for k, v in document["tokens"].items()},
        sources=document["sources"],
    )
    again = load(root, bundled=False, strict=True)
    assert [c.to_dict() for c in again.chains()] == [c.to_dict() for c in reg.chains()]


def test_sources(reg) -> None:  # type: ignore[no-untyped-def]
    geth = reg.source("geth-config")
    assert geth.kind == "git" and geth.repo == "ethereum/go-ethereum" and len(geth.commit) == 40
    assert reg.source("circle-usdc").retrieved
    assert len(reg.sources()) == len({s.id for s in reg.sources()})


# ---------------------------------------------------------------- overlays


def test_overlay_adds_a_devnet(tmp_path: Path) -> None:
    reg = load(write_overlay(tmp_path, [ANVIL]))
    anvil = reg.chain("foundry")
    assert anvil.chain_id == 31337 and anvil.genesis is None
    assert [c.method for c in anvil.identity_checks()] == ["eth_chainId"]
    assert reg.by_chain_id(31337) is anvil
    assert len(reg) == 28


def test_overlay_replaces_a_chain_whole(tmp_path: Path) -> None:
    base = load()
    mine = base.chain("ethereum").to_dict()
    mine["rpc"] = [{"url": "http://127.0.0.1:9545", "kind": "local", "label": "my node"}]
    mine["provenance"].pop("rpc")
    reg = load(write_overlay(tmp_path, [mine]))
    assert reg.chain("eth").rpc_urls() == ["http://127.0.0.1:9545"]
    assert base.chain("eth").rpc_urls() != reg.chain("eth").rpc_urls()


def test_strict_overlay_requires_citations(tmp_path: Path) -> None:
    with pytest.raises(RegistryError, match="chain_id is neither cited"):
        load(write_overlay(tmp_path, [ANVIL]), strict=True)


def test_overlay_errors_list_every_problem(tmp_path: Path) -> None:
    bad = copy.deepcopy(ANVIL)
    bad["caip2"] = "eip155:1"
    bad["rpc"] = [{"url": "http://example.com", "kind": "public"}]
    with pytest.raises(RegistryError) as caught:
        load(write_overlay(tmp_path, [bad]))
    problems = caught.value.problems
    assert any("CAIP-2 gives 'eip155:31337'" in p for p in problems)
    assert any("must use https://" in p for p in problems)


def test_overlay_cannot_steal_a_name_or_id(tmp_path: Path) -> None:
    thief = dict(ANVIL, key="anvil", aliases=["eth"])
    with pytest.raises(RegistryError, match="'eth' is used by both"):
        load(write_overlay(tmp_path / "a", [thief]))
    twin = dict(ANVIL, key="mirror", aliases=[], chain_id=1, caip2="eip155:1")
    with pytest.raises(RegistryError, match="eip155:1 is claimed by both"):
        load(write_overlay(tmp_path / "b", [twin]))


def test_overlay_tokens_need_a_chain_and_a_checksum(tmp_path: Path) -> None:
    token = {"symbol": "TST", "name": "Test", "standard": "erc20", "address": "0x" + "ab" * 20, "decimals": 18}
    with pytest.raises(RegistryError, match="no chain 'ghost'"):
        load(write_overlay(tmp_path / "a", tokens={"ghost": [token]}))
    with pytest.raises(RegistryError, match="EIP-55"):
        load(write_overlay(tmp_path / "b", [ANVIL], tokens={"anvil": [token]}))


def test_overlay_file_problems(tmp_path: Path) -> None:
    with pytest.raises(RegistryError, match="not a directory"):
        load(tmp_path / "missing")
    root = tmp_path / "o"
    (root / "chains").mkdir(parents=True)
    (root / "chains" / "x.json").write_text("{not json", encoding="utf-8")
    with pytest.raises(RegistryError, match="not valid JSON"):
        load(root)
    (root / "chains" / "x.json").write_text(json.dumps(ANVIL), encoding="utf-8")
    with pytest.raises(RegistryError, match="file name must be the chain key"):
        load(root)
    (root / "chains" / "x.json").unlink()
    (root / "tokens").mkdir()
    (root / "tokens" / "anvil.json").write_text("[]", encoding="utf-8")
    with pytest.raises(RegistryError, match="object with chain and tokens"):
        load(root)


def test_empty_registry_without_bundled_data(tmp_path: Path) -> None:
    reg = load(write_overlay(tmp_path, [ANVIL]), bundled=False)
    assert [c.key for c in reg.chains()] == ["anvil"]
    assert "eth" not in reg and "foundry" in reg and 42 not in reg


def test_identity_check_is_plain_data() -> None:
    check = IdentityCheck("getGenesisHash", (), "abc", what="genesis hash")
    assert check.matches("abc") and not check.matches({"result": "abc"})
