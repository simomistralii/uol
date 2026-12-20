from __future__ import annotations

import json
from pathlib import Path

import pytest
from rpcmesh.errors import ConfigError, PolicyError

from indexerlab import config


def test_registry_lab_chains_bring_their_identity() -> None:
    cfg = config.parse({"chain": "ethereum", "endpoints": ["http://127.0.0.1:8545"]})
    checks = {c.method: c.expect for c in cfg.chain.identity_checks()}
    assert checks["eth_chainId"] == "0x1"
    assert checks["eth_getBlockByNumber"].startswith("0xd4e56740")
    assert cfg.registry_entry is not None and cfg.registry_entry.native.symbol == "ETH"
    assert cfg.database == Path("ethereum.sqlite")


def test_rpc_mesh_rules_apply(tmp_path: Path) -> None:
    with pytest.raises(PolicyError, match="hosted"):
        config.parse({"chain": "ethereum", "endpoints": ["https://mainnet.infura.io/v3/key"]})
    with pytest.raises(PolicyError, match="not on this machine"):
        config.parse({"chain": "ethereum", "endpoints": ["http://192.168.1.5:8545"]})
    ok = config.parse({"chain": "ethereum", "endpoints": ["http://192.168.1.5:8545"], "mesh": {"allow_nonlocal": True}})
    assert ok.build_mesh().nodes[0].label == "192.168.1.5:8545"


def test_builtin_and_inline_chains() -> None:
    assert config.parse({"chain": "anvil", "endpoints": ["http://127.0.0.1:8545"]}).chain.chain_id == 31337
    custom = config.parse(
        {"chain": "mine", "chain_info": {"family": "evm", "chain_id": 1337}, "endpoints": ["http://127.0.0.1:8545"]}
    )
    assert custom.chain.chain_id == 1337


@pytest.mark.parametrize(
    ("data", "message"),
    [
        ([], "JSON object"),
        ({"endpoints": ["http://127.0.0.1:1"]}, "chain is required"),
        ({"chain": "nowhere", "endpoints": ["http://127.0.0.1:1"]}, "chain_info"),
        (
            {
                "chain": "mybtc",
                "chain_info": {"family": "bitcoin", "genesis_hash": "00" * 32},
                "endpoints": ["http://127.0.0.1:1"],
            },
            "address prefixes",
        ),
        ({"chain": "anvil"}, "endpoints"),
        ({"chain": "anvil", "endpoints": ["http://127.0.0.1:1"], "batchsize": 3}, "unknown setting"),
        ({"chain": "anvil", "endpoints": ["http://127.0.0.1:1"], "verify": "no"}, "verify"),
        ({"chain": "anvil", "endpoints": ["http://127.0.0.1:1"], "mesh": {"strategy": "random"}}, "strategy"),
        ({"chain": "anvil", "endpoints": ["http://127.0.0.1:1"], "mesh": {"endpoints": []}}, "top level"),
        ({"chain": "anvil", "endpoints": ["http://127.0.0.1:1"], "mesh": []}, "mesh"),
        ({"chain": "anvil", "endpoints": ["http://127.0.0.1:1"], "database": 5}, "database"),
        ({"chain": "anvil", "chain_info": [], "endpoints": ["http://127.0.0.1:1"]}, "chain_info"),
    ],
)
def test_bad_configs_are_refused(data, message: str) -> None:
    with pytest.raises(ConfigError, match=message):
        config.parse(data)


def test_load_resolves_the_database_next_to_the_file(tmp_path: Path) -> None:
    file = tmp_path / "indexer.json"
    file.write_text(json.dumps({"chain": "anvil", "endpoints": ["http://127.0.0.1:8545"], "database": "a.sqlite"}))
    assert config.load(file).database == tmp_path / "a.sqlite"
    env = config.load(file, environ={"INDEXERLAB_ENDPOINTS": "http://127.0.0.1:1, http://127.0.0.1:2"})
    assert env.endpoints == ["http://127.0.0.1:1", "http://127.0.0.1:2"]
    with pytest.raises(ConfigError, match="cannot read"):
        config.load(tmp_path / "nope.json")
    (tmp_path / "bad.json").write_text("{")
    with pytest.raises(ConfigError, match="not valid JSON"):
        config.load(tmp_path / "bad.json")
