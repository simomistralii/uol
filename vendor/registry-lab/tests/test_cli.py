"""The CLI in-process: every command, its output and its exit code."""

from __future__ import annotations

import io
import json
from pathlib import Path

import pytest

from registrylab.cli import main

from .conftest import ANVIL, write_overlay


def run(*argv: str) -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    code = main(list(argv), out=out, err=err)
    return code, out.getvalue(), err.getvalue()


def test_list_table_and_filters() -> None:
    code, out, _ = run("list")
    assert code == 0
    assert out.splitlines()[0].split() == ["KEY", "NAME", "FAMILY", "NETWORK", "CAIP-2", "NATIVE"]
    assert len(out.splitlines()) == 23
    code, out, _ = run("list", "--family", "solana", "--network", "testnet")
    assert [line.split()[0] for line in out.splitlines()[1:]] == ["solana-devnet", "solana-testnet"]
    code, out, _ = run("list", "--family", "bitcoin", "--json")
    assert {c["key"] for c in json.loads(out)} >= {"bitcoin", "litecoin", "dogecoin"}


def test_list_with_no_match(tmp_path: Path) -> None:
    overlay = str(write_overlay(tmp_path, [ANVIL]))
    code, out, _ = run("--overlay", overlay, "list", "--network", "devnet", "--family", "solana")
    assert code == 1 and out == "no chains match\n"


def test_show() -> None:
    code, out, _ = run("show", "doge")
    assert code == 0
    lines = {line.split(None, 1)[0]: line.split(None, 1)[1] for line in out.splitlines()}
    assert lines["bech32"] == "none (no segwit)"
    assert lines["versions"] == "p2pkh 30, p2sh 22, wif 158"
    assert lines["unverified"].startswith("native.base_unit:")
    _, out, _ = run("show", "litecoin")
    assert "p2sh2 50" in out
    code, out, _ = run("show", "optimism")
    assert "0x7ca38a1916c42007829c55e69d3e9a73265554b586a499015373241b8a3fa48b" in out and "\nnote " in out
    code, out, _ = run("show", "base", "--json")
    assert json.loads(out)["chain_id"] == 8453


def test_rpc() -> None:
    assert run("rpc", "arbitrum", "--kind", "public")[1].splitlines() == [
        "https://arb1.arbitrum.io/rpc",
        "https://arbitrum-one-rpc.publicnode.com",
    ]
    assert run("rpc", "bitcoin") == (0, "http://127.0.0.1:8332\n", "")
    assert run("rpc", "bitcoin", "--kind", "public") == (1, "", "")


def test_identify() -> None:
    code, out, _ = run("identify", "--chain-id", "0x2105")
    assert code == 0 and out.startswith("base\tBase\tchain ID 8453")
    _, out, _ = run("identify", "--genesis", "0x31ced5b9beb7f8782b014660da0cb18cc409f121f408186886e1ca3e8eeca96b")
    assert "several chains match" in out and out.count("\n") == 3
    code, out, _ = run("identify", "--caip2", "solana:EtWTRABZaYq6iMfeYKouRu166VU2xqa1", "--json")
    assert json.loads(out) == ["solana-devnet"]
    code, out, _ = run("identify", "--chain-id", "999999999")
    assert code == 1 and out == "no registered chain matches\n"
    assert run("identify", "--caip2", "eip155:0")[0] == 1
    code, out, _ = run("identify", "--genesis", "000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f")
    assert out.startswith("bitcoin\tBitcoin\tgenesis 000000000019d668")


@pytest.mark.parametrize("argv", [["identify"], ["identify", "--chain-id", "polygon"]])
def test_identify_usage_errors(argv: list[str]) -> None:
    with pytest.raises(SystemExit):
        run(*argv)


def test_probe_writes_json_rpc_requests() -> None:
    _code, out, _ = run("probe", "polygon")
    document = json.loads(out)
    assert document["chain"] == "polygon"
    assert [c["request"]["method"] for c in document["checks"]] == ["eth_chainId", "eth_getBlockByNumber"]
    assert [c["request"]["id"] for c in document["checks"]] == [1, 2]
    assert document["checks"][0]["expect"] == "0x89"


def test_tokens() -> None:
    _code, out, _ = run("tokens", "ethereum")
    assert "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48" in out and "USDT" in out
    assert run("tokens", "bitcoin") == (0, "no tokens registered on bitcoin\n", "")
    assert json.loads(run("tokens", "sol", "--json")[1])[0]["standard"] == "spl"


def test_abi() -> None:
    assert run("abi")[1].split() == ["erc1155", "erc165", "erc20", "erc721"]
    abi = json.loads(run("abi", "erc20")[1])
    assert {e["name"] for e in abi} >= {"transfer", "Transfer"}
    code, _, err = run("abi", "erc404")
    assert code == 1 and "unknown ABI" in err


def test_sources() -> None:
    code, out, _ = run("sources", "bitcoin", "--field", "genesis.hash")
    assert code == 0
    assert "https://github.com/bitcoin/bitcoin/blob/" in out
    assert "> assert(consensus.hashGenesisBlock == uint256{" in out
    code, out, _ = run("sources", "litecoin")
    assert "unverified: native.base_unit" in out
    code, out, _ = run("sources", "arbitrum", "--field", "genesis.hash")
    assert code == 0
    code, out, _ = run("sources", "litecoin", "--field", "native.base_unit")
    assert code == 1 and "no citation (" in out
    code, out, _ = run("sources", "litecoin", "--field", "nonsense")
    assert code == 1 and out == "litecoin: nonsense has no citation\n"


def test_sources_prints_each_source_once_per_fact() -> None:
    _, out, _ = run("sources", "base", "--field", "genesis.hash")
    assert out.count("https://github.com/ethereum-optimism/superchain-registry/blob/") == 1
    assert out.count("  > ") == 2


def test_check_and_bad_overlay(tmp_path: Path) -> None:
    assert run("check")[1].startswith("ok: 22 chains, 14 tokens, 4 ABIs")
    overlay = write_overlay(tmp_path, [dict(ANVIL, caip2="eip155:1")])
    code, out, err = run("check", "--overlay", str(overlay))
    assert code == 1 and out == ""
    assert "does not pass its checks" in err and "CAIP-2 gives 'eip155:31337'" in err
    code, out, _ = run("--overlay", str(write_overlay(tmp_path / "ok", [ANVIL])), "check")
    assert out.startswith("ok: 23 chains")


def test_export(tmp_path: Path) -> None:
    code, out, _ = run("export")
    assert json.loads(out)["format"] == "registry-lab/1"
    target = tmp_path / "registry.json"
    assert run("export", "--out", str(target)) == (0, f"wrote {target}\n", "")
    assert len(json.loads(target.read_text(encoding="utf-8"))["chains"]) == 22
    code, _, err = run("export", "--out", str(tmp_path / "no" / "dir" / "x.json"))
    assert code == 1 and "No such file or directory" in err


def test_unknown_chain_and_version(capsys: pytest.CaptureFixture[str]) -> None:
    code, _, err = run("show", "cardano")
    assert code == 1 and err.startswith("registry-lab: unknown chain 'cardano'")
    with pytest.raises(SystemExit) as stop:
        main(["--version"])
    assert stop.value.code == 0
    assert capsys.readouterr().out.startswith("registry-lab 0.1.0")
    with pytest.raises(SystemExit) as stop:
        main(["list", "--family", "cosmos"])
    assert stop.value.code == 2
