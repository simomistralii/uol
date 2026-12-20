"""tools/verify_sources.py, run against a local copy instead of the network."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

from .conftest import DATA, ROOT

sys.path.insert(0, str(ROOT / "tools"))
import verify_sources


def test_every_citation_is_collected() -> None:
    found = verify_sources.citations()
    assert "bitcoin-chainparams" in found
    total = sum(len(v) for v in found.values())
    expected = 0
    for path in (DATA / "chains").glob("*.json"):
        expected += sum(len(c) for c in json.loads(path.read_text(encoding="utf-8"))["provenance"].values())
    for path in (DATA / "tokens").glob("*.json"):
        for token in json.loads(path.read_text(encoding="utf-8"))["tokens"]:
            expected += sum(len(c) for c in token["provenance"].values())
    assert total == expected > 200


def make_cache(root: Path, *, drop: str | None = None) -> Path:
    """A cache holding exactly the quoted lines of every git source, optionally minus one quote."""
    sources = json.loads((DATA / "sources.json").read_text(encoding="utf-8"))
    for sid, cites in verify_sources.citations().items():
        source = sources[sid]
        if source["kind"] != "git":
            continue
        path = root / source["repo"] / source["path"]
        path.parent.mkdir(parents=True, exist_ok=True)
        lines = [quote for _, quote in cites if quote != drop]
        with path.open("a", encoding="utf-8") as handle:
            handle.write("\n".join(lines) + "\n")
    return root


def test_all_quotes_found_in_a_complete_cache(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert verify_sources.main(["--git-only", "--cache", str(make_cache(tmp_path))]) == 0
    out = capsys.readouterr().out
    assert out.rstrip().endswith("all quotes found")
    assert "skip circle-usdc" in out


def test_a_missing_quote_is_reported(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    genesis = "0x25a5cc106eea7138acab33231d7160d69cb777ee0c2c553fcddf5138993e6dd9"
    quote = f'SepoliaGenesisHash = common.HexToHash("{genesis}")'
    assert verify_sources.main(["--git-only", "--cache", str(make_cache(tmp_path, drop=quote))]) == 1
    out = capsys.readouterr().out
    assert "FAIL geth-config" in out and "missing for ethereum-sepolia genesis.hash" in out


def test_an_unreadable_source_is_reported(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    cache = make_cache(tmp_path)
    for path in (cache / "satoshilabs").rglob("*.md"):
        path.unlink()
    assert verify_sources.main(["--git-only", "--cache", str(cache)]) == 1
    assert "FAIL slip44: could not read" in capsys.readouterr().out


def test_web_pages_are_matched_without_case_or_markup() -> None:
    page = "<html><body><td>0xdac17f958d2ee523a2206206994597c13d831ec7</td><script>x</script></body></html>"
    text = verify_sources.page_text(page).lower()
    assert "0xdAC17F958D2ee523a2206206994597C13D831ec7".lower() in text and "x</script>" not in text


# ---------------------------------------------------------------- tools/live_check.py, with a fake node

import live_check  # noqa: E402

from registrylab import load  # noqa: E402


def fake_node(answers: dict[str, object]):  # type: ignore[no-untyped-def]
    def rpc(url: str, method: str, params: list[object], timeout: float) -> object:
        if url.endswith("publicnode.com"):
            raise OSError("connection refused")
        return answers[method]

    return rpc


def test_live_check_confirms_a_right_node_and_reads_decimals(monkeypatch: pytest.MonkeyPatch) -> None:
    reg = load()
    polygon = reg.chain("polygon")
    monkeypatch.setattr(
        live_check,
        "rpc",
        fake_node(
            {
                "eth_chainId": "0x89",
                "eth_getBlockByNumber": {"hash": polygon.genesis_hash},
                "eth_call": "0x" + "0" * 63 + "6",
            }
        ),
    )
    rows = live_check.check_chain(reg, polygon, 1)
    statuses = {(row["endpoint"], row.get("token")): row["status"] for row in rows}
    assert statuses[("https://polygon-bor-rpc.publicnode.com", None)] == "unreachable"
    assert statuses[("https://polygon.drpc.org", None)] == "ok"
    assert statuses[("https://polygon.drpc.org", "USDC")] == "ok"


def test_live_check_flags_a_node_on_another_chain(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    eth = load().chain("ethereum")
    monkeypatch.setattr(
        live_check,
        "rpc",
        fake_node(
            {
                "eth_chainId": "0x89",
                "eth_getBlockByNumber": {"hash": eth.genesis_hash},
                "eth_call": "0x" + "0" * 63 + "6",
            }
        ),
    )
    assert live_check.main(["polygon"]) == 1
    out = capsys.readouterr().out
    assert "WRONG" in out and "expected '0xa9c28ce2" in out


def test_live_check_flags_wrong_decimals(monkeypatch: pytest.MonkeyPatch) -> None:
    reg = load()
    base = reg.chain("base")
    monkeypatch.setattr(
        live_check,
        "rpc",
        fake_node(
            {
                "eth_chainId": "0x2105",
                "eth_getBlockByNumber": {"hash": base.genesis_hash},
                "eth_call": "0x" + "0" * 62 + "12",
            }
        ),
    )
    rows = live_check.check_chain(reg, base, 1)
    assert [row["status"] for row in rows if row.get("token") == "USDC"] == ["WRONG"]


def test_live_check_solana_and_json(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    solana = load().chain("solana")
    monkeypatch.setattr(live_check, "rpc", fake_node({"getGenesisHash": solana.genesis_hash}))
    assert live_check.main(["sol", "--json"]) == 0
    rows = json.loads(capsys.readouterr().out)
    assert [row["status"] for row in rows] == ["ok"]


def test_live_quotes_are_asked_again() -> None:
    genesis = "0x" + "ab" * 32
    block = f"https://node.example eth_getBlockByNumber 0x0 hash = {genesis}"
    decimals = "https://node.example eth_call 0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48 decimals() = 6"
    calls: list[tuple[str, str, list[object]]] = []

    def node(url: str, method: str, params: list[object]) -> object:
        calls.append((url, method, params))
        return {"hash": genesis.upper().replace("0X", "0x")} if method == "eth_getBlockByNumber" else "0x06"

    assert verify_sources.live_quote_holds(block, node)
    assert verify_sources.live_quote_holds(decimals, node)
    assert calls[1][2] == [{"to": "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48", "data": "0x313ce567"}, "latest"]
    assert not verify_sources.live_quote_holds(decimals.replace("= 6", "= 18"), node)
    with pytest.raises(ValueError, match="not a live-check quote"):
        verify_sources.live_quote_holds("anything else", node)
