"""The whole thing over HTTP: fake nodes in their own processes, the CLI, the API."""

from __future__ import annotations

import json
import subprocess
import sys
import urllib.request
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[1]


def start(*args: str) -> tuple[subprocess.Popen[str], str]:
    proc = subprocess.Popen([sys.executable, *args], stdout=subprocess.PIPE, text=True, cwd=ROOT)
    assert proc.stdout is not None
    line = proc.stdout.readline().strip()
    assert line.startswith(("listening ", "serving ")), line
    return proc, line.split()[-1]


def rpc(url: str, method: str, *params: Any) -> Any:
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": list(params)}).encode()
    request = urllib.request.Request(url, body, {"Content-Type": "application/json"})
    with urllib.request.urlopen(request, timeout=10) as answer:
        return json.loads(answer.read())["result"]


def cli(*args: str) -> tuple[int, Any]:
    done = subprocess.run(
        [sys.executable, "-m", "indexerlab", *args], capture_output=True, text=True, cwd=ROOT, timeout=600
    )
    try:
        return done.returncode, json.loads(done.stdout)
    except ValueError:
        return done.returncode, done.stdout + done.stderr


@pytest.fixture
def nodes() -> Iterator[list[str]]:
    procs = []
    urls = []
    for name, extra in (("liar", ["--lie", "receipt-log"]), ("b", ["--traces", "parity"]), ("c", [])):
        proc, url = start("tools/fakechain.py", "--blocks", "30", "--head", "20", "--name", name, *extra)
        procs.append(proc)
        urls.append(url)
    yield urls
    for proc in procs:
        proc.terminate()
        proc.wait(10)


def test_sync_reorg_and_serve_over_http(nodes: list[str], tmp_path: Path) -> None:
    config = tmp_path / "indexer.json"
    config.write_text(
        json.dumps(
            {
                "chain": "anvil",
                "endpoints": nodes,
                "database": "anvil.sqlite",
                "batch_size": 6,
                "mesh": {"strategy": "priority"},
            }
        )
    )
    code, report = cli("sync", "-c", str(config))
    assert code == 0, report
    assert (report["from"], report["to"]) == (0, 20)
    assert report["rejected"][0]["node"].startswith("127.0.0.1:")  # the lying node, by its address
    assert "receiptsRoot" in report["rejected"][0]["reason"]

    for url in nodes:  # the chain reorganises from block 17, and grows to 25
        rpc(url, "fake_fork", 17, "e2e")
        rpc(url, "fake_setHead", 25)
    code, report = cli("sync", "-c", str(config))
    assert code == 0, report
    assert report["reorgs"][0]["ancestor"] == 16 and report["to"] == 25

    code, coverage = cli("coverage", "-c", str(config))
    assert coverage["last_block"] == 25 and len(coverage["reorgs"]) == 1

    server, base = start("-m", "indexerlab", "serve", "--db", str(tmp_path / "anvil.sqlite"), "--port", "0")
    try:
        with urllib.request.urlopen(f"{base}/health", timeout=10) as answer:
            health = json.loads(answer.read())
        assert health["tip"]["number"] == 25 and health["chain_id"] == "31337"
        sys.path.insert(0, str(ROOT / "tools"))
        import fakechain

        dave = fakechain.account("dave")
        with urllib.request.urlopen(f"{base}/address/{dave}/history?limit=5&kinds=erc20,erc721", timeout=10) as answer:
            page = json.loads(answer.read())
        assert page["entries"] and {e["kind"] for e in page["entries"]} <= {"erc20", "erc721"}
        tx_hash = page["entries"][0]["tx_hash"]
        with urllib.request.urlopen(f"{base}/tx/{tx_hash}", timeout=10) as answer:
            assert json.loads(answer.read())["hash"] == tx_hash
    finally:
        server.terminate()
        server.wait(10)


def test_check_command_reports_a_lie(nodes: list[str], tmp_path: Path) -> None:
    config = tmp_path / "liar.json"
    config.write_text(json.dumps({"chain": "anvil", "endpoints": nodes[:1]}))
    code, report = cli("check", "-c", str(config), "6")
    assert code == 1
    assert report["problems"] == ["the receipts do not match receiptsRoot"]
    config.write_text(json.dumps({"chain": "anvil", "endpoints": nodes[2:]}))
    code, report = cli("check", "-c", str(config), "6")
    assert code == 0 and "receipts" in report["checked"]
    code, report = cli("check", "-c", str(config), "29")
    assert code == 3


@pytest.mark.parametrize(
    ("chain", "tool", "lie"),
    [
        ("bitcoin-regtest", ["tools/fakeutxo.py", "--chain", "bitcoin-regtest", "--blocks", "20"], "output-value"),
        ("dogecoin", ["tools/fakeutxo.py", "--chain", "dogecoin", "--blocks", "12"], "pow"),
        ("solana-devnet", ["tools/fakesol.py", "--slots", "20"], "signature"),
    ],
)
def test_other_families_over_http(chain: str, tool: list[str], lie: str, tmp_path: Path) -> None:
    procs, urls = [], []
    try:
        for name, extra in (("liar", ["--lie", lie]), ("b", []), ("c", [])):
            proc, url = start(*tool, "--head", "11", "--name", name, *extra)
            procs.append(proc)
            urls.append(url)
        config = tmp_path / "indexer.json"
        settings = {"start_block": 1} if chain == "dogecoin" else {}
        config.write_text(
            json.dumps(
                {"chain": chain, "endpoints": urls, "batch_size": 4, "mesh": {"strategy": "priority"}, **settings}
            )
        )
        code, report = cli("sync", "-c", str(config))
        assert code == 0, report
        assert report["to"] == 11 and report["rejected"][0]["node"].startswith("127.0.0.1:")
        for url in urls:  # the chain reorganises from 7 and grows
            rpc(url, "fake_fork", 7, "e2e")
            rpc(url, "fake_setHead", 12)
        code, report = cli("sync", "-c", str(config))
        assert code == 0, report
        assert report["reorgs"][0]["removed"][0] >= 7 and report["to"] == 12

        honest = tmp_path / "honest.json"
        honest.write_text(json.dumps({"chain": chain, "endpoints": urls[1:], "database": str(tmp_path / "x.sqlite")}))
        code, checked = cli("check", "-c", str(honest), "9")
        assert code == 0 and checked["problems"] == [], checked
        config.write_text(json.dumps({"chain": chain, "endpoints": urls[:1]}))
        code, checked = cli("check", "-c", str(config), "9")
        assert code == 1 and checked["problems"]

        code, coverage = cli("coverage", "--db", str(tmp_path / f"{chain}.sqlite"))
        assert code == 0, coverage
        assert coverage["last_block"] == 12 and len(coverage["reorgs"]) == 1
        sys.path.insert(0, str(ROOT / "tools"))
        if chain == "solana-devnet":
            import fakesol

            address = fakesol.key("dave")
        else:
            import fakeutxo

            address = fakeutxo.wallet_address("bob", chain)
        code, page = cli("history", "--db", str(tmp_path / f"{chain}.sqlite"), address, "--limit", "3")
        assert code == 0 and page["address"] == address and len(page["entries"]) == 3
    finally:
        for proc in procs:
            proc.terminate()
            proc.wait(10)
