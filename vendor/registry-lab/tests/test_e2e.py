"""End to end: the real command, in a fresh process, run from outside the checkout.

Set REGISTRYLAB_E2E_INSTALLED=1 to run these against an installed wheel; the
suite then fails if Python imported this checkout instead, so a pass is a pass
for what users install (CI does this with the built wheel).
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
INSTALLED = os.environ.get("REGISTRYLAB_E2E_INSTALLED") == "1"


def env() -> dict[str, str]:
    environment = {k: v for k, v in os.environ.items() if k not in ("PYTHONPATH", "PYTHONHOME")}
    if not INSTALLED:
        environment["PYTHONPATH"] = str(ROOT / "src")
    environment["PYTHONIOENCODING"] = "utf-8"
    environment["NO_PROXY"] = "*"
    return environment


def cli(*argv: str, cwd: Path, check: bool = True) -> subprocess.CompletedProcess[str]:
    result = subprocess.run(
        [sys.executable, "-m", "registrylab", *argv], cwd=cwd, env=env(), capture_output=True, text=True, timeout=60
    )
    if check:
        assert result.returncode == 0, result.stderr
    return result


@pytest.fixture
def outside(tmp_path: Path) -> Path:
    """A working directory with nothing of the project in it."""
    return tmp_path


def test_imports_the_package_under_test(outside: Path) -> None:
    code = "import registrylab, sys; print(registrylab.__file__)"
    path = subprocess.run(
        [sys.executable, "-c", code], cwd=outside, env=env(), capture_output=True, text=True, check=True
    ).stdout.strip()
    if INSTALLED:
        assert "site-packages" in path and str(ROOT) not in path, path
    else:
        assert path.startswith(str(ROOT / "src")), path


def test_version(outside: Path) -> None:
    assert cli("--version", cwd=outside).stdout.startswith("registry-lab 0.1.0")


def test_check_passes_on_the_shipped_data(outside: Path) -> None:
    assert cli("check", cwd=outside).stdout.startswith("ok: 27 chains, 14 tokens, 4 ABIs")


def test_list_show_and_identify(outside: Path) -> None:
    assert "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp" in cli("list", cwd=outside).stdout
    assert "eip155:80002" in cli("show", "amoy", cwd=outside).stdout
    assert cli("identify", "--chain-id", "0x38", cwd=outside).stdout.startswith("bnb\t")


def test_export_round_trips_into_an_overlay(outside: Path) -> None:
    """What export writes is a complete registry on its own."""
    target = outside / "registry.json"
    cli("export", "--out", str(target), cwd=outside)
    document = json.loads(target.read_text(encoding="utf-8"))
    overlay = outside / "copy"
    (overlay / "chains").mkdir(parents=True)
    (overlay / "tokens").mkdir()
    for chain in document["chains"]:
        (overlay / "chains" / f"{chain['key']}.json").write_text(json.dumps(chain), encoding="utf-8")
    for key, body in document["tokens"].items():
        (overlay / "tokens" / f"{key}.json").write_text(json.dumps(body), encoding="utf-8")
    (overlay / "sources.json").write_text(json.dumps(document["sources"]), encoding="utf-8")
    assert cli("check", "--overlay", str(overlay), cwd=outside).stdout.startswith("ok: 27 chains")


def test_overlay_devnet_from_the_command_line(outside: Path) -> None:
    overlay = outside / "mine"
    (overlay / "chains").mkdir(parents=True)
    anvil = {
        "key": "anvil",
        "name": "anvil",
        "family": "evm",
        "network": "devnet",
        "caip2": "eip155:31337",
        "chain_id": 31337,
        "native": {"symbol": "ETH", "name": "Ether", "decimals": 18, "base_unit": "wei"},
        "rpc": [{"url": "http://127.0.0.1:8545", "kind": "local"}],
    }
    (overlay / "chains" / "anvil.json").write_text(json.dumps(anvil), encoding="utf-8")
    out = cli("identify", "--chain-id", "31337", "--overlay", str(overlay), cwd=outside).stdout
    assert out.startswith("anvil\t")
    probe = json.loads(cli("--overlay", str(overlay), "probe", "anvil", cwd=outside).stdout)
    assert [c["request"]["method"] for c in probe["checks"]] == ["eth_chainId"]


def test_errors_exit_non_zero_with_a_message(outside: Path) -> None:
    result = cli("show", "cardano", cwd=outside, check=False)
    assert result.returncode == 1 and "unknown chain 'cardano'" in result.stderr and result.stdout == ""
    result = cli("list", "--family", "cosmos", cwd=outside, check=False)
    assert result.returncode == 2 and "invalid choice" in result.stderr
    bad = outside / "bad"
    (bad / "chains").mkdir(parents=True)
    (bad / "chains" / "x.json").write_text("{", encoding="utf-8")
    result = cli("check", "--overlay", str(bad), cwd=outside, check=False)
    assert result.returncode == 1 and "not valid JSON" in result.stderr
    assert "Traceback" not in result.stderr


def test_a_closed_pipe_is_not_an_error(outside: Path) -> None:
    """`registry-lab export | head -1` must not print a traceback."""
    process = subprocess.Popen(
        [sys.executable, "-m", "registrylab", "export"],
        cwd=outside,
        env=env(),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    assert process.stdout is not None and process.stderr is not None
    process.stdout.readline()
    process.stdout.close()
    stderr = process.stderr.read().decode()
    process.wait(timeout=60)
    assert "Traceback" not in stderr and "BrokenPipe" not in stderr
    # the exit code matters as much as the stderr: on Python 3.14 the closed pipe
    # surfaced on the interpreter's final flush and exited 120 with a clean stderr
    assert process.returncode == 0, f"exit {process.returncode} with stderr {stderr!r}"


@pytest.mark.skipif(not INSTALLED and shutil.which("registry-lab") is None, reason="console script not installed")
def test_console_script(outside: Path) -> None:
    script = shutil.which("registry-lab") or str(Path(sys.executable).parent / "registry-lab")
    result = subprocess.run(
        [script, "rpc", "solana", "--kind", "public"],
        cwd=outside,
        env=env(),
        capture_output=True,
        text=True,
        timeout=60,
        check=True,
    )
    assert result.stdout == "https://api.mainnet.solana.com\n"
