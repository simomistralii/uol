"""End to end: the commands a reader runs, run the way they run them.

Every test here starts a fresh process in an empty temporary directory, outside
the checkout, with ``python -I``, so nothing passes by importing the source tree
by accident. The package under test is whatever ``sys.executable`` has
installed: the editable install during development, the built wheel in CI (see
the ``build`` job in ``.github/workflows/ci.yml``, which sets
``CURVECHECK_E2E_INSTALLED=1`` so the suite fails if it found the checkout).

Expected values are the published ones wherever a standard prints them: the
seed-derived ``c`` for P-521 as FIPS 186-4 D.1.2.5 prints it, and the subgroup
orders as RFC 7748 and SEC 2 print them. They are typed in here, not read from
the package, so the package cannot agree with itself by accident.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

import curvecheck

REPO = Path(__file__).resolve().parents[1]

#: FIPS 186-4 D.1.2.5, P-521: c, as printed.
P521_C_FIPS = (
    "0b48bfa5f420a34949539d2bdfc264eeeeb077688e44fbf0ad8f6d0edb37bd6b"
    "533281000518e19f1b9ffbe0fe9ed8a3c2200b8f875e523868c70c1e5bf55bad637"
)
#: RFC 7748 section 4.1: the order of the Curve25519 base point.
L_25519 = 2**252 + 0x14DEF9DEA2F79CD65812631A5CF5D3ED
#: SEC 2 v2 section 2.4.1: the order of the secp256k1 base point.
N_SECP256K1 = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141

ALL_CURVES = ["P-256", "P-384", "P-521", "secp256k1", "Curve25519", "Ed25519"]


def _env() -> dict[str, str]:
    env = dict(os.environ)
    env.pop("PYTHONPATH", None)  # the installed package, never the checkout
    env["PYTHONIOENCODING"] = "utf-8"
    return env


def _console_script() -> str:
    found = shutil.which("curvecheck", path=str(Path(sys.executable).parent))
    assert found, f"no 'curvecheck' script next to {sys.executable}; is the package installed?"
    return found


def run(*args: str, cwd: Path, script: bool = False) -> subprocess.CompletedProcess[str]:
    argv = [_console_script()] if script else [sys.executable, "-I", "-m", "curvecheck"]
    return subprocess.run(
        [*argv, *args],
        cwd=cwd,
        env=_env(),
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=False,
        timeout=120,
    )


@pytest.fixture()
def outside(tmp_path: Path) -> Path:
    """An empty directory that is not the checkout."""
    assert REPO not in tmp_path.parents
    return tmp_path


def _clean(result: subprocess.CompletedProcess[str]) -> None:
    assert "Traceback" not in result.stderr, result.stderr


# -- which package is under test ----------------------------------------------


def test_the_installed_package_is_the_one_under_test(outside: Path) -> None:
    result = subprocess.run(
        [sys.executable, "-I", "-c", "import curvecheck; print(curvecheck.__file__)"],
        cwd=outside,
        env=_env(),
        capture_output=True,
        text=True,
        check=True,
    )
    location = Path(result.stdout.strip()).resolve()
    if os.environ.get("CURVECHECK_E2E_INSTALLED"):
        assert REPO not in location.parents, f"imported the checkout, not the wheel: {location}"
    assert location.name == "__init__.py"


def test_version_flag_matches_the_package(outside: Path) -> None:
    for script in (False, True):
        result = run("--version", cwd=outside, script=script)
        assert result.returncode == 0
        assert result.stdout.strip() == f"curvecheck {curvecheck.__version__}"


# -- the commands the README lists --------------------------------------------


@pytest.mark.parametrize(
    "args",
    [
        ["curves"],
        ["report"],
        ["report", "--json"],
        ["report", "P-521", "Curve25519"],
        ["curve", "P-521"],
        ["seed", "P-521"],
        ["cost", "P-521"],
        ["claim"],
        ["errata"],
        ["bound", "P-521"],
        ["bound", "P-521", "--outcomes", "34905"],
        ["selftest"],
        ["sources"],
    ],
)
def test_every_documented_command_runs_from_outside_the_checkout(outside: Path, args: list[str]) -> None:
    result = run(*args, cwd=outside)
    _clean(result)
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip()


def test_the_console_script_and_the_module_print_the_same_report(outside: Path) -> None:
    module = run("report", cwd=outside)
    script = run("report", cwd=outside, script=True)
    assert module.returncode == script.returncode == 0
    assert module.stdout == script.stdout


def test_the_report_is_byte_identical_across_processes(outside: Path) -> None:
    first = run("report", "--json", cwd=outside)
    env = _env()
    env["PYTHONHASHSEED"] = "12345"
    second = subprocess.run(
        [sys.executable, "-I", "-m", "curvecheck", "report", "--json"],
        cwd=outside,
        env=env,
        capture_output=True,
        text=True,
        check=True,
    )
    assert first.stdout == second.stdout


# -- what the commands say, against published values --------------------------


def test_seed_derivation_reproduces_the_fips_c_for_p521(outside: Path) -> None:
    result = run("seed", "P-521", "--json", cwd=outside)
    data = json.loads(result.stdout)
    assert data["c_derived"] == P521_C_FIPS.lstrip("0")
    assert data["c_matches"] is True
    assert data["derives"] is True
    assert data["relation_holds"] is True


def test_report_json_carries_every_curve_with_published_orders(outside: Path) -> None:
    data = json.loads(run("report", "--json", cwd=outside).stdout)
    assert [item["curve"] for item in data["curves"]] == ALL_CURVES
    by_name = {item["curve"]: item for item in data["curves"]}
    assert by_name["Curve25519"]["subgroup_bits"] == L_25519.bit_length() == 253
    assert by_name["secp256k1"]["subgroup_bits"] == N_SECP256K1.bit_length() == 256
    assert by_name["Curve25519"]["summary"]["failed"] == []
    assert by_name["Ed25519"]["summary"]["failed"] == []
    assert by_name["P-521"]["summary"]["partial"] == ["disc"]
    assert by_name["secp256k1"]["summary"]["failed"] == ["disc", "ladder", "complete", "ind"]
    for item in data["curves"]:
        assert item["not_checked"], item["curve"]
        assert {check["status"] for check in item["checks"]} <= {"pass", "fail", "partial"}


def test_every_json_flag_prints_valid_json(outside: Path) -> None:
    for args in (
        ["report", "--json"],
        ["curve", "Ed25519", "--json"],
        ["seed", "P-256", "--json"],
        ["seed", "secp256k1", "--json"],
        ["cost", "Curve25519", "--json"],
        ["claim", "--json"],
        ["errata", "--json"],
        ["bound", "P-384", "--json"],
        ["bound", "P-384", "--outcomes", "8", "--json"],
    ):
        result = run(*args, cwd=outside)
        assert result.returncode == 0, args
        json.loads(result.stdout)


def test_selftest_reports_every_check_passing(outside: Path) -> None:
    result = run("selftest", cwd=outside)
    assert result.returncode == 0
    last = result.stdout.strip().splitlines()[-1]
    passed, total = last.split()[0].split("/")
    assert passed == total and int(total) >= 38


def test_aliases_name_the_same_curve_once(outside: Path) -> None:
    result = run("report", "P-256", "p256", "secp256r1", "--json", cwd=outside)
    data = json.loads(result.stdout)
    assert [item["curve"] for item in data["curves"]] == ["P-256"]
    assert run("curve", "edwards25519", cwd=outside).stdout.startswith("Ed25519")


def test_bound_with_more_outcomes_than_keys_stops_at_the_key(outside: Path) -> None:
    result = run("bound", "P-256", "--outcomes", str(2**400), "--json", cwd=outside)
    data = json.loads(result.stdout)
    assert data["rho_bits_after"] == 0
    assert data["bits_learned"] <= 256


# -- bad input: a message and a non-zero exit, never a traceback ---------------


@pytest.mark.parametrize(
    "args, needle",
    [
        (["curve", "P-999"], "unknown curve: P-999"),
        (["seed", "brainpool"], "unknown curve: brainpool"),
        (["cost", ""], "unknown curve"),
        (["report", "P-256", "nope"], "unknown curve: nope"),
        (["bound", "P-521", "--outcomes", "0"], "at least one outcome"),
        (["bound", "P-521", "--outcomes", "-5"], "at least one outcome"),
        (["bound", "P-521", "--outcomes", "many"], "not a whole number"),
        (["frobnicate"], "invalid choice"),
        (["curve"], "required"),
    ],
)
def test_bad_input_is_an_error_message_not_a_traceback(outside: Path, args: list[str], needle: str) -> None:
    result = run(*args, cwd=outside)
    _clean(result)
    assert result.returncode == 2, (args, result.stdout, result.stderr)
    assert needle in result.stderr
    assert not result.stderr.startswith("curvecheck: '"), "the message is wrapped in quotes"


def test_no_command_prints_help_and_exits_zero(outside: Path) -> None:
    result = run(cwd=outside)
    assert result.returncode == 0
    assert "usage: curvecheck" in result.stdout


def test_a_reader_closing_the_pipe_early_is_not_an_error(outside: Path) -> None:
    process = subprocess.Popen(
        [sys.executable, "-I", "-m", "curvecheck", "report"],
        cwd=outside,
        env=_env(),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    assert process.stdout is not None and process.stderr is not None
    process.stdout.readline()
    process.stdout.close()  # what `| head -1` does
    stderr = process.stderr.read().decode()
    process.wait(timeout=60)
    process.stderr.close()
    assert "Traceback" not in stderr and "BrokenPipeError" not in stderr
    assert process.returncode == 0


def test_a_pipe_closed_before_a_short_output_is_flushed_is_not_an_error(outside: Path) -> None:
    # The window CI hit: the whole output fits in stdout's buffer, so nothing is
    # written until it is flushed, and by then the reader is gone. A pipe whose
    # read end is closed before the process starts reproduces it every time.
    read_end, write_end = os.pipe()
    os.close(read_end)
    try:
        result = subprocess.run(
            [sys.executable, "-I", "-m", "curvecheck", "curves"],
            cwd=outside,
            env=_env(),
            stdout=write_end,
            stderr=subprocess.PIPE,
            text=True,
            timeout=120,
            check=False,
        )
    finally:
        os.close(write_end)
    assert "BrokenPipeError" not in result.stderr, result.stderr
    assert result.returncode == 0
