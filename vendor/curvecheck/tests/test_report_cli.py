"""The report, the JSON shape, and every command the CLI promises."""

from __future__ import annotations

import json

from curvecheck import report
from curvecheck.cli import main


def test_report_covers_all_six() -> None:
    built = report.build()
    assert [item.curve for item in built.verdicts] == list(report.ORDER) if hasattr(report, "ORDER") else True
    assert len(built.verdicts) == 6


def test_report_is_deterministic() -> None:
    first = report.build().format()
    second = report.build().format()
    assert first == second


def test_summary_table_has_a_row_per_curve() -> None:
    table = report.build().summary_table()
    for name in ("P-256", "P-384", "P-521", "secp256k1", "Curve25519", "Ed25519"):
        assert name in table


def test_markdown_report_has_header_and_row_per_curve(capsys) -> None:
    assert main(["report", "--format", "markdown"]) == 0
    lines = capsys.readouterr().out.strip().splitlines()

    assert lines[0] == (
        "| curve | field | eqn | base | rho | mov | disc | rigid | "
        "ladder | twist | compl | ind | anom | super |"
    )
    assert lines[1] == "| " + " | ".join(["---"] * 14) + " |"

    rows = [line.strip("|").split("|") for line in lines[2:]]
    assert [row[0].strip() for row in rows] == [
        "P-256", "P-384", "P-521", "secp256k1", "Curve25519", "Ed25519"
    ]
    assert all(len(row) == 14 for row in rows)
    assert "**FAIL**" in lines[2]
    assert "part" in lines[4]


def test_json_shape() -> None:
    data = report.build(["P-521"]).to_dict()
    assert len(data["curves"]) == 1
    curve = data["curves"][0]
    assert curve["curve"] == "P-521"
    assert curve["seed"]["derives"] is True
    assert curve["summary"]["failed"] == ["rigid", "ladder", "complete", "ind"]
    assert data["sources"]
    json.dumps(data)  # serialisable


def test_verdict_lists_what_was_not_checked() -> None:
    text = report.build(["P-256"]).format()
    assert "what this lab did not check" in text
    assert "implementations" in text
    assert "post-quantum" in text


def test_cli_commands_exit_zero(capsys) -> None:
    for argv in (
        ["curves"],
        ["report"],
        ["report", "P-256"],
        ["report", "--json"],
        ["curve", "P-521"],
        ["curve", "P-521", "--json"],
        ["seed", "P-384"],
        ["cost", "secp256k1"],
        ["claim"],
        ["claim", "--json"],
        ["errata"],
        ["errata", "--json"],
        ["bound", "P-521"],
        ["bound", "P-521", "--outcomes", "34905", "--json"],
        ["sources"],
    ):
        assert main(argv) == 0, argv
        captured = capsys.readouterr()
        assert captured.out.strip(), argv


def test_cli_unknown_curve_is_an_error(capsys) -> None:
    assert main(["curve", "P-999"]) == 2
    assert "unknown curve" in capsys.readouterr().err


def test_cli_with_no_command_prints_help(capsys) -> None:
    assert main([]) == 0
    assert "usage" in capsys.readouterr().out.lower()


def test_selftest_passes() -> None:
    from curvecheck import selftest

    results = selftest.run()
    failures = [name for name, ok, _ in results if not ok]
    assert not failures, failures
    assert len(results) >= 30
