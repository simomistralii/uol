"""The report: one command, every number, the same output on every machine.

``python -m curvecheck report`` prints this; ``--json`` gives the same content as
data. Nothing in it is typed in by hand: every figure comes from a computation
in this package, and every cited figure names the source it came from, so the
report can be regenerated and diffed rather than trusted.
"""

from __future__ import annotations

from dataclasses import dataclass

from . import criteria, verdict
from .curves import CURVES, ORDER, Curve, resolve
from .sources import SOURCES, Source
from .verdict import Verdict

HEADER = (
    "curvecheck: an evaluation of six elliptic curves against the SafeCurves criteria.\n"
    "Every number below is computed by this package; every cited number names its source.\n"
    "Nothing here breaks a curve, and nothing here proves one safe."
)


@dataclass(frozen=True)
class Report:
    """The whole report, as data."""

    verdicts: list[Verdict]

    def to_dict(self) -> dict[str, object]:
        return {
            "curves": [item.to_dict() for item in self.verdicts],
            "sources": [
                {"key": source.key, "title": source.title, "url": source.url, "what": source.what}
                for source in SOURCES.values()
            ],
        }

    def summary_table(self, *, markdown: bool = False) -> str:
        keys = [check.key for check in self.verdicts[0].checks]
        short = {
            "field": "field",
            "equation": "eqn",
            "base": "base",
            "rho": "rho",
            "transfer": "mov",
            "disc": "disc",
            "rigid": "rigid",
            "ladder": "ladder",
            "twist": "twist",
            "complete": "compl",
            "ind": "ind",
            "anomalous": "anom",
            "supersingular": "super",
        }
        if markdown:
            headers = ["curve", *(short[key] for key in keys)]
            lines = [
                "| " + " | ".join(headers) + " |",
                "| " + " | ".join(["---"] * len(headers)) + " |",
            ]
            for item in self.verdicts:
                by_key = {check.key: check for check in item.checks}
                marks = {
                    criteria.PASS: "pass",
                    criteria.FAIL: "**FAIL**",
                    criteria.PARTIAL: "part",
                }
                cells = [item.curve, *(marks[by_key[key].status] for key in keys)]
                lines.append("| " + " | ".join(cells) + " |")
            return "\n".join(lines)

        width = max(len(item.curve) for item in self.verdicts) + 1
        head = "curve".ljust(width) + "  ".join(short[key].rjust(7) for key in keys)
        lines = [head, "-" * len(head)]
        for item in self.verdicts:
            by_key = {check.key: check for check in item.checks}
            cells = []
            for key in keys:
                check = by_key[key]
                mark = {criteria.PASS: "pass", criteria.FAIL: "FAIL", criteria.PARTIAL: "part"}[
                    check.status
                ]
                cells.append(mark.rjust(7))
            lines.append(item.curve.ljust(width) + "  ".join(cells))
        return "\n".join(lines)

    def format(self) -> str:
        parts = [HEADER, "", self.summary_table(), ""]
        for item in self.verdicts:
            parts.append("=" * 78)
            parts.append(item.format())
            parts.append("")
        parts.append("=" * 78)
        parts.append("sources")
        for source in SOURCES.values():
            parts.append(f"  [{source.key}] {source.title}")
            parts.append(f"      {source.url}")
            parts.append(f"      used for: {source.what}")
        return "\n".join(parts)


def build(names: list[str] | None = None) -> Report:
    """Build the report for the named curves, or for all of them."""
    if names:
        chosen: list[Curve] = []
        for name in names:
            curve = resolve(name)
            if curve not in chosen:  # "P-256 p256" names one curve, so it gets one verdict
                chosen.append(curve)
    else:
        chosen = [CURVES[name] for name in ORDER]
    return Report(verdicts=[verdict.build(curve) for curve in chosen])


def source_for(key: str) -> Source:
    return SOURCES[key]
