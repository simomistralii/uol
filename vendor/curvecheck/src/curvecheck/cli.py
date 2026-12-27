"""The command line: one command per question, and a selftest that answers none of them.

    curvecheck report                 the whole evaluation, text
    curvecheck report --json          the same, as data
    curvecheck report --format markdown  the verdict table as Markdown
    curvecheck curve P-521            one curve in full
    curvecheck seed P-521             the seed derivation, step by step
    curvecheck cost P-521             what the best known attack costs
    curvecheck claim                  the P-521 claim, statement by statement
    curvecheck errata                 defects in FIPS 186-5 and SP 800-186
    curvecheck bound P-521            what an m-outcome observation can reveal
    curvecheck selftest               published answers, checked offline
    curvecheck sources                every cited source, with its URL
    curvecheck curves                 the six curves, one line each

Everything is offline. Nothing here needs a network, a node or a key.
"""

from __future__ import annotations

import argparse
import json
import os
import sys

from . import __version__, bounds, claims, curves, ecdlp, report, seed, selftest, sources, standards


def _positive_int(text: str) -> int:
    """argparse type for --outcomes: an observation has at least one outcome."""
    try:
        value = int(text)
    except ValueError:
        raise argparse.ArgumentTypeError(f"not a whole number: {text!r}") from None
    if value < 1:
        raise argparse.ArgumentTypeError(f"an observation needs at least one outcome, got {value}")
    return value


def _print_curves() -> int:
    print("curve        shape               field  subgroup  cofactor  standard")
    for name in curves.ORDER:
        curve = curves.resolve(name)
        print(
            f"{curve.name:<12} {curve.shape:<19} {curve.field_bits:>5} {curve.order_bits:>9} "
            f"{curve.h:>9}  {curve.standard}"
        )
    return 0


def _print_report(
    names: list[str], as_json: bool, output_format: str = "text"
) -> int:
    built = report.build(names or None)
    if as_json:
        print(json.dumps(built.to_dict(), indent=2, sort_keys=False))
    elif output_format == "markdown":
        print(built.summary_table(markdown=True))
    else:
        print(built.format())
    return 0


def _print_curve(name: str, as_json: bool) -> int:
    built = report.build([name]).verdicts[0]
    if as_json:
        print(json.dumps(built.to_dict(), indent=2))
    else:
        print(built.format())
    return 0


def _print_seed(name: str, as_json: bool) -> int:
    result = seed.check(curves.resolve(name))
    if as_json:
        print(json.dumps(result.to_dict(), indent=2))
    else:
        print(result.format())
    return 0


def _print_cost(name: str, as_json: bool) -> int:
    result = ecdlp.cost(curves.resolve(name))
    if as_json:
        print(json.dumps(result.to_dict(), indent=2))
    else:
        print(result.format())
    return 0


def _print_claim(as_json: bool) -> int:
    if as_json:
        print(json.dumps([item.to_dict() for item in claims.FINDINGS], indent=2))
    else:
        print(claims.format_all())
    return 0


def _print_errata(as_json: bool) -> int:
    items = standards.verify_all()
    if as_json:
        print(json.dumps([item.to_dict() for item in items], indent=2))
    else:
        print(standards.format_all())
    return 0


def _print_bound(name: str, outcomes: int | None, as_json: bool) -> int:
    curve = curves.resolve(name)
    if outcomes is not None:
        result = bounds.residue_bound(curve, outcomes)
        print(json.dumps(result.to_dict(), indent=2) if as_json else result.format())
        return 0
    if as_json:
        print(json.dumps([b.to_dict() for b in bounds.table(curve)], indent=2))
    else:
        print(bounds.format_table(curve))
    return 0


def _print_sources() -> int:
    for source in sources.SOURCES.values():
        print(f"[{source.key}] {source.title}")
        print(f"    {source.url}")
        print(f"    used for: {source.what}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="curvecheck", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("--version", action="version", version=f"curvecheck {__version__}")
    sub = parser.add_subparsers(dest="command")

    report_cmd = sub.add_parser("report", help="the whole evaluation")
    report_cmd.add_argument("curves", nargs="*", help="limit to these curves")
    report_format = report_cmd.add_mutually_exclusive_group()
    report_format.add_argument("--json", action="store_true")
    report_format.add_argument(
        "--format", choices=("text", "markdown"), default="text",
        help="report output format",
    )

    for name, help_text in (("curve", "one curve in full"), ("seed", "the seed derivation"),
                            ("cost", "the cost of the best known attack")):
        cmd = sub.add_parser(name, help=help_text)
        cmd.add_argument("curve")
        cmd.add_argument("--json", action="store_true")

    claim_cmd = sub.add_parser("claim", help="the P-521 claim, statement by statement")
    claim_cmd.add_argument("--json", action="store_true")

    errata_cmd = sub.add_parser("errata", help="defects in the two standards, checked")
    errata_cmd.add_argument("--json", action="store_true")

    bound_cmd = sub.add_parser("bound", help="what an m-outcome observation can reveal")
    bound_cmd.add_argument("curve")
    bound_cmd.add_argument(
        "--outcomes", type=_positive_int, default=None, help="m, the number of possible outcomes (at least 1)"
    )
    bound_cmd.add_argument("--json", action="store_true")

    sub.add_parser("curves", help="the six curves")
    sub.add_parser("selftest", help="published answers, checked offline")
    sub.add_parser("sources", help="every cited source")
    return parser


def main(argv: list[str] | None = None) -> int:
    try:
        code = _main(argv)
        # Flush here, inside the handler: with stdout on a pipe the text is still
        # buffered when _main returns, and a reader that has gone away would
        # otherwise surface as "Exception ignored ... BrokenPipeError" at exit.
        sys.stdout.flush()
        return code
    except BrokenPipeError:
        # `curvecheck report | head` closes the pipe early; that is the reader's
        # choice, not an error. Point stdout at devnull so the interpreter's
        # final flush does not raise a second time.
        devnull = os.open(os.devnull, os.O_WRONLY)
        try:
            os.dup2(devnull, sys.stdout.fileno())
        finally:
            os.close(devnull)
        return 0


def _main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command is None:
        parser.print_help()
        return 0
    try:
        if args.command == "curves":
            return _print_curves()
        if args.command == "report":
            return _print_report(args.curves, args.json, args.format)
        if args.command == "curve":
            return _print_curve(args.curve, args.json)
        if args.command == "seed":
            return _print_seed(args.curve, args.json)
        if args.command == "cost":
            return _print_cost(args.curve, args.json)
        if args.command == "claim":
            return _print_claim(args.json)
        if args.command == "errata":
            return _print_errata(args.json)
        if args.command == "bound":
            return _print_bound(args.curve, args.outcomes, args.json)
        if args.command == "selftest":
            return selftest.main()
        if args.command == "sources":
            return _print_sources()
    except (KeyError, ValueError) as error:
        message = error.args[0] if error.args else str(error)
        print(f"curvecheck: {message}", file=sys.stderr)
        return 2
    parser.print_help()
    return 0
