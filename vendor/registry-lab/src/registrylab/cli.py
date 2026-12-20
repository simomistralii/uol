"""``registry-lab``: read the registry from a shell.

    registry-lab list [--family evm] [--network mainnet] [--json]
    registry-lab show polygon [--json]
    registry-lab rpc base [--kind public]
    registry-lab identify --chain-id 0x89
    registry-lab identify --genesis 0x31ced5b9...
    registry-lab probe ethereum              # the JSON-RPC requests that prove a node's chain
    registry-lab tokens ethereum [--json]
    registry-lab abi erc20
    registry-lab sources solana [--field genesis.hash]
    registry-lab check [--overlay DIR]
    registry-lab export [--out registry.json]

Every command reads local files only. ``--overlay DIR`` (repeatable, before
or after the command) lays your own chain files over the bundled ones.
Exit codes: 0 ok, 1 not found or check failed, 2 usage error.
"""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Any, TextIO

from registrylab import __version__
from registrylab.model import FAMILIES, NETWORKS, RPC_KINDS, Chain
from registrylab.registry import Registry, RegistryError, load


def _table(rows: list[list[str]], out: TextIO) -> None:
    widths = [max(len(row[i]) for row in rows) for i in range(len(rows[0]))]
    for row in rows:
        out.write("  ".join(cell.ljust(width) for cell, width in zip(row, widths, strict=True)).rstrip() + "\n")


def _json(value: Any, out: TextIO) -> None:
    out.write(json.dumps(value, indent=2, ensure_ascii=False) + "\n")


def _identity(chain: Chain) -> str:
    if chain.chain_id is not None:
        return f"chain ID {chain.chain_id}"
    return f"genesis {chain.genesis_hash[:16]}…" if chain.genesis_hash else "—"


def cmd_list(reg: Registry, args: argparse.Namespace, out: TextIO) -> int:
    chains = reg.chains(family=args.family, network=args.network)
    if args.json:
        _json([c.to_dict() for c in chains], out)
        return 0
    if not chains:
        out.write("no chains match\n")
        return 1
    rows = [["KEY", "NAME", "FAMILY", "NETWORK", "CAIP-2", "NATIVE"]]
    rows += [[c.key, c.name, c.family, c.network, c.caip2, c.native.symbol] for c in chains]
    _table(rows, out)
    return 0


def cmd_show(reg: Registry, args: argparse.Namespace, out: TextIO) -> int:
    chain = reg.chain(args.chain)
    if args.json:
        _json(chain.to_dict(), out)
        return 0
    lines = [
        ("name", chain.name),
        ("key", chain.key + (f" (aliases: {', '.join(chain.aliases)})" if chain.aliases else "")),
        ("family", chain.family),
        ("network", chain.network + (f", test network of {chain.parent}" if chain.parent else "")),
        ("caip-2", chain.caip2),
    ]
    if chain.chain_id is not None:
        lines.append(("chain id", f"{chain.chain_id} ({hex(chain.chain_id)})"))
    if chain.genesis is not None:
        label = "genesis" if chain.genesis.number == 0 else f"block {chain.genesis.number}"
        lines.append((label, chain.genesis.hash))
    native = chain.native
    lines.append(
        ("native", f"{native.symbol} ({native.name}), {native.decimals} decimals, base unit {native.base_unit}")
    )
    if chain.slip44 is not None:
        lines.append(("slip-44", str(chain.slip44)))
    if chain.bitcoin is not None:
        params = chain.bitcoin
        lines.append(
            (
                "versions",
                f"p2pkh {params.p2pkh}, p2sh {params.p2sh}"
                + (f", p2sh2 {params.p2sh2}" if params.p2sh2 is not None else "")
                + f", wif {params.wif}",
            )
        )
        lines.append(("bech32", params.bech32_hrp or "none (no segwit)"))
        lines.append(("node name", f"getblockchaininfo.chain = {params.chain_name!r}"))
    for endpoint in chain.rpc:
        lines.append((f"rpc ({endpoint.kind})", endpoint.url + (f"  [{endpoint.label}]" if endpoint.label else "")))
    tokens = reg.tokens(chain.key)
    if tokens:
        lines.append(("tokens", ", ".join(t.symbol for t in tokens)))
    for note in chain.notes:
        lines.append(("note", note))
    for item in chain.unverified:
        lines.append(("unverified", f"{item.field}: {item.why}"))
    width = max(len(label) for label, _ in lines)
    for label, value in lines:
        out.write(f"{label.ljust(width)}  {value}\n")
    return 0


def cmd_rpc(reg: Registry, args: argparse.Namespace, out: TextIO) -> int:
    urls = reg.chain(args.chain).rpc_urls(args.kind)
    for url in urls:
        out.write(url + "\n")
    return 0 if urls else 1


def cmd_identify(reg: Registry, args: argparse.Namespace, out: TextIO) -> int:
    if args.chain_id is None and args.genesis is None and args.caip2 is None:
        raise SystemExit("identify: give --chain-id, --genesis or --caip2")
    if args.caip2 is not None:
        try:
            found = [reg.by_caip2(args.caip2)]
        except KeyError:
            found = []
    else:
        try:
            chain_id: int | None = None if args.chain_id is None else int(args.chain_id, 0)
        except ValueError:
            raise SystemExit(f"identify: --chain-id {args.chain_id!r} is not a number") from None
        found = reg.identify(chain_id=chain_id, genesis_hash=args.genesis)
    if args.json:
        _json([c.key for c in found], out)
    elif not found:
        out.write("no registered chain matches\n")
    else:
        for chain in found:
            out.write(f"{chain.key}\t{chain.name}\t{_identity(chain)}\n")
        if len(found) > 1:
            out.write("several chains match: ask the node for its chain ID as well\n")
    return 0 if found else 1


def cmd_probe(reg: Registry, args: argparse.Namespace, out: TextIO) -> int:
    chain = reg.chain(args.chain)
    checks = [
        {"request": check.request(index), "field": check.field, "expect": check.expect, "what": check.what}
        for index, check in enumerate(chain.identity_checks(), start=1)
    ]
    _json({"chain": chain.key, "checks": checks}, out)
    return 0


def cmd_tokens(reg: Registry, args: argparse.Namespace, out: TextIO) -> int:
    tokens = reg.tokens(args.chain)
    if args.json:
        _json([t.to_dict() for t in tokens], out)
        return 0
    if not tokens:
        out.write(f"no tokens registered on {reg.chain(args.chain).key}\n")
        return 0
    rows = [["SYMBOL", "NAME", "STANDARD", "DECIMALS", "ADDRESS"]]
    rows += [[t.symbol, t.name, t.standard, str(t.decimals), t.address] for t in tokens]
    _table(rows, out)
    return 0


def cmd_abi(reg: Registry, args: argparse.Namespace, out: TextIO) -> int:
    if args.name is None:
        for name in reg.abi_names():
            out.write(name + "\n")
        return 0
    _json(reg.abi(args.name), out)
    return 0


def cmd_sources(reg: Registry, args: argparse.Namespace, out: TextIO) -> int:
    chain = reg.chain(args.chain)
    facts = sorted(chain.provenance) if args.field is None else [args.field]
    if args.field is not None and args.field not in chain.provenance:
        out.write(f"{chain.key}: {args.field} has no citation")
        out.write(
            f" ({next(u.why for u in chain.unverified if u.field == args.field)})\n"
            if chain.is_unverified(args.field)
            else "\n"
        )
        return 1
    for fact in facts:
        out.write(f"{fact}\n")
        previous = None
        for cite in chain.provenance[fact]:
            if cite.source != previous:
                source = reg.source(cite.source)
                out.write(f"  {source.title}\n  {source.url}\n")
                previous = cite.source
            out.write(f"  > {cite.quote}\n")
    for item in chain.unverified:
        if args.field is None:
            out.write(f"unverified: {item.field}: {item.why}\n")
    return 0


def cmd_check(reg: Registry, args: argparse.Namespace, out: TextIO) -> int:
    tokens = sum(len(reg.tokens(c.key)) for c in reg.chains())
    out.write(f"ok: {len(reg)} chains, {tokens} tokens, {len(reg.abi_names())} ABIs, {len(reg.sources())} sources\n")
    return 0


def cmd_export(reg: Registry, args: argparse.Namespace, out: TextIO) -> int:
    document = json.dumps(reg.export(), indent=2, ensure_ascii=False) + "\n"
    if args.out is None:
        out.write(document)
    else:
        Path(args.out).write_text(document, encoding="utf-8")
        out.write(f"wrote {args.out}\n")
    return 0


def build_parser() -> argparse.ArgumentParser:
    overlay = argparse.ArgumentParser(add_help=False)
    overlay.add_argument(
        "--overlay",
        action="append",
        default=argparse.SUPPRESS,
        metavar="DIR",
        help="lay chain/token files from DIR over the bundled data (repeatable)",
    )
    parser = argparse.ArgumentParser(
        prog="registry-lab",
        parents=[overlay],
        description="A checked registry of chains, tokens and ABIs, with a source for every fact.",
    )
    parser.add_argument("--version", action="version", version=f"registry-lab {__version__}")
    sub = parser.add_subparsers(dest="command", required=True, metavar="COMMAND")

    p = sub.add_parser("list", parents=[overlay], help="list chains")
    p.add_argument("--family", choices=FAMILIES)
    p.add_argument("--network", choices=NETWORKS)
    p.add_argument("--json", action="store_true")
    p.set_defaults(run=cmd_list)

    p = sub.add_parser("show", parents=[overlay], help="everything about one chain")
    p.add_argument("chain")
    p.add_argument("--json", action="store_true")
    p.set_defaults(run=cmd_show)

    p = sub.add_parser("rpc", parents=[overlay], help="a chain's RPC endpoints, one per line")
    p.add_argument("chain")
    p.add_argument("--kind", choices=RPC_KINDS)
    p.set_defaults(run=cmd_rpc)

    p = sub.add_parser("identify", parents=[overlay], help="which chain has this chain ID, genesis or CAIP-2 id")
    p.add_argument("--chain-id", help="decimal or 0x hex, as eth_chainId returns it")
    p.add_argument("--genesis", help="hash of block 0")
    p.add_argument("--caip2")
    p.add_argument("--json", action="store_true")
    p.set_defaults(run=cmd_identify)

    p = sub.add_parser("probe", parents=[overlay], help="JSON-RPC requests that prove which chain a node serves")
    p.add_argument("chain")
    p.set_defaults(run=cmd_probe)

    p = sub.add_parser("tokens", parents=[overlay], help="registered tokens on a chain")
    p.add_argument("chain")
    p.add_argument("--json", action="store_true")
    p.set_defaults(run=cmd_tokens)

    p = sub.add_parser("abi", parents=[overlay], help="print a standard ABI (no name: list them)")
    p.add_argument("name", nargs="?")
    p.set_defaults(run=cmd_abi)

    p = sub.add_parser("sources", parents=[overlay], help="where each fact about a chain comes from")
    p.add_argument("chain")
    p.add_argument("--field", help="one fact, e.g. genesis.hash")
    p.set_defaults(run=cmd_sources)

    p = sub.add_parser("check", parents=[overlay], help="validate the data (and overlays); exit 1 on any problem")
    p.set_defaults(run=cmd_check)

    p = sub.add_parser("export", parents=[overlay], help="everything as one JSON document")
    p.add_argument("--out", help="write to this file instead of standard output")
    p.set_defaults(run=cmd_export)
    return parser


def main(argv: Sequence[str] | None = None, out: TextIO | None = None, err: TextIO | None = None) -> int:
    out = out or sys.stdout
    err = err or sys.stderr
    args = build_parser().parse_args(argv)
    overlays = getattr(args, "overlay", [])
    try:
        reg = load(*overlays)
        code = int(args.run(reg, args, out))
        # Flush here, inside the try: on Python 3.14 a closed pipe surfaces on the
        # flush the interpreter does after main() returns, where no handler of
        # ours can catch it and the process exits 120. Flushing first turns that
        # into the BrokenPipeError the handler below already knows how to end.
        out.flush()
        return code
    except RegistryError as exc:
        err.write("registry-lab: the data does not pass its checks:\n")
        for problem in exc.problems:
            err.write(f"  - {problem}\n")
        return 1
    except KeyError as exc:
        err.write(f"registry-lab: {exc.args[0]}\n")
        return 1
    except BrokenPipeError:  # `registry-lab export | head`: the reader left, nothing is wrong
        _silence_stdout()
        return 0
    except OSError as exc:
        where = f": {exc.filename}" if exc.filename else ""
        err.write(f"registry-lab: {exc.strerror or exc}{where}\n")
        return 1


def _silence_stdout() -> None:
    """Point stdout at devnull so the interpreter's final flush cannot raise again."""
    import os

    try:
        devnull = os.open(os.devnull, os.O_WRONLY)
        os.dup2(devnull, sys.stdout.fileno())
        os.close(devnull)
    except (OSError, ValueError):
        pass
