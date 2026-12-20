"""``indexer-lab``: sync the index, query it, serve it.

Exit codes: 0 ok; 1 the nodes failed or sync had to stop; 2 bad usage or
config; 3 nothing found.
"""

from __future__ import annotations

import argparse
import contextlib
import json
import logging
import sys
import time
from collections.abc import Sequence
from typing import Any

from rpcmesh.errors import ConfigError, MeshError, PolicyError

from indexerlab import __version__, config, evm
from indexerlab.hashing import BACKEND
from indexerlab.indexer import Indexer, SyncError
from indexerlab.store import ENTRY_KINDS, Store, StoreError

EXIT_OK, EXIT_FAIL, EXIT_USAGE, EXIT_MISSING = 0, 1, 2, 3


def _print(payload: Any) -> None:
    print(json.dumps(payload, indent=2, default=str))


def _store_path(args: argparse.Namespace) -> str:
    if args.db:
        return str(args.db)
    if args.config:
        return str(config.load(args.config).database)
    raise ConfigError("give --config or --db")


def cmd_sync(args: argparse.Namespace) -> int:
    cfg = config.load(args.config)
    store = Store(cfg.database)
    indexer = Indexer(cfg.build_mesh(), store, cfg.settings)
    while True:
        report = indexer.sync(max_blocks=args.max_blocks, until=args.until)
        _print(report.as_dict())
        if not args.follow:
            return EXIT_OK if not report.stopped.startswith("nodes unavailable") else EXIT_FAIL
        time.sleep(args.interval)


def cmd_check(args: argparse.Namespace) -> int:
    """Fetch one block and its receipts and check them, without writing anything."""
    cfg = config.load(args.config)
    mesh = cfg.build_mesh()
    block = mesh.call("eth_getBlockByNumber", hex(args.number), True)
    if block is None:
        _print({"error": f"no node has block {args.number}"})
        return EXIT_MISSING
    source = mesh.answered_by
    receipts = mesh.call("eth_getBlockReceipts", block["hash"])
    report = evm.verify_block(block, receipts, senders=not args.no_senders)
    _print({"served_by": source, "keccak": BACKEND, **report.as_dict()})
    return EXIT_OK if report.ok else EXIT_FAIL


def cmd_history(args: argparse.Namespace) -> int:
    store = Store(_store_path(args), readonly=True)
    before = None
    if args.cursor:
        block, _, seq = args.cursor.partition(":")
        before = (int(block), int(seq))
    kinds = args.kinds.split(",") if args.kinds else None
    entries = store.history(args.address, limit=args.limit, before=before, kinds=kinds, token=args.token)
    _print(
        {
            "address": args.address.lower(),
            "entries": entries,
            "next_cursor": entries[-1]["cursor"] if len(entries) == args.limit else None,
        }
    )
    return EXIT_OK if entries else EXIT_MISSING


def cmd_summary(args: argparse.Namespace) -> int:
    _print(Store(_store_path(args), readonly=True).summary(args.address))
    return EXIT_OK


def cmd_tx(args: argparse.Namespace) -> int:
    found = Store(_store_path(args), readonly=True).transaction(args.hash)
    if found is None:
        _print({"error": "this transaction is not in the index"})
        return EXIT_MISSING
    _print(found)
    return EXIT_OK


def cmd_coverage(args: argparse.Namespace) -> int:
    _print(Store(_store_path(args), readonly=True).coverage())
    return EXIT_OK


def cmd_serve(args: argparse.Namespace) -> int:
    from indexerlab.server import make_server

    path = _store_path(args)
    Store(path, readonly=True).close()  # fail now if the file is not an index
    server = make_server(path, args.host, args.port)
    print(f"serving {path} on http://{args.host}:{server.server_address[1]}/v1", flush=True)
    with contextlib.suppress(KeyboardInterrupt):
        server.serve_forever()
    return EXIT_OK


def _whole(text: str) -> int:
    if not text.isdigit():
        raise argparse.ArgumentTypeError("must be a whole number")
    return int(text)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="indexer-lab", description="A self-hosted EVM indexer for your own nodes.")
    parser.add_argument("--version", action="version", version=f"indexer-lab {__version__}")
    parser.add_argument("-v", "--verbose", action="store_true", help="log what sync does")
    sub = parser.add_subparsers(dest="command", required=True)

    sync = sub.add_parser("sync", help="index new blocks from your nodes")
    sync.add_argument("-c", "--config", required=True)
    sync.add_argument("--max-blocks", type=_whole)
    sync.add_argument("--until", type=_whole, help="stop at this block")
    sync.add_argument("--follow", action="store_true", help="keep going as new blocks arrive")
    sync.add_argument("--interval", type=float, default=5.0, help="seconds between rounds with --follow")
    sync.set_defaults(func=cmd_sync)

    check = sub.add_parser("check", help="fetch one block and check it against its hashes; writes nothing")
    check.add_argument("-c", "--config", required=True)
    check.add_argument("number", type=_whole)
    check.add_argument("--no-senders", action="store_true", help="skip signature recovery (faster)")
    check.set_defaults(func=cmd_check)

    def reader(p: argparse.ArgumentParser) -> None:
        p.add_argument("-c", "--config")
        p.add_argument("--db", help="the index file (instead of --config)")

    history = sub.add_parser("history", help="everything that involves an address, newest first")
    reader(history)
    history.add_argument("address")
    history.add_argument("--limit", type=_whole, default=50)
    history.add_argument("--cursor", help="BLOCK:SEQ from the previous page")
    history.add_argument("--kinds", help=f"comma-separated: {', '.join(ENTRY_KINDS)}")
    history.add_argument("--token", help="only this token contract")
    history.set_defaults(func=cmd_history)

    summary = sub.add_parser("summary", help="counts and tokens for an address")
    reader(summary)
    summary.add_argument("address")
    summary.set_defaults(func=cmd_summary)

    tx = sub.add_parser("tx", help="one transaction and every transfer in it")
    reader(tx)
    tx.add_argument("hash")
    tx.set_defaults(func=cmd_tx)

    coverage = sub.add_parser("coverage", help="what is indexed and how it was checked")
    reader(coverage)
    coverage.set_defaults(func=cmd_coverage)

    serve = sub.add_parser("serve", help="a read-only local HTTP API over the index")
    reader(serve)
    serve.add_argument("--host", default="127.0.0.1")
    serve.add_argument("--port", type=int, default=8700)
    serve.set_defaults(func=cmd_serve)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    logging.basicConfig(level=logging.INFO if args.verbose else logging.WARNING, format="%(levelname)s %(message)s")
    try:
        result: int = args.func(args)
        return result
    except (ConfigError, PolicyError, StoreError, ValueError) as exc:
        print(f"indexer-lab: {exc}", file=sys.stderr)
        return EXIT_USAGE
    except (SyncError, MeshError) as exc:
        print(f"indexer-lab: {exc}", file=sys.stderr)
        return EXIT_FAIL
