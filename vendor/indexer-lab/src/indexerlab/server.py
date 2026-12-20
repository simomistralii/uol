"""A small read-only HTTP API over the index, for explorerlab and scripts.

* ``GET /v1/health``  the index's chain and tip.
* ``GET /v1/coverage``  what is indexed, how it was checked, reorgs seen.
* ``GET /v1/address/<address>/history?limit=50&cursor=B:S&kinds=native,erc20&token=0x..``
* ``GET /v1/address/<address>/summary``
* ``GET /v1/tx/<hash>``  one transaction with every transfer in it.
* ``GET /v1/block/<number>``  one block row: its hash, what was checked, traces, anchoring.

It only reads the SQLite file (opened read-only), never a node, so it can run
beside ``indexer-lab sync``. It binds to 127.0.0.1 by default, refuses
requests whose ``Host`` is not one it answers to (DNS rebinding), and accepts
only GET.
"""

from __future__ import annotations

import json
import re
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import parse_qs, urlsplit

from indexerlab import __version__
from indexerlab.store import ENTRY_KINDS, Store, StoreError

ADDRESS = re.compile(r"^0x[0-9a-fA-F]{40}$")
HASH = re.compile(r"^0x[0-9a-fA-F]{64}$")
CURSOR = re.compile(r"^(\d{1,12}):(\d{1,9})$")


class ApiError(Exception):
    def __init__(self, status: int, message: str) -> None:
        super().__init__(message)
        self.status = status


class IndexServer(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, address: tuple[str, int], database: str) -> None:
        self.database = database
        self.local = threading.local()
        super().__init__(address, _Handler)
        host, port = self.server_address[0], self.server_address[1]
        self.allowed_hosts = {f"{h}:{port}" for h in ("127.0.0.1", "localhost", "[::1]", str(host))}

    def store(self) -> Store:
        store = getattr(self.local, "store", None)
        if store is None:
            store = Store(self.database, readonly=True)
            self.local.store = store
        return store


def _int(query: dict[str, list[str]], name: str, default: int, low: int, high: int) -> int:
    raw = query.get(name, [str(default)])[0]
    if not raw.isdigit() or not low <= int(raw) <= high:
        raise ApiError(400, f"{name} must be a whole number from {low} to {high}")
    return int(raw)


def route(store: Store, path: str, query: dict[str, list[str]]) -> Any:
    parts = [p for p in path.split("/") if p]
    if parts[:1] != ["v1"]:
        raise ApiError(404, "not found; the API lives under /v1")
    rest = parts[1:]
    if rest == ["health"]:
        tip = store.tip()
        return {
            "version": __version__,
            "chain": store.get_meta("chain"),
            "chain_id": store.get_meta("chain_id"),
            "tip": None if tip is None else {"number": tip[0], "hash": tip[1]},
        }
    if rest == ["coverage"]:
        return store.coverage()
    if len(rest) == 3 and rest[0] == "address":
        address = rest[1]
        if not ADDRESS.match(address):
            raise ApiError(400, "address must be 0x and 40 hex digits")
        if rest[2] == "summary":
            return store.summary(address)
        if rest[2] == "history":
            limit = _int(query, "limit", 50, 1, 1000)
            before = None
            if "cursor" in query:
                match = CURSOR.match(query["cursor"][0])
                if not match:
                    raise ApiError(400, "cursor must be BLOCK:SEQ, as a previous page returned it")
                before = (int(match.group(1)), int(match.group(2)))
            kinds = None
            if "kinds" in query:
                kinds = [k for k in query["kinds"][0].split(",") if k]
                if not kinds or set(kinds) - set(ENTRY_KINDS):
                    raise ApiError(400, f"kinds must be a comma-separated list of {', '.join(ENTRY_KINDS)}")
            token = query.get("token", [None])[0]
            if token is not None and not ADDRESS.match(token):
                raise ApiError(400, "token must be a contract address")
            entries = store.history(address, limit=limit, before=before, kinds=kinds, token=token)
            next_cursor = entries[-1]["cursor"] if len(entries) == limit else None
            return {
                "address": address.lower(),
                "entries": entries,
                "next_cursor": next_cursor,
                "coverage": {"first_block": store.first(), "last_block": (store.tip() or (None,))[0]},
            }
    if len(rest) == 2 and rest[0] == "tx":
        if not HASH.match(rest[1]):
            raise ApiError(400, "a transaction hash is 0x and 64 hex digits")
        found = store.transaction(rest[1])
        if found is None:
            raise ApiError(404, "this transaction is not in the index")
        return found
    if len(rest) == 2 and rest[0] == "block":
        if not rest[1].isdigit():
            raise ApiError(400, "block must be a number")
        block = store.block(int(rest[1]))
        if block is None:
            raise ApiError(404, "this block is not in the index")
        return block
    raise ApiError(404, "not found")


class _Handler(BaseHTTPRequestHandler):
    server: IndexServer
    server_version = f"indexer-lab/{__version__}"

    def log_message(self, *args: Any) -> None:
        pass

    def _send(self, status: int, payload: Any) -> None:
        body = json.dumps(payload, default=str).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:  # noqa: N802
        if self.headers.get("Host", "") not in self.server.allowed_hosts:
            self._send(403, {"error": "unexpected Host header"})
            return
        url = urlsplit(self.path)
        try:
            self._send(200, route(self.server.store(), url.path, parse_qs(url.query)))
        except ApiError as exc:
            self._send(exc.status, {"error": str(exc)})
        except StoreError as exc:
            self._send(400, {"error": str(exc)})

    def _refuse(self) -> None:
        self._send(405, {"error": "this API is read-only: GET only"})

    do_POST = do_PUT = do_DELETE = do_PATCH = _refuse  # noqa: N815


def make_server(database: str, host: str = "127.0.0.1", port: int = 8700) -> IndexServer:
    return IndexServer((host, port), database)
