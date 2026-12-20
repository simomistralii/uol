"""Deterministic Bitcoin-family chains and Core-style nodes that serve them.

Real where the indexer checks: block 0 is the real genesis block of the chain
(regtest serves Bitcoin's genesis coinbase, byte for byte); every later header
hashes to its block hash and meets its target (``bits`` 0x207fffff, regtest's,
with scrypt for Litecoin and Dogecoin); transactions are real serialised
transactions, segwit or not, whose txids hash up to the merkle root, and they
spend outputs created earlier on the same chain. Not real: signatures and
scripts are never executed, so the signatures are placeholders.

In process::

    chain = FakeUtxoChain("bitcoin-regtest")
    mesh = Mesh("bitcoin-regtest", [FakeCoreNode(chain, "a")])

Over HTTP::

    python tools/fakeutxo.py --chain bitcoin-regtest --blocks 30 --port 0
"""

from __future__ import annotations

import argparse
import contextlib
import copy
import hashlib
import importlib.util
import json
import sys
import threading
from collections.abc import Mapping
from functools import cache, lru_cache
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
if importlib.util.find_spec("indexerlab") is None:  # an installed indexer-lab (the wheel test) wins
    sys.path.insert(0, str(ROOT / "src"))

import registrylab  # noqa: E402
from rpcmesh.policy import Endpoint  # noqa: E402

from indexerlab import utxo  # noqa: E402

#: Bitcoin's genesis coinbase, as every Bitcoin network (regtest included) has it.
GENESIS_COINBASE = (
    "01000000010000000000000000000000000000000000000000000000000000000000000000ffffffff4d04ffff001d0104455468652054"
    "696d65732030332f4a616e2f32303039204368616e63656c6c6f72206f6e206272696e6b206f66207365636f6e64206261696c6f7574"
    "20666f722062616e6b73ffffffff0100f2052a01000000434104678afdb0fe5548271967f1a67130b7105cd6a828e03909a67962e0ea"
    "1f61deb649f6bc3f4cef38c4f35504e51ec112de5c384df7ba0b8d578a4c702b6bf11d5fac00000000"
)
EASY_BITS = 0x207FFFFF
COIN = 100_000_000


def _vi(n: int) -> bytes:
    return utxo._varint(n)


def _h(*parts: object) -> bytes:
    return hashlib.sha256(":".join(str(p) for p in parts).encode()).digest()


def _script(kind: str, seed: bytes) -> bytes:
    if kind == "p2pkh":
        return b"\x76\xa9\x14" + seed[:20] + b"\x88\xac"
    if kind == "p2sh":
        return b"\xa9\x14" + seed[:20] + b"\x87"
    if kind == "p2wpkh":
        return b"\x00\x14" + seed[:20]
    if kind == "p2wsh":
        return b"\x00\x20" + seed[:32]
    if kind == "p2tr":
        return b"\x51\x20" + seed[:32]
    if kind == "p2pk":
        return b"\x21\x02" + seed[:32] + b"\xac"
    if kind == "op_return":
        return b"\x6a\x08" + seed[:8]
    raise ValueError(kind)


#: Named wallets: each owns one script, so tests can ask for "alice"'s history.
WALLETS = {"alice": "p2wpkh", "bob": "p2pkh", "carol": "p2tr", "dave": "p2sh", "erin": "p2pk"}


@cache
def wallet_script(name: str) -> bytes:
    return _script(WALLETS[name], _h("wallet", name) + _h("wallet2", name))


def wallet_address(name: str, chain: str) -> str | None:
    params = utxo.AddressParams.of(registrylab.load().chain(chain))
    return utxo.classify(wallet_script(name), params)[1]


def _tx(
    inputs: list[tuple[str, int]],
    outputs: list[tuple[int, bytes]],
    *,
    witness: bool,
    coinbase_height: int | None = None,
) -> bytes:
    body = bytearray()
    body += _vi(len(inputs))
    for prev, n in inputs:
        body += bytes.fromhex(prev)[::-1] + n.to_bytes(4, "little")
        sig = (
            (b"\x03" + coinbase_height.to_bytes(3, "little"))
            if coinbase_height is not None
            else (b"" if witness else b"\x02\x51\x51")
        )
        body += _vi(len(sig)) + sig + b"\xff\xff\xff\xff"
    body += _vi(len(outputs))
    for value, script in outputs:
        body += value.to_bytes(8, "little") + _vi(len(script)) + script
    version = (2).to_bytes(4, "little")
    if witness:
        wit = b"".join(b"\x02" + b"\x47" + b"\x30" * 71 + b"\x21" + b"\x02" * 33 for _ in inputs)
        return version + b"\x00\x01" + bytes(body) + wit + b"\x00\x00\x00\x00"
    return version + bytes(body) + b"\x00\x00\x00\x00"


class FakeUtxoChain:
    """Blocks 0..``length`` of one Bitcoin-family chain."""

    def __init__(
        self,
        chain: str = "bitcoin-regtest",
        length: int = 30,
        *,
        branch: str = "main",
        fork_at: int | None = None,
        parent: FakeUtxoChain | None = None,
    ) -> None:
        self.key = chain
        self.entry = registrylab.load().chain(chain)
        self.length = length
        self.branch = branch
        self.fork_at = fork_at
        self.blocks: list[dict[str, Any]] = []
        self.raw: dict[str, str] = {}
        self.pool: list[tuple[str, int, int]] = []  # unspent (txid, n, value) the script may spend
        if parent is not None and fork_at is not None:
            self.blocks = copy.deepcopy(parent.blocks[:fork_at])
            self.raw = dict(parent.raw)
            self.pool = list(parent._pools[fork_at - 1])
            self._pools = list(parent._pools[:fork_at])
        else:
            self._pools: list[list[tuple[str, int, int]]] = []
            self._genesis()
        while len(self.blocks) <= length:
            self._add(len(self.blocks))

    def fork(self, at: int, branch: str = "fork") -> FakeUtxoChain:
        return FakeUtxoChain(self.key, self.length, branch=branch, fork_at=at, parent=self)

    @property
    def head(self) -> int:
        return len(self.blocks) - 1

    def _genesis(self) -> None:
        g = self.entry.bitcoin.genesis_header
        if self.key.startswith("bitcoin"):
            txs = [GENESIS_COINBASE]
            txids = [utxo.parse_tx(bytes.fromhex(GENESIS_COINBASE)).txid]
        else:
            txs, txids = [], [g.merkle_root]  # header only: block 0 is never indexed here
        block = {
            "hash": self.entry.genesis_hash,
            "height": 0,
            "version": g.version,
            "merkleroot": g.merkle_root,
            "time": g.time,
            "bits": f"{g.bits:08x}",
            "nonce": g.nonce,
            "tx": txids,
        }
        assert utxo.sha256d(utxo.header_bytes(block))[::-1].hex() == self.entry.genesis_hash
        for txid, raw in zip(txids, txs):
            self.raw[txid] = raw
        self.blocks.append(block)
        self._pools.append([])

    def _add(self, height: int) -> None:
        branch = self.branch if self.fork_at is not None and height >= self.fork_at else "main"
        witness_ok = self.entry.bitcoin.bech32_hrp is not None
        raws: list[bytes] = []
        miner = wallet_script("alice" if witness_ok else "bob")
        extra = 1 if branch == "main" else 2 + sum(map(ord, branch)) % 5
        raws.append(
            _tx(
                [("00" * 32, 0xFFFFFFFF)],
                [(50 * COIN + extra, miner), (0, _script("op_return", _h(height, branch)))],
                witness=False,
                coinbase_height=height,
            )
        )
        spendable = [p for p in self.pool]
        new_pool: list[tuple[str, int, int]] = []
        names = list(WALLETS) if witness_ok else ["bob", "dave", "erin"]
        for k in range(min(2, len(spendable))):
            prev_txid, prev_n, value = spendable[k]
            to = names[(height + k) % len(names)]
            change = names[(height + k + 1) % len(names)]
            pay = value // 3 + extra
            outputs = [(pay, wallet_script(to)), (value - pay - 1000, wallet_script(change))]
            raws.append(_tx([(prev_txid, prev_n)], outputs, witness=witness_ok and k == 0))
        used = {(t, n) for t, n, _ in spendable[: min(2, len(spendable))]}
        self.pool = [p for p in self.pool if (p[0], p[1]) not in used]
        txids = [utxo.parse_tx(r).txid for r in raws]
        for raw, txid in zip(raws, txids):
            self.raw[txid] = raw.hex()
            tx = utxo.parse_tx(raw)
            for n, out in enumerate(tx.outputs):
                if out.value and out.script[:1] != b"\x6a":
                    new_pool.append((txid, n, out.value))
        self.pool += new_pool  # coinbase outputs mature at once here; nothing checks maturity
        parent = self.blocks[height - 1]
        block = {
            "height": height,
            "version": 0x20000000,
            "previousblockhash": parent["hash"],
            "merkleroot": utxo.merkle_root(txids),
            "time": parent["time"] + 600,
            "bits": f"{EASY_BITS:08x}",
            "nonce": 0,
            "tx": txids,
        }
        while True:
            header = utxo.header_bytes(block)
            if utxo.pow_hash(header, self.key) <= utxo.target(EASY_BITS):
                break
            block["nonce"] += 1
        block["hash"] = utxo.sha256d(header)[::-1].hex()
        self.blocks.append(block)
        self._pools.append(list(self.pool))


LIES = ("output-value", "drop-tx", "header", "pow")


class FakeCoreNode:
    """A Bitcoin Core (or Litecoin, Dogecoin Core) style JSON-RPC node; also an rpc-mesh transport."""

    def __init__(
        self,
        chain: FakeUtxoChain,
        name: str,
        *,
        dogecoin_style: bool = False,
        lie: str | None = None,
        head: int | None = None,
    ) -> None:
        if lie is not None and lie not in LIES:
            raise ValueError(f"lie must be one of {', '.join(LIES)}")
        self.chain = chain
        self.name = name
        self.dogecoin_style = dogecoin_style
        self.lie = lie
        self.head = chain.head if head is None else head
        self.endpoint = Endpoint(f"http://fake-{name}.invalid", "http", f"fake-{name}", None, "")
        self.calls: list[str] = []
        self.lock = threading.Lock()

    def switch(self, chain: FakeUtxoChain, head: int | None = None) -> None:
        self.chain = chain
        self.head = chain.head if head is None else head

    def _by_hash(self, block_hash: str) -> dict[str, Any] | None:
        for block in self.chain.blocks[: self.head + 1]:
            if block["hash"] == block_hash or (self.lie and self._shape(block)["hash"] == block_hash):
                return self._shape(block)
        return None

    def _shape(self, block: Mapping[str, Any]) -> dict[str, Any]:
        out = copy.deepcopy(dict(block))
        if out["height"] == 0:
            return out
        if self.lie == "drop-tx" and len(out["tx"]) > 1:
            out["tx"] = out["tx"][:-1]
        if self.lie == "header":
            out["time"] += 1
        if self.lie == "pow":
            while utxo.pow_hash(utxo.header_bytes(out), self.chain.key) <= utxo.target(EASY_BITS):
                out["nonce"] += 1
            out["hash"] = utxo.sha256d(utxo.header_bytes(out))[::-1].hex()
        return out

    def _raw(self, txid: str) -> str:
        raw = self.chain.raw[txid]
        if self.lie == "output-value" and not utxo.parse_tx(bytes.fromhex(raw)).coinbase:
            tx = bytearray(bytes.fromhex(raw))
            # The first output's value sits right after the inputs; bump its lowest byte.
            parsed = utxo.parse_tx(bytes(tx))
            needle = parsed.outputs[0].value.to_bytes(8, "little")
            at = bytes(tx).find(needle)
            tx[at] ^= 0x01
            return bytes(tx).hex()
        return raw

    def handle(self, method: str, params: list[Any]) -> Any:
        self.calls.append(method)
        if method == "getblockcount":
            return self.head
        if method == "getblockchaininfo":
            return {"chain": self.chain.entry.bitcoin.chain_name, "blocks": self.head}
        if method == "getblockhash":
            n = int(params[0])
            if not 0 <= n <= self.head:
                raise _Fail(-8, "Block height out of range")
            block = self._shape(self.chain.blocks[n])
            return block["hash"]
        if method == "getblock":
            verbosity: Any = params[1] if len(params) > 1 else 1
            if self.dogecoin_style and not isinstance(verbosity, bool):
                raise _Fail(-1, "JSON value is not a boolean as expected")
            block = self._by_hash(str(params[0]))
            if block is None:
                raise _Fail(-5, "Block not found")
            if verbosity is True or verbosity == 1:
                return block
            if verbosity in (0, False):
                raise _Fail(-1, "raw blocks are not served by this fake node")
            block["tx"] = [{"txid": t, "hex": self._raw(t)} for t in block["tx"]]
            return block
        if method == "getrawtransaction":
            txid = str(params[0])
            if txid not in self.chain.raw:
                raise _Fail(-5, "No such mempool or blockchain transaction")
            return self._raw(txid)
        raise _Fail(-32601, "Method not found")

    def _one(self, request: Mapping[str, Any]) -> dict[str, Any]:
        rid = request.get("id")
        try:
            return {
                "jsonrpc": "2.0",
                "id": rid,
                "result": self.handle(str(request.get("method")), list(request.get("params") or [])),
            }
        except _Fail as exc:
            return {"jsonrpc": "2.0", "id": rid, "error": {"code": exc.code, "message": exc.message}}

    def post(self, payload: Any) -> Any:
        with self.lock:
            if isinstance(payload, list):
                return [self._one(item) for item in payload]
            return self._one(payload)


class _Fail(Exception):
    def __init__(self, code: int, message: str) -> None:
        super().__init__(message)
        self.code, self.message = code, message


@lru_cache(maxsize=8)
def cached_chain(chain: str = "bitcoin-regtest", length: int = 30) -> FakeUtxoChain:
    return FakeUtxoChain(chain, length)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--chain", default="bitcoin-regtest")
    parser.add_argument("--blocks", type=int, default=30)
    parser.add_argument("--head", type=int)
    parser.add_argument("--port", type=int, default=0)
    parser.add_argument("--name", default="http")
    parser.add_argument("--lie", choices=LIES)
    args = parser.parse_args(argv)
    node = FakeCoreNode(
        FakeUtxoChain(args.chain, args.blocks),
        args.name,
        lie=args.lie,
        head=args.head,
        dogecoin_style=args.chain == "dogecoin",
    )
    forks: dict[int, FakeUtxoChain] = {}

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *a: Any) -> None:
            pass

        def do_POST(self) -> None:  # noqa: N802
            body = json.loads(self.rfile.read(int(self.headers.get("Content-Length", "0"))) or b"null")
            requests = body if isinstance(body, list) else [body]
            answers = []
            for request in requests:
                method, params = request.get("method"), request.get("params") or []
                if method == "fake_setHead":
                    node.head = int(params[0])
                    answers.append({"jsonrpc": "2.0", "id": request.get("id"), "result": True})
                elif method == "fake_fork":
                    at = int(params[0])
                    forks.setdefault(at, node.chain.fork(at, str(params[1]) if len(params) > 1 else "fork"))
                    node.switch(forks[at], node.head)
                    answers.append({"jsonrpc": "2.0", "id": request.get("id"), "result": True})
                else:
                    answers.append(node._one(request))
            out = json.dumps(answers if isinstance(body, list) else answers[0]).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(out)))
            self.end_headers()
            self.wfile.write(out)

    server = ThreadingHTTPServer(("127.0.0.1", args.port), Handler)
    print(f"listening http://127.0.0.1:{server.server_address[1]}", flush=True)
    with contextlib.suppress(KeyboardInterrupt):
        server.serve_forever()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
