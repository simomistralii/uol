"""Deterministic EVM chains and nodes that serve them, honestly or not.

Every block here is real in the sense that matters to the indexer: headers
hash to their block hash, transactions are signed with secp256k1 and hash to
their hash, and the transaction, receipt and withdrawal roots are the real
trie roots. So a lie has to break a hash, or be told consistently by a
forked chain, just as a real lying node would have to.

What is not real: there is no EVM. Receipts, logs and call traces are written
to match a script of transfers (native, internal, ERC-20, ERC-721, ERC-1155,
withdrawals, a failing transaction, a contract creation), not computed.

In process::

    chain = FakeChain()
    node = FakeEvmNode(chain, "a")
    mesh = Mesh("anvil", [node])

Over HTTP (the end-to-end tests start this)::

    python tools/fakechain.py --port 0 --blocks 40 --traces callTracer

prints ``listening http://127.0.0.1:PORT``. Test-only methods ``fake_setHead``
and ``fake_fork`` move the node's head and switch it to a forked branch.
"""

from __future__ import annotations

import argparse
import contextlib
import copy
import hashlib
import json
import sys
import threading
from collections.abc import Callable, Mapping
from functools import cache, lru_cache
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
try:  # an installed indexer-lab (the wheel test) wins over the checkout
    import indexerlab  # noqa: F401
except ImportError:  # pragma: no cover - only when nothing is installed
    sys.path.insert(0, str(ROOT / "src"))

from rpcmesh.policy import Endpoint  # noqa: E402

from indexerlab import evm, rlp, secp256k1  # noqa: E402
from indexerlab.hashing import keccak  # noqa: E402
from indexerlab.tokens import TRANSFER, TRANSFER_BATCH, TRANSFER_SINGLE  # noqa: E402
from indexerlab.trie import ordered_root  # noqa: E402

CHAIN_ID = 31337  # anvil's, so rpc-mesh's built-in "anvil" chain verifies it
GWEI = 10**9
BASE_FEE = 7 * GWEI
EMPTY_UNCLES = evm.hexstr(keccak(rlp.encode([])))
EMPTY_REQUESTS = "0xe3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
ZERO32 = "0x" + "00" * 32
ZERO_BLOOM = "0x" + "00" * 256
ZERO_ADDRESS = "0x" + "00" * 20


def _secret(name: str) -> int:
    return int.from_bytes(hashlib.sha256(f"indexer-lab fake account {name}".encode()).digest(), "big") % secp256k1.N


@cache
def account(name: str) -> str:
    return evm.address_of(secp256k1.public_key(_secret(name)))


def contract(name: str) -> str:
    return evm.hexstr(keccak(f"indexer-lab fake contract {name}".encode())[12:])


PEOPLE = ("alice", "bob", "carol", "dave")
TOKEN, NFT, MULTI, ROUTER, VAULT = (contract(n) for n in ("token", "nft", "multi", "router", "vault"))


def _word(value: int) -> str:
    return value.to_bytes(32, "big").hex()


def _topic_address(address: str) -> str:
    return "0x" + "00" * 12 + address[2:]


def _h(*parts: object) -> str:
    return "0x" + hashlib.sha256(":".join(str(p) for p in parts).encode()).hexdigest()


class _Tx:
    """One scripted transaction: what it is, and what it does."""

    def __init__(
        self,
        sender: str,
        to: str | None,
        value: int,
        *,
        kind: int = 2,
        data: str = "0x",
        fails: bool = False,
        logs: list[dict[str, Any]] | None = None,
        calls: list[dict[str, Any]] | None = None,
        gas: int = 21_000,
    ) -> None:
        self.sender, self.to, self.value, self.kind, self.data = sender, to, value, kind, data
        self.fails, self.logs, self.calls, self.gas = fails, logs or [], calls or [], gas


def _erc20_log(sender: str, recipient: str, amount: int) -> dict[str, Any]:
    return {
        "address": TOKEN,
        "topics": [TRANSFER, _topic_address(account(sender)), _topic_address(account(recipient))],
        "data": "0x" + _word(amount),
    }


def _script(number: int, branch: str) -> list[_Tx]:
    """The transactions of block ``number`` on ``branch``. Branches differ from their fork point."""
    shift = 0 if branch == "main" else 1 + sum(map(ord, branch)) % 7
    payee = PEOPLE[(1 + shift) % 4]
    txs = [_Tx("alice", account(payee), (number + shift) * 10**15)]
    if number % 2 == 0:
        txs.append(_Tx("bob", account("carol"), number * 10**14, kind=0))
    if number % 3 == 0:
        amount = (number + shift) * 10**6
        txs.append(
            _Tx(
                "carol",
                TOKEN,
                0,
                data="0xa9059cbb" + _word(int(account("dave"), 16)) + _word(amount),
                logs=[_erc20_log("carol", "dave", amount)],
                gas=51_000,
            )
        )
    if number % 4 == 1:
        forwarded = (number + shift) * 10**13
        child = contract(f"child-{number}-{branch}")
        calls = [
            {"type": "CALL", "from": ROUTER, "to": account("alice"), "value": forwarded},
            {
                "type": "DELEGATECALL",
                "from": ROUTER,
                "to": VAULT,
                "value": forwarded,  # reports a value, moves none
                "calls": [{"type": "STATICCALL", "from": ROUTER, "to": TOKEN}],
            },
            {
                "type": "CALL",
                "from": ROUTER,
                "to": account("bob"),
                "value": 5,
                "error": "execution reverted",
                "calls": [{"type": "CALL", "from": account("bob"), "to": account("carol"), "value": 3}],
            },
            {
                "type": "CREATE2",
                "from": ROUTER,
                "to": child,
                "value": 7,
                "calls": [{"type": "SELFDESTRUCT", "from": child, "to": account("carol"), "value": 7}],
            },
        ]
        batch = "0x" + _word(64) + _word(160) + _word(2) + _word(1) + _word(2) + _word(2) + _word(10) + _word(20)
        logs = [
            {
                "address": NFT,
                "topics": [
                    TRANSFER,
                    _topic_address(ZERO_ADDRESS),
                    _topic_address(account("dave")),
                    "0x" + _word(number),
                ],
                "data": "0x",
            },
            {
                "address": MULTI,
                "topics": [
                    TRANSFER_SINGLE,
                    _topic_address(ROUTER),
                    _topic_address(account("dave")),
                    _topic_address(account("alice")),
                ],
                "data": "0x" + _word(7) + _word(3),
            },
            {
                "address": MULTI,
                "topics": [
                    TRANSFER_BATCH,
                    _topic_address(ROUTER),
                    _topic_address(account("alice")),
                    _topic_address(account("bob")),
                ],
                "data": batch,
            },
        ]
        txs.append(_Tx("dave", ROUTER, forwarded * 2, data="0x12345678", calls=calls, logs=logs, gas=120_000))
    if number % 5 == 2:
        txs.append(
            _Tx(
                "alice",
                ROUTER,
                10**15,
                data="0xdeadbeef",
                fails=True,
                gas=30_000,
                calls=[{"type": "CALL", "from": ROUTER, "to": account("bob"), "value": 10**15}],
            )
        )
    if number == 3:
        txs.append(_Tx("bob", None, 10**12, data="0x6000600055", gas=60_000))
    return txs


class FakeChain:
    """Blocks 0..``length`` of a deterministic chain; ``fork`` makes a branch."""

    def __init__(
        self, length: int = 40, *, branch: str = "main", fork_at: int | None = None, parent: FakeChain | None = None
    ) -> None:
        self.length = length
        self.branch = branch
        self.fork_at = fork_at
        self.parent = parent
        self.blocks: list[dict[str, Any]] = []
        self.receipts: list[list[dict[str, Any]]] = []
        self.frames: list[list[dict[str, Any]]] = []
        self.nonces: dict[str, int] = {}
        self._build()

    def fork(self, at: int, branch: str = "fork") -> FakeChain:
        """Same blocks below ``at``, different ones from ``at`` on (and as long)."""
        return FakeChain(self.length, branch=branch, fork_at=at, parent=self)

    @property
    def head(self) -> int:
        return len(self.blocks) - 1

    def _build(self) -> None:
        if self.parent is not None and self.fork_at is not None:
            keep = self.fork_at
            self.blocks = copy.deepcopy(self.parent.blocks[:keep])
            self.receipts = copy.deepcopy(self.parent.receipts[:keep])
            self.frames = copy.deepcopy(self.parent.frames[:keep])
            self.nonces = dict(self.parent._nonces_at[keep - 1])
            self._nonces_at = list(self.parent._nonces_at[:keep])
        else:
            self._nonces_at: list[dict[str, int]] = []
        while len(self.blocks) <= self.length:
            self._add(len(self.blocks))

    def _sign(self, tx: dict[str, Any], name: str) -> None:
        digest, _ = evm.signing_hash({**tx, "v": hex(CHAIN_ID * 2 + 35), "yParity": "0x0"})
        secret = _secret(name)
        nonce = int.from_bytes(hashlib.sha256(digest + secret.to_bytes(32, "big")).digest(), "big") % secp256k1.N
        recid, r, s = secp256k1.sign(digest, secret, nonce or 1)
        tx["r"], tx["s"] = hex(r), hex(s)
        if tx["type"] == "0x0":
            tx["v"] = hex(CHAIN_ID * 2 + 35 + recid)
        else:
            tx["v"] = tx["yParity"] = hex(recid)

    def _add(self, number: int) -> None:
        branch = self.branch if self.fork_at is not None and number >= self.fork_at else "main"
        script = _script(number, branch) if number else []
        txs: list[dict[str, Any]] = []
        receipts: list[dict[str, Any]] = []
        frames: list[dict[str, Any]] = []
        cumulative = 0
        log_index = 0
        for index, item in enumerate(script):
            name = next(p for p in PEOPLE if account(p) == account(item.sender))
            nonce = self.nonces.get(name, 0)
            self.nonces[name] = nonce + 1
            tx: dict[str, Any] = {
                "type": hex(item.kind),
                "chainId": hex(CHAIN_ID),
                "nonce": hex(nonce),
                "gas": hex(item.gas + 10_000),
                "to": item.to,
                "value": hex(item.value),
                "input": item.data,
                "from": account(item.sender),
                "transactionIndex": hex(index),
                "blockNumber": hex(number),
            }
            if item.kind == 0:
                tx["gasPrice"] = hex(9 * GWEI)
                price = 9 * GWEI
            else:
                tx.update(maxFeePerGas=hex(20 * GWEI), maxPriorityFeePerGas=hex(GWEI), accessList=[])
                tx["gasPrice"] = hex(BASE_FEE + GWEI)
                price = BASE_FEE + GWEI
            self._sign(tx, name)
            tx["hash"] = evm.hexstr(evm.tx_hash(tx))
            cumulative += item.gas
            created = evm.contract_address(tx["from"], nonce) if item.to is None and not item.fails else None
            logs = (
                []
                if item.fails
                else [
                    {
                        **entry,
                        "logIndex": hex(log_index + n),
                        "transactionHash": tx["hash"],
                        "transactionIndex": hex(index),
                        "blockNumber": hex(number),
                        "removed": False,
                    }
                    for n, entry in enumerate(item.logs)
                ]
            )
            log_index += len(logs)
            receipts.append(
                {
                    "type": hex(item.kind),
                    "status": "0x0" if item.fails else "0x1",
                    "cumulativeGasUsed": hex(cumulative),
                    "gasUsed": hex(item.gas),
                    "logsBloom": ZERO_BLOOM,
                    "logs": logs,
                    "transactionHash": tx["hash"],
                    "transactionIndex": hex(index),
                    "blockNumber": hex(number),
                    "from": tx["from"],
                    "to": item.to,
                    "contractAddress": created,
                    "effectiveGasPrice": hex(price),
                }
            )
            top: dict[str, Any] = {
                "type": "CREATE" if item.to is None else "CALL",
                "from": tx["from"],
                "to": item.to or created or ZERO_ADDRESS,
                "value": item.value,
                "calls": copy.deepcopy(item.calls),
            }
            if item.fails:
                top["error"] = "execution reverted"
            frames.append(top)
            txs.append(tx)
        withdrawals = (
            [
                {
                    "index": hex(number * 2 + k),
                    "validatorIndex": hex(100 + k),
                    "address": account(PEOPLE[k]),
                    "amount": hex(1_000 + number),
                }
                for k in range(2)
            ]
            if number
            else []
        )
        parent = self.blocks[number - 1]["hash"] if number else ZERO32
        header: dict[str, Any] = {
            "parentHash": parent,
            "sha3Uncles": EMPTY_UNCLES,
            "miner": account("alice"),
            "stateRoot": _h("state", number, branch),
            "logsBloom": ZERO_BLOOM,
            "difficulty": "0x0",
            "number": hex(number),
            "gasLimit": hex(30_000_000),
            "gasUsed": hex(cumulative),
            "timestamp": hex(1_700_000_000 + 12 * number),
            "extraData": "0x" + branch.encode().hex(),
            "mixHash": _h("randao", number, branch),
            "nonce": "0x0000000000000000",
            "baseFeePerGas": hex(BASE_FEE),
            "blobGasUsed": "0x0",
            "excessBlobGas": "0x0",
            "parentBeaconBlockRoot": _h("beacon", number, branch),
            "requestsHash": EMPTY_REQUESTS,
        }
        header["transactionsRoot"] = evm.hexstr(ordered_root([evm.tx_envelope(t) for t in txs]))
        header["receiptsRoot"] = evm.hexstr(ordered_root([evm.receipt_envelope(r) for r in receipts]))
        header["withdrawalsRoot"] = evm.hexstr(ordered_root([evm.withdrawal_rlp(w) for w in withdrawals]))
        block_hash = evm.hexstr(evm.header_hash(header))
        for tx in txs:
            tx["blockHash"] = block_hash
        for receipt in receipts:
            receipt["blockHash"] = block_hash
            for entry in receipt["logs"]:
                entry["blockHash"] = block_hash
        self.blocks.append(
            {
                **header,
                "hash": block_hash,
                "size": "0x400",
                "transactions": txs,
                "uncles": [],
                "withdrawals": withdrawals,
            }
        )
        self.receipts.append(receipts)
        self.frames.append(frames)
        self._nonces_at.append(dict(self.nonces))

    # -- what a node would answer -----------------------------------------------------
    def block(self, number: int, full: bool) -> dict[str, Any]:
        block = copy.deepcopy(self.blocks[number])
        if not full:
            block["transactions"] = [t["hash"] for t in block["transactions"]]
        return block

    def by_hash(self, block_hash: str) -> int | None:
        for number, block in enumerate(self.blocks):
            if block["hash"] == block_hash.lower():
                return number
        return None

    def call_traces(self, number: int) -> list[dict[str, Any]]:
        def render(frame: Mapping[str, Any]) -> dict[str, Any]:
            out = {
                "type": frame["type"],
                "from": frame["from"],
                "to": frame["to"],
                "gas": "0x0",
                "gasUsed": "0x0",
                "input": "0x",
                "output": "0x",
            }
            if frame["type"] != "STATICCALL":
                out["value"] = hex(frame.get("value", 0))
            if frame.get("error"):
                out["error"] = frame["error"]
            if frame.get("calls"):
                out["calls"] = [render(c) for c in frame["calls"]]
            return out

        block = self.blocks[number]
        return [
            {"txHash": tx["hash"], "result": render(frame)}
            for tx, frame in zip(block["transactions"], self.frames[number])
        ]

    def parity_traces(self, number: int) -> list[dict[str, Any]]:
        block = self.blocks[number]
        out: list[dict[str, Any]] = []

        def emit(frame: Mapping[str, Any], path: list[int], position: int, tx_hash: str) -> None:
            kind = frame["type"]
            entry: dict[str, Any] = {
                "blockHash": block["hash"],
                "blockNumber": number,
                "transactionHash": tx_hash,
                "transactionPosition": position,
                "traceAddress": path,
                "subtraces": len(frame.get("calls") or []),
            }
            if kind in ("CREATE", "CREATE2"):
                entry.update(
                    type="create",
                    action={
                        "from": frame["from"],
                        "value": hex(frame.get("value", 0)),
                        "creationMethod": kind.lower(),
                        "init": "0x",
                        "gas": "0x0",
                    },
                    result={"address": frame["to"], "code": "0x", "gasUsed": "0x0"},
                )
            elif kind == "SELFDESTRUCT":
                entry.update(
                    type="suicide",
                    action={
                        "address": frame["from"],
                        "refundAddress": frame["to"],
                        "balance": hex(frame.get("value", 0)),
                    },
                    result=None,
                )
            else:
                entry.update(
                    type="call",
                    action={
                        "callType": kind.lower(),
                        "from": frame["from"],
                        "to": frame["to"],
                        "value": hex(frame.get("value", 0)),
                        "input": "0x",
                        "gas": "0x0",
                    },
                    result={"gasUsed": "0x0", "output": "0x"},
                )
            if frame.get("error"):
                entry["error"] = "Reverted"
                entry["result"] = None
            out.append(entry)
            for n, child in enumerate(frame.get("calls") or []):
                emit(child, [*path, n], position, tx_hash)

        for position, (tx, frame) in enumerate(zip(block["transactions"], self.frames[number])):
            emit(frame, [], position, tx["hash"])
        return out


LIES = ("tx-value", "sender", "receipt-log", "trace", "header")


class FakeEvmNode:
    """A JSON-RPC node over a :class:`FakeChain`; usable directly as an rpc-mesh transport."""

    def __init__(
        self,
        chain: FakeChain,
        name: str,
        *,
        traces: str = "callTracer",
        block_receipts: bool = True,
        lie: str | None = None,
        head: int | None = None,
        chain_id: int = CHAIN_ID,
    ) -> None:
        if traces not in ("callTracer", "parity", "both", "none"):
            raise ValueError(f"traces must be callTracer, parity, both or none, not {traces!r}")
        if lie is not None and lie not in LIES:
            raise ValueError(f"lie must be one of {', '.join(LIES)}")
        self.chain = chain
        self.name = name
        self.traces = traces
        self.block_receipts = block_receipts
        self.lie = lie
        self.head = chain.head if head is None else head
        self.chain_id = chain_id
        self.endpoint = Endpoint(f"http://fake-{name}.invalid", "http", f"fake-{name}", None, "")
        self.calls: list[str] = []
        self.lock = threading.Lock()

    def switch(self, chain: FakeChain, head: int | None = None) -> None:
        self.chain = chain
        self.head = chain.head if head is None else head

    def _number(self, tag: Any) -> int | None:
        if tag in ("latest", "safe", "finalized", "pending"):
            return self.head
        if tag == "earliest":
            return 0
        number = evm.to_int(tag)
        return number if number <= self.head else None

    def _resolve(self, ref: Any) -> int | None:
        if isinstance(ref, str) and len(ref) == 66:
            number = self.chain.by_hash(ref)
            return number if number is not None and number <= self.head else None
        return self._number(ref)

    def _block(self, number: int, full: bool) -> dict[str, Any]:
        block = self.chain.block(number, full)
        if self.lie == "tx-value" and full:
            for tx in block["transactions"]:
                if tx["value"] != "0x0":
                    tx["value"] = hex(evm.to_int(tx["value"]) * 10)
                    break
        if self.lie == "sender" and full and block["transactions"]:
            block["transactions"][0]["from"] = account("carol")
        if self.lie == "header" and number > 0:
            block["timestamp"] = hex(evm.to_int(block["timestamp"]) + 1)
        return block

    def _receipts(self, number: int) -> list[dict[str, Any]]:
        receipts = copy.deepcopy(self.chain.receipts[number])
        if self.lie == "receipt-log":
            for receipt in receipts:
                for entry in receipt["logs"]:
                    if entry["address"] == TOKEN:
                        entry["data"] = "0x" + _word(evm.to_int(entry["data"]) * 1000)
                        return receipts
        return receipts

    def handle(self, method: str, params: list[Any]) -> Any:
        self.calls.append(method)
        if method == "eth_chainId":
            return hex(self.chain_id)
        if method == "net_version":
            return str(self.chain_id)
        if method == "web3_clientVersion":
            return f"fakechain/{self.name}"
        if method == "eth_blockNumber":
            return hex(self.head)
        if method in ("eth_getBlockByNumber", "eth_getBlockByHash"):
            number = self._resolve(params[0])
            return None if number is None else self._block(number, bool(params[1]) if len(params) > 1 else False)
        if method == "eth_getBlockReceipts":
            if not self.block_receipts:
                raise _RpcFail(-32601, "the method eth_getBlockReceipts does not exist/is not available")
            number = self._resolve(params[0])
            return None if number is None else self._receipts(number)
        if method == "eth_getTransactionReceipt":
            for number in range(self.head + 1):
                for receipt in self._receipts(number):
                    if receipt["transactionHash"] == str(params[0]).lower():
                        return receipt
            return None
        if method in ("debug_traceBlockByHash", "debug_traceBlockByNumber"):
            if self.traces not in ("callTracer", "both"):
                raise _RpcFail(-32601, f"the method {method} does not exist/is not available")
            number = self._resolve(params[0])
            if number is None:
                raise _RpcFail(-32000, "block not found")
            out = self.chain.call_traces(number)
            if self.lie == "trace":
                for item in out:
                    for call in item["result"].get("calls") or []:
                        if call["type"] == "CALL" and not call.get("error"):
                            call["value"] = hex(evm.to_int(call["value"]) * 100)
            return out
        if method == "trace_block":
            if self.traces not in ("parity", "both"):
                raise _RpcFail(-32601, "the method trace_block does not exist/is not available")
            number = self._number(params[0])
            if number is None:
                return None
            return self.chain.parity_traces(number)
        raise _RpcFail(-32601, f"the method {method} does not exist/is not available")

    def _one(self, request: Mapping[str, Any]) -> dict[str, Any]:
        rid = request.get("id")
        try:
            result = self.handle(str(request.get("method")), list(request.get("params") or []))
        except _RpcFail as exc:
            return {"jsonrpc": "2.0", "id": rid, "error": {"code": exc.code, "message": exc.message}}
        return {"jsonrpc": "2.0", "id": rid, "result": result}

    def post(self, payload: Any) -> Any:
        with self.lock:
            if isinstance(payload, list):
                return [self._one(item) for item in payload]
            return self._one(payload)


class _RpcFail(Exception):
    def __init__(self, code: int, message: str) -> None:
        super().__init__(message)
        self.code, self.message = code, message


@lru_cache(maxsize=8)
def cached_chain(length: int = 40) -> FakeChain:
    return FakeChain(length)


# -- HTTP ------------------------------------------------------------------------------------
def serve(node: FakeEvmNode, port: int = 0, *, ready: Callable[[str], None] | None = None) -> ThreadingHTTPServer:
    forks: dict[int, FakeChain] = {}

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args: Any) -> None:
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

    server = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    if ready:
        ready(f"http://127.0.0.1:{server.server_address[1]}")
    return server


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--port", type=int, default=0)
    parser.add_argument("--blocks", type=int, default=40)
    parser.add_argument("--head", type=int)
    parser.add_argument("--traces", default="callTracer", choices=("callTracer", "parity", "both", "none"))
    parser.add_argument("--no-block-receipts", action="store_true")
    parser.add_argument("--lie", choices=LIES)
    parser.add_argument("--name", default="http")
    args = parser.parse_args(argv)
    node = FakeEvmNode(
        FakeChain(args.blocks),
        args.name,
        traces=args.traces,
        block_receipts=not args.no_block_receipts,
        lie=args.lie,
        head=args.head,
    )
    server = serve(node, args.port, ready=lambda url: print(f"listening {url}", flush=True))
    with contextlib.suppress(KeyboardInterrupt):
        server.serve_forever()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
