"""Deterministic Solana chains and RPC nodes that serve them.

Real where the indexer checks: every transaction is a real legacy or v0
message, signed with real Ed25519 keys, and served base64 as a validator
serves it; blocks link by ``previousBlockhash`` and ``parentSlot``, and some
slots are skipped. Not real: no program runs. Each transaction's ``meta``
(fee, error, balances before and after) is written to a script (SOL
transfers, SPL token transfers, a failing transaction, a v0 transaction that
loads an address from a lookup table, block rewards), and blockhashes are
just hashes of the slot, since nothing outside a validator can check them.

    chain = FakeSolChain()
    mesh = Mesh("solana-devnet", [FakeSolNode(chain, "a")])
"""

from __future__ import annotations

import argparse
import base64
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
from registrylab.encoding import b58decode, b58encode  # noqa: E402
from rpcmesh.policy import Endpoint  # noqa: E402

from indexerlab import ed25519, solana  # noqa: E402

SYSTEM = "11111111111111111111111111111111"
TOKEN_PROGRAM = "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA"
FEE = 5000
SOL = 1_000_000_000


@cache
def seed(name: str) -> bytes:
    return hashlib.sha256(f"indexer-lab fake solana {name}".encode()).digest()


@cache
def key(name: str) -> str:
    return b58encode(ed25519.public_key(seed(name)))


def plain(name: str) -> str:
    """An address with no private key (token accounts, the mint, a lookup table entry)."""
    return b58encode(hashlib.sha256(f"indexer-lab fake solana account {name}".encode()).digest())


MINT = plain("mint")
TOKEN_ACCOUNTS = {"carol": plain("carol-usdc"), "dave": plain("dave-usdc")}
LOOKED_UP = plain("looked-up")
VALIDATOR = key("validator")


def skipped(slot: int) -> bool:
    return slot % 7 == 3


class FakeSolChain:
    def __init__(
        self, slots: int = 40, *, branch: str = "main", fork_at: int | None = None, parent: FakeSolChain | None = None
    ) -> None:
        self.slots = slots
        self.branch = branch
        self.fork_at = fork_at
        self.blocks: dict[int, dict[str, Any]] = {}
        self.lamports = {key(n): 100 * SOL for n in ("alice", "bob", "carol", "dave")}
        self.lamports.update(
            {SYSTEM: 1, TOKEN_PROGRAM: 1, LOOKED_UP: 1, **{a: 2_039_280 for a in TOKEN_ACCOUNTS.values()}}
        )
        self.tokens = {TOKEN_ACCOUNTS["carol"]: 1_000_000_000, TOKEN_ACCOUNTS["dave"]: 0}
        self._states: dict[int, tuple[dict[str, int], dict[str, int]]] = {}
        start = 0
        if parent is not None and fork_at is not None:
            self.blocks = {s: copy.deepcopy(b) for s, b in parent.blocks.items() if s < fork_at}
            last = max(self.blocks)
            self.lamports, self.tokens = (dict(x) for x in parent._states[last])
            self._states = {s: v for s, v in parent._states.items() if s < fork_at}
            start = fork_at
        for slot in range(start, slots + 1):
            if not skipped(slot):
                self._add(slot)

    def fork(self, at: int, branch: str = "fork") -> FakeSolChain:
        return FakeSolChain(self.slots, branch=branch, fork_at=at, parent=self)

    @property
    def head(self) -> int:
        return max(self.blocks)

    def _sign(self, message: bytes, signers: list[str]) -> str:
        sigs = [ed25519.sign(seed(s), message) for s in signers]
        return base64.b64encode(solana.encode_transaction(sigs, message)).decode()

    def _tx(
        self,
        signers: list[str],
        others: list[str],
        readonly_unsigned: int,
        recent: str,
        data: bytes,
        *,
        v0: bool = False,
    ) -> tuple[str, list[str]]:
        keys = [key(s) for s in signers] + others
        message = solana.encode_message(
            "0" if v0 else "legacy",
            len(signers),
            0,
            readonly_unsigned,
            [b58decode(k) for k in keys],
            b58decode(recent),
            [(len(keys) - 1, list(range(len(keys) - 1)), data)],
            [(b58decode(plain("table")), [], [0])] if v0 else [],
        )
        return self._sign(message, signers), keys

    def _meta(
        self, keys: list[str], changes: dict[str, int], *, failed: bool = False, tokens: dict[str, int] | None = None
    ) -> dict[str, Any]:
        pre = [self.lamports.get(k, 0) for k in keys]
        self.lamports[keys[0]] -= FEE
        if not failed:
            for k, delta in changes.items():
                self.lamports[k] = self.lamports.get(k, 0) + delta
        post = [self.lamports.get(k, 0) for k in keys]
        meta: dict[str, Any] = {
            "err": {"InstructionError": [0, {"Custom": 1}]} if failed else None,
            "fee": FEE,
            "preBalances": pre,
            "postBalances": post,
            "preTokenBalances": [],
            "postTokenBalances": [],
            "logMessages": [],
            "rewards": [],
            "status": {"Ok": None},
        }
        if tokens:
            for side in ("pre", "post"):
                if side == "post" and not failed:
                    for account, delta in tokens.items():
                        self.tokens[account] += delta
                meta[f"{side}TokenBalances"] = [
                    {
                        "accountIndex": keys.index(account),
                        "mint": MINT,
                        "owner": owner,
                        "programId": TOKEN_PROGRAM,
                        "uiTokenAmount": {"amount": str(self.tokens[account]), "decimals": 6},
                    }
                    for owner, account in (
                        (key("carol"), TOKEN_ACCOUNTS["carol"]),
                        (key("dave"), TOKEN_ACCOUNTS["dave"]),
                    )
                ]
        return meta

    def _add(self, slot: int) -> None:
        branch = self.branch if self.fork_at is not None and slot >= self.fork_at else "main"
        extra = 0 if branch == "main" else 1 + sum(map(ord, branch)) % 9
        previous = [s for s in self.blocks if s < slot]
        parent = max(previous) if previous else slot
        blockhash = b58encode(hashlib.sha256(f"blockhash {slot} {branch}".encode()).digest())
        prev_hash = self.blocks[parent]["blockhash"] if previous else blockhash
        recent = prev_hash
        txs: list[dict[str, Any]] = []
        if slot:
            amount = (slot + extra) * 1_000_000
            raw, keys = self._tx(
                ["alice"], [key("bob"), SYSTEM], 1, recent, b"\x02\x00\x00\x00" + amount.to_bytes(8, "little")
            )
            txs.append(
                {
                    "transaction": [raw, "base64"],
                    "meta": self._meta(keys, {key("alice"): -amount, key("bob"): amount}),
                    "version": "legacy",
                }
            )
            if slot % 2 == 0:
                units = (slot + extra) * 10_000
                v0 = slot % 4 == 0
                raw, keys = self._tx(
                    ["carol"],
                    [TOKEN_ACCOUNTS["carol"], TOKEN_ACCOUNTS["dave"], TOKEN_PROGRAM],
                    1,
                    recent,
                    b"\x03" + units.to_bytes(8, "little"),
                    v0=v0,
                )
                if v0:
                    keys = keys + [LOOKED_UP]
                meta = self._meta(keys, {}, tokens={TOKEN_ACCOUNTS["carol"]: -units, TOKEN_ACCOUNTS["dave"]: units})
                if v0:
                    meta["loadedAddresses"] = {"writable": [], "readonly": [LOOKED_UP]}
                txs.append({"transaction": [raw, "base64"], "meta": meta, "version": 0 if v0 else "legacy"})
            if slot % 5 == 1:
                raw, keys = self._tx(
                    ["bob"], [key("dave"), SYSTEM], 1, recent, b"\x02\x00\x00\x00" + (10 * SOL).to_bytes(8, "little")
                )
                txs.append(
                    {"transaction": [raw, "base64"], "meta": self._meta(keys, {}, failed=True), "version": "legacy"}
                )
        self.lamports[VALIDATOR] = self.lamports.get(VALIDATOR, 0) + 1000 + slot
        self.blocks[slot] = {
            "blockhash": blockhash,
            "previousBlockhash": prev_hash,
            "parentSlot": parent,
            "blockHeight": len(previous),
            "blockTime": 1_700_000_000 + slot // 2,
            "transactions": txs,
            "rewards": [
                {
                    "pubkey": VALIDATOR,
                    "lamports": 1000 + slot,
                    "postBalance": self.lamports[VALIDATOR],
                    "rewardType": "Fee",
                    "commission": None,
                }
            ],
        }
        self._states[slot] = (dict(self.lamports), dict(self.tokens))


LIES = ("signature", "meta")


class FakeSolNode:
    def __init__(self, chain: FakeSolChain, name: str, *, lie: str | None = None, head: int | None = None) -> None:
        if lie is not None and lie not in LIES:
            raise ValueError(f"lie must be one of {', '.join(LIES)}")
        self.chain, self.name, self.lie = chain, name, lie
        self.head = chain.head if head is None else head
        self.endpoint = Endpoint(f"http://fake-{name}.invalid", "http", f"fake-{name}", None, "")
        self.calls: list[str] = []
        self.lock = threading.Lock()

    def switch(self, chain: FakeSolChain, head: int | None = None) -> None:
        self.chain = chain
        self.head = chain.head if head is None else head

    def _produced(self) -> list[int]:
        return sorted(s for s in self.chain.blocks if s <= self.head)

    def _block(self, slot: int, config: Mapping[str, Any]) -> dict[str, Any]:
        if slot > self.head:
            raise _Fail(-32004, f"Block not available for slot {slot}")
        if slot not in self.chain.blocks:
            raise _Fail(-32007, f"Slot {slot} was skipped, or missing due to ledger jump to recent snapshot")
        block = copy.deepcopy(self.chain.blocks[slot])
        if config.get("transactionDetails") == "none":
            block.pop("transactions")
            if not config.get("rewards", True):
                block.pop("rewards")
            return block
        if self.lie == "signature" and block["transactions"]:
            raw = bytearray(base64.b64decode(block["transactions"][0]["transaction"][0]))
            raw[-1] ^= 0x01
            block["transactions"][0]["transaction"][0] = base64.b64encode(bytes(raw)).decode()
        if self.lie == "meta":
            for tx in block["transactions"]:
                for entry in tx["meta"]["postTokenBalances"]:
                    if entry["owner"] == key("dave"):
                        entry["uiTokenAmount"]["amount"] = str(int(entry["uiTokenAmount"]["amount"]) * 2)
        return block

    def handle(self, method: str, params: list[Any]) -> Any:
        self.calls.append(method)
        if method == "getGenesisHash":
            return registrylab.load().chain("solana-devnet").genesis_hash
        if method in ("getSlot", "getBlockHeight"):
            return self.head
        if method == "getHealth":
            return "ok"
        if method == "getVersion":
            return {"solana-core": "fake"}
        if method == "getBlocksWithLimit":
            start, limit = int(params[0]), int(params[1])
            return [s for s in self._produced() if s >= start][:limit]
        if method == "getBlocks":
            start = int(params[0])
            end = int(params[1]) if len(params) > 1 and isinstance(params[1], int) else self.head
            return [s for s in self._produced() if start <= s <= end]
        if method == "getBlock":
            return self._block(int(params[0]), params[1] if len(params) > 1 and isinstance(params[1], dict) else {})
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


@lru_cache(maxsize=4)
def cached_chain(slots: int = 40) -> FakeSolChain:
    return FakeSolChain(slots)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--slots", type=int, default=40)
    parser.add_argument("--head", type=int)
    parser.add_argument("--port", type=int, default=0)
    parser.add_argument("--name", default="http")
    parser.add_argument("--lie", choices=LIES)
    args = parser.parse_args(argv)
    node = FakeSolNode(FakeSolChain(args.slots), args.name, lie=args.lie, head=args.head)
    forks: dict[int, FakeSolChain] = {}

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
