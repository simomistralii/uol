#!/usr/bin/env python3
"""Deterministic mock nodes for the UOL end-to-end demo.

This is NOT a node. It is a stub that answers the exact JSON-RPC methods UOL
calls, so the demo and the integration tests are reproducible on a machine with
no Bitcoin Core, Geth or solana-test-validator. Point UOL at real local nodes by
changing nodes.toml; nothing in the language or the sidecar knows the difference.

Ports (all loopback):
  8545 ethereum devnet (31337)  8547 bnb devnet (31338)  8548 polygon devnet (31339)
  8546 ethereum fallback        8332 bitcoin regtest     8899 solana localnet
"""

from __future__ import annotations

import hashlib
import json
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PORTS = {
    # devnet chain ids on purpose: the stub must not claim to be mainnet, because
    # UOL refuses a mainnet node before it reads anything from it
    8545: ("evm", 31337),
    8546: ("evm", 31337),
    8547: ("evm", 31338),
    8548: ("evm", 31339),
    8332: ("btc", None),
    8899: ("sol", None),
    # the rest of the explorerlab chain set, on testnet chain ids so the stub is
    # never mistaken for mainnet
    8552: ("evm", 421614),    # arbitrum sepolia
    8553: ("evm", 11155420),  # op sepolia
    8554: ("evm", 84532),     # base sepolia
    8555: ("evm", 43113),     # avalanche fuji
    9332: ("btc", None),      # litecoin-shaped stub
    22555: ("btc", None),     # dogecoin-shaped stub
}


def _balance_units(address: str, scale: int, ceiling: int) -> int:
    digest = hashlib.sha256(address.encode()).digest()
    return int.from_bytes(digest[:8], "big") % ceiling + scale


class Handler(BaseHTTPRequestHandler):
    kind = "evm"
    chain_id = 1

    def log_message(self, *args):
        pass

    def do_POST(self):  # noqa: N802
        length = int(self.headers.get("Content-Length", "0"))
        try:
            req = json.loads(self.rfile.read(length) or b"{}")
        except json.JSONDecodeError:
            self._send({"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "parse error"}})
            return
        rid = req.get("id")
        method = req.get("method")
        params = req.get("params") or []
        try:
            result = self.dispatch(method, params)
            self._send({"jsonrpc": "2.0", "id": rid, "result": result})
        except KeyError:
            self._send({"jsonrpc": "2.0", "id": rid,
                        "error": {"code": -32601, "message": "method %s not supported by mock node" % method}})
        except Exception as exc:  # noqa: BLE001
            self._send({"jsonrpc": "2.0", "id": rid, "error": {"code": -32000, "message": str(exc)}})

    def dispatch(self, method, params):
        if self.kind == "evm":
            if method == "eth_chainId":
                return hex(self.chain_id)
            if method == "net_version":
                return str(self.chain_id)
            if method == "eth_blockNumber":
                return hex(19_000_000 + self.chain_id)
            if method == "eth_getBalance":
                addr = params[0]
                wei = _balance_units(addr.lower(), 10 ** 17, 10 ** 19)
                return hex(wei)
            if method == "eth_getBlockByNumber":
                tag = params[0] if params else "latest"
                if tag == "finalized":
                    return {"number": hex(19_000_000 + self.chain_id - 64), "hash": "0x" + "11" * 32}
                return {"number": hex(19_000_000 + self.chain_id), "baseFeePerGas": hex(10 ** 9), "hash": "0x" + "22" * 32}
            if method == "eth_call":
                return "0x" + "00" * 32
            if method == "web3_clientVersion":
                return "uol-mocknode/0.1.0"
        if self.kind == "btc":
            if method == "getblockchaininfo":
                return {"chain": "regtest", "blocks": 870_000, "bestblockhash": "0" * 64}
            if method == "getblockcount":
                return 870_000
            if method == "getblockhash":
                return hashlib.sha256(str(params[0]).encode()).hexdigest()
            if method == "scantxoutset":
                descriptor = params[1][0]
                sats = _balance_units(descriptor, 10_000, 5 * 10 ** 8)
                return {"success": True, "total_amount": sats / 10 ** 8, "unspents": [],
                        "txouts": 1, "height": 870_000}
        if self.kind == "sol":
            if method == "getBalance":
                lamports = _balance_units(params[0], 10 ** 7, 10 ** 10)
                return {"context": {"slot": 290_000_000}, "value": lamports}
            if method == "getSlot":
                return 290_000_000
            if method == "getVersion":
                return {"solana-core": "uol-mocknode-0.1.0"}
        raise KeyError(method)

    def _send(self, payload):
        body = json.dumps(payload).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def make_handler(kind, chain_id):
    return type("Handler_%s_%s" % (kind, chain_id), (Handler,), {"kind": kind, "chain_id": chain_id})


def main():
    servers = []
    for port, (kind, chain_id) in PORTS.items():
        srv = ThreadingHTTPServer(("127.0.0.1", port), make_handler(kind, chain_id))
        srv.daemon_threads = True
        servers.append(srv)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
    print("mock nodes listening on " + ", ".join(str(p) for p in PORTS), file=sys.stderr)
    print("this is a stub, not a node: it returns deterministic balances", file=sys.stderr)
    try:
        threading.Event().wait()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
