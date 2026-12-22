#!/usr/bin/env python3
"""Deterministic mock nodes for the UOL end-to-end demo.

This is NOT a node. It is a stub that answers the exact JSON-RPC methods UOL
calls, so the demo and the integration tests are reproducible on a machine with
no Bitcoin Core, Geth or solana-test-validator. Point UOL at real local nodes by
changing nodes.toml; nothing in the language or the sidecar knows the difference.

Ports (all loopback):
  8545 ethereum devnet (31337)  8547 bnb testnet (97)  8548 polygon amoy (80002)
  8546 ethereum fallback        8332 bitcoin regtest     8899 solana localnet
"""

from __future__ import annotations

import hashlib
import json
import os
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PORTS = {
    # devnet chain ids on purpose: the stub must not claim to be mainnet, because
    # UOL refuses a mainnet node before it reads anything from it
    8545: ("evm", 31337),
    8550: ("evm", 1337),      # geth --dev, the chain orchestra-lab starts
    8546: ("evm", 31337),
    8547: ("evm", 97),        # bnb testnet: the identity the registry knows
    8548: ("evm", 80002),     # polygon amoy
    8332: ("btc", "regtest"),
    8899: ("sol", None),
    # the rest of the explorerlab chain set, on testnet chain ids so the stub is
    # never mistaken for mainnet
    8552: ("evm", 421614),    # arbitrum sepolia
    8553: ("evm", 11155420),  # op sepolia
    8554: ("evm", 84532),     # base sepolia
    8555: ("evm", 43113),     # avalanche fuji
    9332: ("btc", "litecoin-testnet"),  # litecoin testnet4 stub
    22555: ("btc", "dogecoin-testnet"), # dogecoin testnet stub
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
        except _Revert as exc:
            self._send({"jsonrpc": "2.0", "id": rid,
                        "error": {"code": 3, "message": "execution reverted", "data": exc.data}})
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
                if tag in ("0x0", "0"):
                    # the stub answers the genesis hash the registry records for
                    # the chain it claims: a stub that lies about its identity is
                    # a broken stub
                    return {"number": "0x0", "hash": GENESIS_BY_ID.get(self.chain_id, "0x" + "22" * 32)}
                if tag == "finalized":
                    return {"number": hex(19_000_000 + self.chain_id - 64), "hash": "0x" + "11" * 32}
                if isinstance(tag, str) and tag.startswith("0x"):
                    # a block by number: a hash of its height, its parent the one below
                    n = int(tag, 16)
                    if n > 19_000_000 + self.chain_id:
                        return None
                    return {"number": tag, "hash": _evm_hash(n), "parentHash": _evm_hash(n - 1),
                            "timestamp": hex(1_700_000_000 + 12 * n), "transactions": ["0x" + "ab" * 32] * (n % 3),
                            "baseFeePerGas": hex(10 ** 9)}
                return {"number": hex(19_000_000 + self.chain_id), "baseFeePerGas": hex(10 ** 9), "hash": "0x" + "22" * 32}
            if method == "eth_getTransactionReceipt":
                # a hash ending aa is mined 10 blocks deep, bb failed, anything else
                # has no receipt yet
                h = params[0].lower()
                if h.endswith("aa") or h.endswith("bb"):
                    return {"transactionHash": h, "blockNumber": hex(19_000_000 + self.chain_id - 9),
                            "status": "0x1" if h.endswith("aa") else "0x0"}
                return None
            if method == "eth_getTransactionByHash":
                # a hash ending cc is in the mempool; others are unknown
                return {"hash": params[0], "blockNumber": None} if params[0].lower().endswith("cc") else None
            if method == "eth_call":
                call = params[0] if params and isinstance(params[0], dict) else {}
                if str(call.get("to", "")).lower().endswith("7070"):
                    return _token_call(str(call.get("data", "0x")))
                return "0x" + "00" * 32
            if method == "eth_getLogs":
                flt = params[0] if params else {}
                addr = str(flt.get("address", "")).lower()
                if addr.endswith("7070") or not addr:
                    want = flt.get("topics") or []
                    logs = _token_logs(int(flt["fromBlock"], 16), int(flt["toBlock"], 16), want)
                    # a filter on the sender or the recipient keeps the logs that match it
                    return [lg for lg in logs if all(w is None or isinstance(w, list) or
                                                     (i < len(lg["topics"]) and lg["topics"][i] == w.lower())
                                                     for i, w in enumerate(want))]
                return []
            if method == "eth_getTransactionCount":
                # the first anvil account has sent five transactions; every other
                # address none, so it has never shown its public key
                return hex(5) if params[0].lower() == "0xf39fd6e51aad88f6f4ce6ab8827279cfffb92266" else "0x0"
            if method == "eth_getCode":
                # an address ending in c0de holds a small contract with an owner
                # transfer and a SELFDESTRUCT; one ending in 7702 has delegated
                addr = params[0].lower()
                if addr.endswith("c0de"):
                    return "0x63f2fde38b1433ff"
                if addr.endswith("7702"):
                    return "0xef0100" + "ab" * 20
                return "0x"
            if method == "web3_clientVersion":
                return "uol-mocknode/0.1.0"
        if self.kind == "btc":
            if method == "getblockchaininfo":
                return {"chain": self.chain_name, "blocks": 870_000, "bestblockhash": "0" * 64}
            if method == "getblockcount":
                return 870_000
            if method == "getblockhash":
                # the stub answers the identity of the network it claims: block 0
                # is the real genesis hash of that network, not a hash of "0"
                if int(params[0]) == 0:
                    return GENESIS.get(self.chain) or GENESIS["regtest"]
                return hashlib.sha256(str(params[0]).encode()).hexdigest()
            if method == "getblockheader":
                # the header of a hash getblockhash gave, near the tip
                for n in range(870_000, 869_000, -1):
                    if hashlib.sha256(str(n).encode()).hexdigest() == params[0]:
                        return {"hash": params[0], "height": n, "time": 1_700_000_000 + 600 * n, "nTx": 1 + n % 5,
                                "previousblockhash": hashlib.sha256(str(n - 1).encode()).hexdigest()}
                raise KeyError("unknown block")
            if method == "scantxoutset":
                descriptor = params[1][0]
                sats = _balance_units(descriptor, 10_000, 5 * 10 ** 8)
                # one output, eleven blocks deep: finalized under the six-block rule
                return {"success": True, "total_amount": sats / 10 ** 8,
                        "unspents": [{"txid": "00" * 32, "vout": 0, "amount": sats / 10 ** 8,
                                      "height": 869_990}],
                        "txouts": 1, "height": 870_000}
        if self.kind == "sol":
            if method == "getGenesisHash":
                return SOLANA_DEVNET_GENESIS
            if method == "getBlockHeight":
                return 290_000_000
            if method in ("getBlockcount", "getblockcount"):
                return 290_000_000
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


#: block 0 of each Bitcoin-family network this stub can pretend to be. A stub
#: that cannot answer its own identity is not allowed to be called a chain.
GENESIS = {
    "regtest": "0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206",
    "litecoin-testnet": "4966625a4b2851d9fdee139e56211a0d88575f59ed816ff5e6a63deb4e3e29a0",
    "dogecoin-testnet": "bb0a78264637406b6360aad926284d544d7049f45189db5664f3c4d07350559e",
    "testnet": "000000000933ea01ad0ee984209779baaec3ced90fa3f408719526f8d77f4943",
    "mainnet": "000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f",
    # the other families' regtest genesis, so their stubs answer their own identity
}
SOLANA_DEVNET_GENESIS = "EtWTRABZaYq6iMfeYKouRu166VU2xqa1wcaWoxPkrZBG"


def _evm_hash(n: int) -> str:
    return "0x" + hashlib.sha256(b"evm-block-%d" % n).hexdigest()


def _genesis_by_chain_id() -> dict:
    """chain id -> genesis hash, read from the vendored registry-lab data.

    The stub does not invent an identity: it answers what the same registry UOL
    checks against says about the chain it is pretending to be.
    """
    import glob

    here = os.path.dirname(os.path.abspath(__file__))
    paths = glob.glob(os.path.join(here, "..", "vendor", "registry-lab", "src", "registrylab", "data", "chains", "*.json"))
    out = {}
    for path in paths:
        try:
            with open(path, encoding="utf-8") as handle:
                data = json.load(handle)
        except (OSError, ValueError):
            continue
        genesis = data.get("genesis") or {}
        if data.get("chain_id") is not None and isinstance(genesis.get("hash"), str):
            out[int(data["chain_id"])] = genesis["hash"]
    return out


GENESIS_BY_ID = _genesis_by_chain_id()


class _Revert(Exception):
    def __init__(self, data):
        super().__init__("execution reverted")
        self.data = data


def _w(n: int) -> str:
    return "%064x" % n


#: a small ERC-20 at any address ending in 7070, for read_contract and events
TOKEN_HOLDER = "70997970c51812dc3a010c7d01b50e0d17dc79c8"
TRANSFER_TOPIC = "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef"
APPROVAL_TOPIC = "0x8c5be1e5ebec7d5bd14f71427d1e84f3dd0314c0f7b2291e5b200ac8c7c3b925"
#: the holder approved a contract (ends c0de) for everything, and a plain address for 250 tokens
APPROVALS = {"000000000000000000000000000000000000c0de": 2 ** 256 - 1,
             "000000000000000000000000000000000000beef": 250 * 10 ** 18}


def _token_call(data: str) -> str:
    selector = data[2:10]
    if selector == "95d89b41":  # symbol()
        return "0x" + _w(32) + _w(3) + b"UOL".hex().ljust(64, "0")
    if selector == "313ce567":  # decimals()
        return "0x" + _w(18)
    if selector == "70a08231":  # balanceOf(address)
        holder = data[10 + 24:10 + 64]
        return "0x" + _w(1234 * 10 ** 18 + 5 * 10 ** 17 if holder == TOKEN_HOLDER else 0)
    if selector == "dd62ed3e":  # allowance(owner, spender)
        owner, spender = data[10 + 24:10 + 64], data[10 + 64 + 24:10 + 128]
        return "0x" + _w(APPROVALS.get(spender, 0) if owner == TOKEN_HOLDER else 0)
    # anything else reverts, with Solidity's Error(string)
    raise _Revert("0x08c379a0" + _w(32) + _w(15) + b"not implemented".hex().ljust(64, "0"))


def _token_logs(start: int, end: int, topics: list) -> list:
    if topics and isinstance(topics[0], list) and APPROVAL_TOPIC in topics[0]:
        block = end - 3
        if not start <= block <= end:
            return []
        return [{"address": "0x0000000000000000000000000000000000007070", "blockNumber": hex(block),
                 "logIndex": hex(i), "transactionHash": "0x" + ("%02x" % (i + 3)) * 32, "removed": False,
                 "topics": [APPROVAL_TOPIC, "0x" + _w(int(TOKEN_HOLDER, 16)), "0x" + spender.rjust(64, "0")],
                 "data": "0x" + _w(amount)} for i, (spender, amount) in enumerate(APPROVALS.items())]
    if topics and topics[0] != TRANSFER_TOPIC:
        return []
    logs = []
    for i, (frm, to, value) in enumerate(((0, int(TOKEN_HOLDER, 16), 10 ** 21), (int(TOKEN_HOLDER, 16), 0xBEEF, 5 * 10 ** 17))):
        block = end - 2 + i
        if start <= block <= end:
            logs.append({"address": "0x0000000000000000000000000000000000007070", "blockNumber": hex(block),
                         "logIndex": hex(i), "transactionHash": "0x" + ("%02x" % (i + 1)) * 32, "removed": False,
                         "topics": [TRANSFER_TOPIC, "0x" + _w(frm), "0x" + _w(to)], "data": "0x" + _w(value)})
    return logs


class ModelHandler(BaseHTTPRequestHandler):
    """A stand-in for a local model (the OpenAI-style chat completions API):
    it answers with the prompt's words in reverse order, so a test can tell
    that the prompt arrived and the answer came back."""

    def log_message(self, *args):  # noqa: D401 - silence
        pass

    def do_POST(self):  # noqa: N802
        length = int(self.headers.get("Content-Length") or 0)
        body = json.loads(self.rfile.read(length) or b"{}")
        if self.path != "/v1/chat/completions":
            self.send_response(404)
            self.end_headers()
            return
        prompt = body["messages"][-1]["content"]
        answer = {"model": body.get("model", "mock"), "object": "chat.completion",
                  "choices": [{"index": 0, "finish_reason": "stop",
                               "message": {"role": "assistant", "content": " ".join(reversed(prompt.split()))}}],
                  "usage": {"prompt_tokens": len(prompt.split()), "completion_tokens": len(prompt.split())}}
        out = json.dumps(answer).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(out)))
        self.end_headers()
        self.wfile.write(out)


MODEL_PORT = 11434


def make_handler(kind, chain_id):
    # chain_id doubles as the network name for the Bitcoin-family stubs, which is
    # how each stub answers the genesis hash of the network it claims
    attrs = {"kind": kind, "chain_id": chain_id}
    if kind == "btc":
        # the stub answers the network name and the genesis hash of the network
        # it claims; the registry checks both
        attrs["chain"] = chain_id
        attrs["chain_name"] = {"regtest": "regtest", "litecoin-testnet": "test",
                               "dogecoin-testnet": "test"}.get(chain_id, "regtest")
    return type("Handler_%s_%s" % (kind, chain_id), (Handler,), attrs)


def main():
    servers = []
    for port, (kind, chain_id) in PORTS.items():
        srv = ThreadingHTTPServer(("127.0.0.1", port), make_handler(kind, chain_id))
        srv.daemon_threads = True
        servers.append(srv)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
    model = ThreadingHTTPServer(("127.0.0.1", MODEL_PORT), ModelHandler)
    model.daemon_threads = True
    servers.append(model)
    threading.Thread(target=model.serve_forever, daemon=True).start()
    print("mock nodes listening on " + ", ".join(str(p) for p in PORTS) + ", a mock model on %d" % MODEL_PORT,
          file=sys.stderr)
    print("this is a stub, not a node: it returns deterministic balances", file=sys.stderr)
    try:
        threading.Event().wait()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
