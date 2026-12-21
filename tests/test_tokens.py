"""tokens(): the tokens an address holds, found from the node's own logs.

The node is a script here; anvil runs a real token contract in tests/test_tx.py.
"""

import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "sidecar"))

import uol_abi  # noqa: E402
import uol_crypto  # noqa: E402
import uol_rpc  # noqa: E402
import uol_tokens as tk  # noqa: E402

ME = "0x70997970C51812dc3A010C7d01b50e0d17dc79C8"
OTHER = "0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC"
USD = "0x" + "11" * 20
NFT = "0x" + "22" * 20
MULTI = "0x" + "33" * 20
OLD = "0x" + "44" * 20      # bytes32 symbol, like MKR
SCAM = "0x" + "55" * 20
SILENT = "0x" + "66" * 20   # named by the program, no transfer in range


def word(n):
    return "%064x" % n


def topic_of(addr):
    return "0x" + addr.lower()[2:].rjust(64, "0")


def string_result(s):
    b = s.encode()
    return "0x" + word(32) + word(len(b)) + b.hex().ljust(64, "0")


def log(contract, topics, data="0x", block=95):
    return {"address": contract.lower(), "topics": topics, "data": data, "blockNumber": hex(block)}


class Node:
    def __init__(self):
        me, other = topic_of(ME), topic_of(OTHER)
        self.transfers = [
            log(USD, [tk.TRANSFER, other, me], "0x" + word(500), 90),
            log(USD, [tk.TRANSFER, me, other], "0x" + word(100), 96),
            log(NFT, [tk.TRANSFER, other, me, "0x" + word(7)], "0x", 91),
            log(OLD, [tk.TRANSFER, other, me], "0x" + word(1), 92),
            log(SCAM, [tk.TRANSFER, other, me], "0x" + word(10 ** 6), 97),
        ]
        self.multi = [log(MULTI, [tk.SINGLE, other, other, me], "0x" + word(42) + word(3), 93)]
        self.calls = []
        self.lie = False
        self.tip = 100

    def logs(self, flt):
        topics = flt["topics"]
        lo, hi = int(flt["fromBlock"], 16), int(flt["toBlock"], 16)
        source = self.multi if isinstance(topics[0], list) else self.transfers
        out = []
        for entry in source:
            ok = all(want is None or (entry["topics"][i] if i < len(entry["topics"]) else None) == want
                     for i, want in enumerate(topics) if not isinstance(want, list))
            if ok and (lo <= int(entry["blockNumber"], 16) <= hi or self.lie):
                out.append(entry)
        return out

    def call(self, tx):
        to, data = tx["to"].lower(), tx["data"]
        sel = data[2:10]
        if sel == "70a08231":
            return {USD: "0x" + word(400), NFT: "0x" + word(1), OLD: "0x" + word(1), SCAM: "0x" + word(10 ** 6),
                    SILENT: "0x" + word(9)}.get(to, "0x")
        if sel == "00fdd58e" and to == MULTI:
            return "0x" + word(3)
        if sel == "313ce567" and to in (USD, OLD, SCAM, SILENT):
            return "0x" + word(6 if to != OLD else 18)
        if sel == "95d89b41":
            if to == OLD:
                return "0x" + "4d4b52".ljust(64, "0")
            return {USD: string_result("USDC"), SCAM: string_result("USDT\u202e"), NFT: string_result("KITTY"),
                    SILENT: string_result("SLNT")}.get(to, "0x")
        if sel == "06fdde03":
            return {USD: string_result("USD Coin")}.get(to, "0x")
        return "0x"

    def __call__(self, chain, urls, method, params, timeout=5.0, network=None, verify_identity=True):
        self.calls.append(method)
        if method == "eth_blockNumber":
            return {"result": hex(self.tip)}
        if method == "eth_getLogs":
            return {"result": self.logs(params[0])}
        if method == "eth_call":
            return {"result": self.call(params[0])}
        if method == "getTokenAccountsByOwner":
            mint = {"TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA": "Mint1111", "TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb": "Mint2222"}[params[1]["programId"]]
            owner = params[0]
            return {"result": {"value": [{"pubkey": "Acc" + mint, "account": {"data": {"parsed": {"info": {
                "mint": mint, "owner": owner, "state": "initialized",
                "tokenAmount": {"amount": "1500", "decimals": 2}}}}}}]}}
        raise KeyError(method)


class Evm(unittest.TestCase):
    def setUp(self):
        self.saved = (uol_rpc.call_with_fallback, uol_rpc.check_network)
        self.node = Node()
        uol_rpc.call_with_fallback = self.node
        uol_rpc.check_network = lambda chain, declared, urls, timeout=5.0: "devnet"
        self.saved_abi = uol_abi._node_call
        uol_abi._node_call = lambda chain, urls, method, params, timeout, network: self.node(chain, urls, method, params)

    def tearDown(self):
        uol_rpc.call_with_fallback, uol_rpc.check_network = self.saved
        uol_abi._node_call = self.saved_abi

    def rows(self, **opts):
        out = tk.tokens("eth-devnet", ["http://127.0.0.1:8545"], ME, opts)
        return out, {r["contract"].lower(): r for r in out["tokens"]}

    def test_every_standard_is_found_from_the_logs(self):
        out, rows = self.rows()
        self.assertEqual((out["from"], out["to"]), (0, 100))
        usd = rows[USD]
        self.assertEqual((usd["standard"], usd["balance"], usd["decimals"], usd["symbol"], usd["name"]),
                         ("erc20", "400", 6, "USDC", "USD Coin"))
        self.assertEqual((usd["received"], usd["sent"], usd["unsolicited"]), (1, 1, False))
        self.assertEqual((rows[NFT]["standard"], rows[NFT]["ids"], rows[NFT]["balance"]), ("erc721", ["7"], "1"))
        self.assertEqual((rows[MULTI]["standard"], rows[MULTI]["balances"]), ("erc1155", {"42": "3"}))
        self.assertEqual((rows[OLD]["symbol"], rows[OLD]["decimals"]), ("MKR", 18))
        self.assertEqual(list(rows)[0], SCAM, "newest activity first")

    def test_a_token_only_ever_received_is_marked_and_its_name_is_cleaned(self):
        _out, rows = self.rows()
        self.assertTrue(rows[SCAM]["unsolicited"])
        self.assertEqual(rows[SCAM]["symbol"], "USDT", "control characters a contract sends are not shown")

    def test_a_known_contract_is_read_even_with_no_transfer_and_is_not_unsolicited(self):
        _out, rows = self.rows(contracts=[SILENT, SCAM])
        self.assertEqual((rows[SILENT]["balance"], rows[SILENT]["symbol"], rows[SILENT]["standard"]), ("9", "SLNT", "erc20"))
        self.assertFalse(rows[SCAM]["unsolicited"])

    def test_the_range_is_bounded(self):
        out, _rows = self.rows(**{"from": 95})
        self.assertEqual(out["from"], 95)
        self.assertEqual(tk.tokens("eth-devnet", ["http://127.0.0.1:8545"], ME, {"to": 20000})["to"], 100)
        self.node.tip = 50_000
        for bad in ({"from": 50, "to": 10}, {"from": -1}, {"to": "latest"}, {"from": 0, "to": 20000}, {"from": True}):
            with self.assertRaises(ValueError) as ctx:
                tk.tokens("eth-devnet", ["http://127.0.0.1:8545"], ME, bad)
            self.assertIn("UOL-TOKEN-002", str(ctx.exception), bad)

    def test_a_node_that_answers_outside_the_range_or_too_much_is_refused(self):
        self.node.lie = True
        self.node.transfers.append(log(USD, [tk.TRANSFER, topic_of(OTHER), topic_of(ME)], "0x" + word(1), 5000))
        with self.assertRaises(ValueError) as ctx:
            tk.tokens("eth-devnet", ["http://127.0.0.1:8545"], ME, {"from": 0, "to": 100})
        self.assertIn("UOL-TOKEN-003", str(ctx.exception))
        self.node.lie = False
        self.node.transfers = [log("0x" + "%040x" % i, [tk.TRANSFER, topic_of(OTHER), topic_of(ME)], "0x" + word(1), 50)
                               for i in range(1, tk.MAX_CONTRACTS + 2)]
        with self.assertRaises(ValueError) as ctx:
            tk.tokens("eth-devnet", ["http://127.0.0.1:8545"], ME)
        self.assertIn("UOL-TOKEN-002", str(ctx.exception))

    def test_no_explorer_is_asked(self):
        self.rows()
        self.assertEqual(set(self.node.calls), {"eth_blockNumber", "eth_getLogs", "eth_call"})


class Others(unittest.TestCase):
    def setUp(self):
        self.saved = uol_rpc.call_with_fallback
        uol_rpc.call_with_fallback = Node()

    def tearDown(self):
        uol_rpc.call_with_fallback = self.saved

    def test_solana_token_accounts_of_both_programs(self):
        owner = uol_crypto.derive_account("abandon " * 11 + "about", "sol-devnet")["address"]
        out = tk.tokens("sol-devnet", ["http://127.0.0.1:8545"], owner)
        self.assertEqual([(r["mint"], r["standard"], r["balance"], r["decimals"]) for r in out["tokens"]],
                         [("Mint1111", "spl-token", "1500", 2), ("Mint2222", "spl-token-2022", "1500", 2)])

    def test_bitcoin_has_no_tokens(self):
        with self.assertRaises(ValueError) as ctx:
            tk.tokens("btc-regtest", ["http://127.0.0.1:8545"], "bcrt1q6rz28mcfaxtmd6v789l9rrlrusdprr9pz3cppk")
        self.assertIn("UOL-TOKEN-001", str(ctx.exception))


if __name__ == "__main__":
    unittest.main()
