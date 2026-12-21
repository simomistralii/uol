"""approvals(): who may move an address's tokens, and the check before signing one.

The node is a script here; anvil runs a real token contract in tests/test_tx.py.
"""

import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "sidecar"))

import uol_abi  # noqa: E402
import uol_approvals as ap  # noqa: E402
import uol_rpc  # noqa: E402

ME = "0x70997970C51812dc3A010C7d01b50e0d17dc79C8"
ROUTER = "0x" + "aa" * 20       # a contract
DRAINER = "0x" + "bb" * 20      # an account with no code
DELEGATED = "0x" + "cc" * 20    # an account that delegated its code (EIP-7702)
USD = "0x" + "11" * 20
NFT = "0x" + "22" * 20
OLDUSD = "0x" + "33" * 20       # an approval since set back to zero
MAX = 2 ** 256 - 1


def word(n):
    return "%064x" % n


def topic_of(addr):
    return "0x" + addr.lower()[2:].rjust(64, "0")


def log(contract, topics, data="0x", block=95):
    return {"address": contract.lower(), "topics": topics, "data": data, "blockNumber": hex(block)}


def calldata(selector, *words):
    return bytes.fromhex(selector) + b"".join(w.to_bytes(32, "big") if isinstance(w, int)
                                              else bytes(12) + bytes.fromhex(w[2:]) for w in words)


class Node:
    def __init__(self):
        me = topic_of(ME)
        self.logs = [
            log(USD, [ap.APPROVAL, me, topic_of(ROUTER)], "0x" + word(MAX), 90),
            log(USD, [ap.APPROVAL, me, topic_of(DRAINER)], "0x" + word(500), 91),
            log(OLDUSD, [ap.APPROVAL, me, topic_of(ROUTER)], "0x" + word(0), 92),
            log(NFT, [ap.APPROVAL, me, topic_of(DELEGATED), "0x" + word(7)], "0x", 93),
            log(NFT, [ap.APPROVAL, me, topic_of(ROUTER), "0x" + word(8)], "0x", 94),  # since sent away
            log(NFT, [ap.APPROVAL_FOR_ALL, me, topic_of(DRAINER)], "0x" + word(1), 96),
        ]
        self.code = {ROUTER: "0x6080", DRAINER: "0x", DELEGATED: "0xef0100" + "dd" * 20}
        self.lie = False

    def call(self, tx):
        to, data = tx["to"].lower(), tx["data"][2:]
        sel, args = data[:8], data[8:]
        if sel == "dd62ed3e":  # allowance(owner, spender)
            spender = "0x" + args[64 + 24:128]
            return "0x" + word({(USD, ROUTER): MAX, (USD, DRAINER): 500}.get((to, spender), 0))
        if sel == "6352211e":  # ownerOf(id)
            return "0x" + topic_of(ME if int(args, 16) == 7 else ROUTER)[2:]
        if sel == "081812fc":  # getApproved(id)
            return "0x" + topic_of(DELEGATED if int(args, 16) == 7 else ROUTER)[2:]
        if sel == "e985e9c5":  # isApprovedForAll(owner, operator)
            return "0x" + word(1)
        if sel == "95d89b41":
            return "0x"
        return "0x"

    def __call__(self, chain, urls, method, params, timeout=5.0, network=None, verify_identity=True):
        if method == "eth_blockNumber":
            return {"result": hex(100)}
        if method == "eth_getLogs":
            lo, hi = int(params[0]["fromBlock"], 16), int(params[0]["toBlock"], 16)
            out = [e for e in self.logs if self.lie or lo <= int(e["blockNumber"], 16) <= hi]
            return {"result": out}
        if method == "eth_call":
            return {"result": self.call(params[0])}
        if method == "eth_getCode":
            return {"result": self.code.get(params[0].lower(), "0x")}
        if method == "getTokenAccountsByOwner":
            owner = params[0]
            delegated = params[1]["programId"].startswith("Tokenkeg")
            info = {"mint": "Mint1", "owner": owner, "tokenAmount": {"amount": "9", "decimals": 0}}
            if delegated:
                info.update({"delegate": "Dlg1", "delegatedAmount": {"amount": str(2 ** 64 - 1)}})
            return {"result": {"value": [{"pubkey": "Acc1", "account": {"data": {"parsed": {"info": info}}}}]}}
        raise KeyError(method)


class Base(unittest.TestCase):
    def setUp(self):
        self.saved = (uol_rpc.call_with_fallback, uol_rpc.check_network, uol_abi._node_call)
        self.node = Node()
        uol_rpc.call_with_fallback = self.node
        uol_rpc.check_network = lambda chain, declared, urls, timeout=5.0: "devnet"
        uol_abi._node_call = lambda chain, urls, method, params, timeout, network: self.node(chain, urls, method, params)

    def tearDown(self):
        uol_rpc.call_with_fallback, uol_rpc.check_network, uol_abi._node_call = self.saved


def code_of(fn, *args, **kwargs):
    try:
        fn(*args, **kwargs)
    except ValueError as exc:
        return str(exc).split(":")[0]
    return None


class Listed(Base):
    def rows(self, **opts):
        out = ap.approvals("eth-devnet", ["http://127.0.0.1:8545"], ME, opts)
        return out, [(r["contract"].lower(), r["standard"], r["spender"].lower()) for r in out["approvals"]], out["approvals"]

    def test_only_approvals_still_in_force_are_listed(self):
        _out, keys, rows = self.rows()
        self.assertEqual(keys, [(NFT, "all", DRAINER), (NFT, "erc721", DELEGATED), (USD, "erc20", DRAINER),
                                (USD, "erc20", ROUTER)])
        by = {(r["contract"].lower(), r["spender"].lower()): r for r in rows}
        self.assertEqual((by[(USD, ROUTER)]["amount"], by[(USD, ROUTER)]["unlimited"]), (str(MAX), True))
        self.assertEqual((by[(USD, DRAINER)]["amount"], by[(USD, DRAINER)]["unlimited"]), ("500", False))
        self.assertTrue(by[(NFT, DRAINER)]["unlimited"], "approval for all is unlimited")
        self.assertEqual(by[(NFT, DELEGATED)]["token_id"], "7")

    def test_each_row_says_what_the_spender_is(self):
        _out, _keys, rows = self.rows()
        kinds = {r["spender"].lower(): r["spender_kind"] for r in rows}
        self.assertEqual(kinds, {ROUTER: "contract", DRAINER: "account", DELEGATED: "delegated"})

    def test_each_row_carries_the_transaction_that_revokes_it(self):
        _out, _keys, rows = self.rows()
        by = {(r["standard"], r["spender"].lower()): r["revoke"] for r in rows}
        erc20 = bytes.fromhex(by[("erc20", ROUTER)]["data"][2:])
        self.assertEqual(erc20, calldata("095ea7b3", ROUTER, 0))
        self.assertEqual(bytes.fromhex(by[("erc721", DELEGATED)]["data"][2:]), calldata("095ea7b3", "0x" + "00" * 20, 7))
        self.assertEqual(bytes.fromhex(by[("all", DRAINER)]["data"][2:]), calldata("a22cb465", DRAINER, 0))
        for revoke in by.values():
            grant = ap.grant_in(bytes.fromhex(revoke["data"][2:]))
            self.assertFalse(grant["grants"], "a revocation grants nothing, so the check never refuses it")

    def test_windows_and_answers_outside_the_rules_are_refused(self):
        self.assertEqual(code_of(self.rows, **{"from": 5, "to": 4}), "UOL-APPROVE-004")
        self.assertEqual(code_of(self.rows, **{"from": -1}), "UOL-APPROVE-004")
        self.assertEqual(code_of(self.rows, to="100"), "UOL-APPROVE-004")
        self.node.lie = True
        self.assertEqual(code_of(self.rows, **{"from": 95, "to": 100}), "UOL-APPROVE-005")

    def test_bitcoin_has_no_approvals(self):
        self.assertEqual(code_of(ap.approvals, "btc-regtest", [], "bcrt1qxyz"), "UOL-APPROVE-006")

    def test_a_solana_token_accounts_delegate_is_its_approval(self):
        out = ap.approvals("sol-devnet", ["http://127.0.0.1:8899"], "9xQeWvG816bUx9EPjHmaT23yvVM2ZWbrrpZb9PusVFin")
        self.assertEqual([(r["mint"], r["spender"], r["unlimited"]) for r in out["approvals"]], [("Mint1", "Dlg1", True)])


class CheckedBeforeSigning(Base):
    def check(self, data, **tx):
        return ap.check_calldata("eth-devnet", ["http://127.0.0.1:8545"], data, tx)

    def test_an_unlimited_allowance_is_refused_unless_the_program_says_so(self):
        data = calldata("095ea7b3", ROUTER, MAX)
        self.assertEqual(code_of(self.check, data), "UOL-APPROVE-001")
        self.assertEqual(code_of(self.check, calldata("39509351", ROUTER, 2 ** 255)), "UOL-APPROVE-001")
        self.assertEqual(code_of(self.check, calldata("87517c45", USD, ROUTER, 2 ** 160 - 1, 0)), "UOL-APPROVE-001")
        grant = self.check(data, unlimited_approval=True)
        self.assertEqual((grant["kind"], grant["spender_kind"], grant["unlimited"]), ("approve", "contract", True))

    def test_approving_a_whole_collection_is_refused_unless_the_program_says_so(self):
        data = calldata("a22cb465", ROUTER, 1)
        self.assertEqual(code_of(self.check, data), "UOL-APPROVE-002")
        self.assertEqual(code_of(self.check, data, unlimited_approval=True), "UOL-APPROVE-002",
                         "one permission does not stand for the other")
        self.assertEqual(self.check(data, approve_all=True)["kind"], "approve_all")

    def test_a_spender_with_no_code_is_refused_unless_the_program_says_so(self):
        for spender in (DRAINER, DELEGATED):
            data = calldata("095ea7b3", spender, 500)
            self.assertEqual(code_of(self.check, data), "UOL-APPROVE-003")
            self.assertEqual(self.check(data, spender_is_account=True)["amount"], "500")
        self.assertEqual(self.check(calldata("095ea7b3", ROUTER, 500))["spender_kind"], "contract")

    def test_revoking_and_other_calls_are_never_refused(self):
        self.assertFalse(self.check(calldata("095ea7b3", DRAINER, 0))["grants"])
        self.assertFalse(self.check(calldata("a22cb465", DRAINER, 0))["grants"])
        self.assertIsNone(self.check(calldata("a9059cbb", DRAINER, MAX)), "a transfer is not an approval")
        self.assertIsNone(self.check(b""))
        self.assertIsNone(self.check(bytes.fromhex("095ea7b3")), "too short to be an approval")


if __name__ == "__main__":
    unittest.main()
