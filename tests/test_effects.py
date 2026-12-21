"""What an EVM transaction will do, read from a trace of it on the node.

The trace is a script here; anvil traces a real contract in tests/test_tx.py.
"""

import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "sidecar"))

import uol_effects as fx  # noqa: E402
import uol_rpc  # noqa: E402

ME = "0x70997970C51812dc3A010C7d01b50e0d17dc79C8"
ROUTER = "0x" + "aa" * 20
THIEF = "0x" + "bb" * 20
TOKEN = "0x" + "11" * 20
NFT = "0x" + "22" * 20
MAX = 2 ** 256 - 1


def word(n):
    return "0x%064x" % n


def t(addr):
    return "0x" + addr.lower()[2:].rjust(64, "0")


def log(address, topics, data="0x"):
    return {"address": address, "topics": topics, "data": data}


def frame(logs=(), calls=(), value="0x0", error=None, frm=ME, to=ROUTER):
    f = {"from": frm, "to": to, "value": value, "type": "CALL", "logs": list(logs), "calls": list(calls)}
    if error:
        f["error"] = error
    return f


class Node:
    def __init__(self, trace):
        self.trace = trace
        self.code = {ROUTER.lower(): "0x6080", THIEF.lower(): "0x"}

    def __call__(self, chain, urls, method, params, timeout=5.0, network=None, verify_identity=True):
        if method == "debug_traceCall":
            if self.trace is None:
                raise RuntimeError("RpcError: debug_traceCall: the method debug_traceCall does not exist")
            return {"result": self.trace}
        if method == "eth_getCode":
            return {"result": self.code.get(params[0].lower(), "0x")}
        raise KeyError(method)


class Effects(unittest.TestCase):
    def setUp(self):
        self.saved = uol_rpc.call_with_fallback

    def tearDown(self):
        uol_rpc.call_with_fallback = self.saved

    def sim(self, trace, **tx):
        uol_rpc.call_with_fallback = Node(trace)
        return fx.simulate("eth-devnet", ["http://127.0.0.1:8545"], {"from": ME, "to": ROUTER, "data": "0x12"}, tx)

    def code(self, trace, **tx):
        try:
            self.sim(trace, **tx)
        except ValueError as exc:
            return str(exc).split(":")[0]
        return None

    def test_every_transfer_is_listed_and_what_leaves_the_account_is_marked(self):
        inner = frame([log(TOKEN, [fx.TRANSFER, t(ME), t(THIEF)], word(1000)),
                       log(NFT, [fx.TRANSFER, t(ROUTER), t(ME), word(7)])], value=hex(5), frm=ROUTER, to=THIEF)
        out = self.sim(frame(calls=[inner]))
        self.assertTrue(out["simulated"])
        self.assertEqual([(x["standard"], x["yours"]) for x in out["transfers"]], [("erc20", "out"), ("erc721", "in")])
        self.assertEqual((out["transfers"][0]["amount"], out["transfers"][1]["id"]), ("1000", "7"))
        self.assertEqual(out["leaving_your_account"], 1)
        self.assertEqual([(n["from"].lower(), n["to"].lower(), n["value"]) for n in out["native"]],
                         [(ROUTER, THIEF, "5")])

    def test_a_reverted_frame_changes_nothing(self):
        bad = frame([log(TOKEN, [fx.TRANSFER, t(ME), t(THIEF)], word(1))], error="execution reverted",
                    calls=[frame([log(TOKEN, [fx.TRANSFER, t(ME), t(THIEF)], word(2))])])
        self.assertEqual(self.sim(frame(calls=[bad]))["transfers"], [])
        self.assertEqual(self.code(frame(error="execution reverted")), "UOL-SIM-003")

    def test_an_approval_granted_through_another_contract_is_checked(self):
        unlimited = frame(calls=[frame([log(TOKEN, [fx.APPROVAL, t(ME), t(ROUTER)], word(MAX))])])
        self.assertEqual(self.code(unlimited), "UOL-APPROVE-001")
        out = self.sim(unlimited, unlimited_approval=True)
        self.assertEqual((out["approvals"][0]["spender_kind"], out["approvals"][0]["unlimited"]), ("contract", True))
        to_account = frame([log(TOKEN, [fx.APPROVAL, t(ME), t(THIEF)], word(5))])
        self.assertEqual(self.code(to_account), "UOL-APPROVE-003")
        everything = frame([log(NFT, [fx.APPROVAL_FOR_ALL, t(ME), t(ROUTER)], word(1))])
        self.assertEqual(self.code(everything), "UOL-APPROVE-002")
        # another owner's approval is not this account's, and a revocation is never refused
        other = frame([log(TOKEN, [fx.APPROVAL, t(ROUTER), t(THIEF)], word(MAX)),
                       log(TOKEN, [fx.APPROVAL, t(ME), t(THIEF)], word(0))])
        self.assertEqual(len(self.sim(other)["approvals"]), 1)

    def test_a_node_without_the_debug_api_signs_as_before_and_says_so(self):
        out = self.sim(None)
        self.assertFalse(out["simulated"])
        self.assertIn("debug_traceCall", out["reason"])

    def test_a_trace_too_large_to_read_is_refused(self):
        root = frame()
        node = root
        for _ in range(fx.MAX_FRAMES + 1):
            child = frame()
            node["calls"] = [child]
            node = child
        self.assertEqual(self.code(root), "UOL-SIM-004")


if __name__ == "__main__":
    unittest.main()
