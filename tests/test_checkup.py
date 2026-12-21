"""checkup(): the scam detector's checks of one address, from a scripted node.

The mock node runs it end to end in tests/test_e2e.py.
"""

import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "sidecar"))

import uol_abi  # noqa: E402
import uol_approvals as ap  # noqa: E402
import uol_checkup as ck  # noqa: E402
import uol_rpc  # noqa: E402
import uol_tokens as tk  # noqa: E402

ME = "0x70997970C51812dc3A010C7d01b50e0d17dc79C8"
OTHER = "0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC"
ROUTER = "0x" + "aa" * 20      # a plain contract
UPGRADE = "0x" + "ab" * 20     # a contract with SELFDESTRUCT
DRAINER = "0x" + "bb" * 20     # no code
USDC = "0x" + "11" * 20        # really held: received and sent
FAKE = "0x" + "12" * 20        # only received, named USDC too
DUST = "0x" + "13" * 20        # only received, its own name
MAX = 2 ** 256 - 1


def word(n):
    return "%064x" % n


def t(addr):
    return "0x" + addr.lower()[2:].rjust(64, "0")


def string_result(s):
    b = s.encode()
    return "0x" + word(32) + word(len(b)) + b.hex().ljust(64, "0")


def log(contract, topics, data="0x", block=95):
    return {"address": contract.lower(), "topics": topics, "data": data, "blockNumber": hex(block)}


class Node:
    def __init__(self, own_code="0x"):
        me, other = t(ME), t(OTHER)
        self.logs = [
            log(USDC, [tk.TRANSFER, other, me], "0x" + word(500), 90),
            log(USDC, [tk.TRANSFER, me, other], "0x" + word(100), 91),
            log(FAKE, [tk.TRANSFER, other, me], "0x" + word(9), 92),
            log(DUST, [tk.TRANSFER, other, me], "0x" + word(1), 93),
            log(USDC, [ap.APPROVAL, me, t(ROUTER)], "0x" + word(MAX), 94),
            log(USDC, [ap.APPROVAL, me, t(UPGRADE)], "0x" + word(5), 95),
            log(USDC, [ap.APPROVAL, me, t(DRAINER)], "0x" + word(7), 96),
            log(USDC, [ap.APPROVAL, me, t(OTHER)], "0x" + word(3), 97),   # to an account, since set to zero
        ]
        self.code = {ME.lower(): own_code, ROUTER: "0x6080604052", UPGRADE: "0x6080ff", DRAINER: "0x",
                     USDC: "0x6080", FAKE: "0x6080", DUST: "0x6080"}

    def call(self, tx):
        to, data = tx["to"].lower(), tx["data"][2:]
        sel, args = data[:8], data[8:]
        if sel == "dd62ed3e":
            spender = "0x" + args[64 + 24:128]
            return "0x" + word({ROUTER: MAX, UPGRADE: 5, DRAINER: 7}.get(spender, 0))
        if sel == "70a08231":
            return "0x" + word(400)
        if sel == "313ce567":
            return "0x" + word(6)
        if sel == "95d89b41":
            return string_result({USDC: "USDC", FAKE: "USDC", DUST: "VISIT-X"}.get(to, ""))
        return "0x"

    def __call__(self, chain, urls, method, params, timeout=5.0, network=None, verify_identity=True):
        if method == "eth_blockNumber":
            return {"result": hex(100)}
        if method == "eth_getLogs":
            topics = params[0]["topics"]
            first = topics[0] if isinstance(topics[0], list) else [topics[0]]
            out = []
            for e in self.logs:
                if e["topics"][0] not in first:
                    continue
                if all(w is None or isinstance(w, list) or (i < len(e["topics"]) and e["topics"][i] == w)
                       for i, w in enumerate(topics)):
                    out.append(e)
            return {"result": out}
        if method == "eth_call":
            return {"result": self.call(params[0])}
        if method == "eth_getCode":
            return {"result": self.code.get(params[0].lower(), "0x")}
        raise KeyError(method)


class Checkup(unittest.TestCase):
    def setUp(self):
        self.saved = (uol_rpc.call_with_fallback, uol_rpc.check_network, uol_abi._node_call)

    def tearDown(self):
        uol_rpc.call_with_fallback, uol_rpc.check_network, uol_abi._node_call = self.saved

    def run_on(self, node, **opts):
        uol_rpc.call_with_fallback = node
        uol_rpc.check_network = lambda chain, declared, urls, timeout=5.0: "devnet"
        uol_abi._node_call = lambda chain, urls, method, params, timeout, network: node(chain, urls, method, params)
        return ck.checkup("eth-devnet", ["http://127.0.0.1:8545"], ME, opts)

    def test_each_risk_is_found_and_ordered_by_severity(self):
        out = self.run_on(Node())
        kinds = [(f["severity"], f["kind"]) for f in out["findings"]]
        self.assertEqual(kinds, [("high", "approval"), ("high", "imitation_token"), ("medium", "approval"),
                                 ("medium", "approval"), ("low", "unsolicited_token")])
        self.assertEqual(out["counts"], {"high": 2, "medium": 2, "low": 1})
        self.assertFalse(out["clean"])
        text = " ".join(f["what"] + " " + f["why"] for f in out["findings"])
        self.assertIn(DRAINER.lower(), text.lower())
        self.assertIn("selfdestruct", text)
        self.assertIn("unlimited", text)
        self.assertIn(FAKE.lower(), text.lower())

    def test_every_approval_finding_carries_its_revocation(self):
        out = self.run_on(Node())
        for f in out["findings"]:
            if f["kind"] == "approval":
                self.assertFalse(ap.grant_in(bytes.fromhex(f["revoke"]["data"][2:]))["grants"])

    def test_a_bounded_approval_to_a_plain_contract_is_not_a_finding(self):
        node = Node()
        node.logs = [e for e in node.logs if e["topics"][2] in (t(ROUTER),)]
        node.call = lambda tx: "0x" + word(10) if tx["data"][2:10] == "dd62ed3e" else "0x"
        self.assertTrue(self.run_on(node)["clean"])

    def test_a_delegated_account_is_the_first_finding(self):
        out = self.run_on(Node(own_code="0xef0100" + "cd" * 20))
        self.assertEqual((out["findings"][0]["severity"], out["findings"][0]["kind"]), ("high", "delegated_account"))
        self.assertIn("0x" + "cd" * 20, out["findings"][0]["what"])

    def test_only_evm_accounts_are_checked(self):
        with self.assertRaises(ValueError) as caught:
            ck.checkup("btc-regtest", [], "bcrt1qxyz")
        self.assertTrue(str(caught.exception).startswith("UOL-CHECKUP-001"))


if __name__ == "__main__":
    unittest.main()
