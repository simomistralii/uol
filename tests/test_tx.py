"""Transaction construction tests: RLP, mainnet refusal, and a real devnet.

The devnet test starts anvil (from Foundry) if the binary is on PATH or in
~/.foundry/bin. It signs a transaction with the sidecar and requires a receipt
from the node: a transaction that a real node accepts and mines is the only
proof that counts here. When anvil is missing the test skips and says so.
"""

import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "sidecar"))

import uol_tx  # noqa: E402

MNEMONIC = "test test test test test test test test test test test junk"
TO = "0x70997970C51812dc3A010C7d01b50e0d17dc79C8"


def find_anvil():
    found = shutil.which("anvil")
    if found:
        return found
    candidate = os.path.expanduser("~/.foundry/bin/anvil")
    return candidate if os.path.exists(candidate) else None


class Rlp(unittest.TestCase):
    def test_scalars(self):
        self.assertEqual(uol_tx.rlp_encode(b"").hex(), "80")
        self.assertEqual(uol_tx.rlp_encode(0).hex(), "80")
        self.assertEqual(uol_tx.rlp_encode(1).hex(), "01")
        self.assertEqual(uol_tx.rlp_encode(127).hex(), "7f")
        self.assertEqual(uol_tx.rlp_encode(128).hex(), "8180")
        self.assertEqual(uol_tx.rlp_encode(1024).hex(), "820400")

    def test_strings_and_lists(self):
        self.assertEqual(uol_tx.rlp_encode(b"dog").hex(), "83646f67")
        self.assertEqual(uol_tx.rlp_encode([b"cat", b"dog"]).hex(), "c88363617483646f67")
        self.assertEqual(uol_tx.rlp_encode([]).hex(), "c0")
        long = b"a" * 56
        self.assertTrue(uol_tx.rlp_encode(long).hex().startswith("b838"))


class Guards(unittest.TestCase):
    def test_mainnet_is_refused_before_any_socket(self):
        # a fake node that claims mainnet must stop the build, not start a tx
        import uol_rpc
        original = uol_rpc.call_with_fallback
        uol_rpc.call_with_fallback = lambda urls, method, params, timeout=5.0: {"result": "0x1"}
        try:
            with self.assertRaises(ValueError) as ctx:
                uol_tx.sign_evm_eip1559(MNEMONIC, "eth-devnet", {"to": TO, "value": 1}, ["http://127.0.0.1:8545"])
            self.assertIn("mainnet", str(ctx.exception))
        finally:
            uol_rpc.call_with_fallback = original

    def test_non_evm_chain_is_refused_not_faked(self):
        with self.assertRaises(ValueError) as ctx:
            uol_tx.build("btc-mainnet", MNEMONIC, {"to": TO}, ["http://127.0.0.1:8545"])
        self.assertIn("not implemented", str(ctx.exception))


def bump_contract_code() -> str:
    # bump(uint256 x): reverts with Error("zero") when x is 0, otherwise logs
    # Bumped(caller indexed, x) and returns (x + 1, caller)
    import uol_abi
    topic = uol_abi.parse_signature("event Bumped(address indexed by, uint256 value)").topic()
    reason = b"zero".ljust(32, b"\0")
    code, labels, fixups = bytearray(), {}, []

    def op(*parts):
        for part in parts:
            if isinstance(part, str):
                fixups.append((len(code) + 1, part))
                code.extend(b"\x60\x00")  # PUSH1 label, patched below
            else:
                code.extend(part)
    PUSH1 = lambda n: bytes([0x60, n])  # noqa: E731
    PUSH32 = lambda b: b"\x7f" + b  # noqa: E731
    op(PUSH1(4), b"\x35", b"\x80", b"\x15", "revert", b"\x57")            # x; if x == 0 goto revert
    op(b"\x80", PUSH1(0), b"\x52")                                          # mem[0] = x
    op(b"\x33", PUSH32(topic), PUSH1(32), PUSH1(0), b"\xa2")                 # LOG2(mem[0:32], topic, caller)
    op(PUSH1(1), b"\x01", PUSH1(0), b"\x52", b"\x33", PUSH1(32), b"\x52")  # mem = (x + 1, caller)
    op(PUSH1(64), PUSH1(0), b"\xf3")                                         # return mem[0:64]
    labels["revert"] = len(code)
    op(b"\x5b", PUSH32(bytes.fromhex("08c379a0") + bytes(28)), PUSH1(0), b"\x52")
    op(PUSH1(32), PUSH1(4), b"\x52", PUSH1(4), PUSH1(36), b"\x52", PUSH32(reason), PUSH1(68), b"\x52")
    op(PUSH1(100), PUSH1(0), b"\xfd")                                        # revert mem[0:100]
    for at, label in fixups:
        code[at] = labels[label]
    return code.hex()


def token_contract_code() -> str:
    """A small ERC-20-shaped contract: balanceOf answers 1000, decimals 6, symbol
    "UOLT", transfer(to, amount) logs Transfer(caller, to, amount), and
    approve(spender, amount) stores the allowance that allowance(owner, spender)
    reads back, and logs Approval(caller, spender, amount)."""
    import uol_tokens
    code, labels, fixups = bytearray(), {}, []

    def op(*parts):
        for part in parts:
            if isinstance(part, str):
                fixups.append((len(code) + 1, part))
                code.extend(b"\x61\x00\x00")  # PUSH2 label, patched below
            else:
                code.extend(part)
    PUSH1 = lambda n: bytes([0x60, n])  # noqa: E731
    PUSH4 = lambda h: b"\x63" + bytes.fromhex(h)  # noqa: E731
    PUSH32 = lambda b: b"\x7f" + b  # noqa: E731
    op(PUSH1(0), b"\x35", PUSH1(0xE0), b"\x1c")                     # selector = calldata[0:4]
    for sel, label in (("70a08231", "balance"), ("313ce567", "decimals"), ("95d89b41", "symbol"),
                       ("a9059cbb", "transfer"), ("095ea7b3", "approve"), ("dd62ed3e", "allowance")):
        op(b"\x80", PUSH4(sel), b"\x14", label, b"\x57")               # DUP1 PUSH4 EQ PUSH2 JUMPI
    op(PUSH1(0), b"\x80", b"\xfd")                                    # REVERT(0, 0)
    labels["balance"] = len(code)
    op(b"\x5b", b"\x61\x03\xe8", PUSH1(0), b"\x52", PUSH1(32), PUSH1(0), b"\xf3")
    labels["decimals"] = len(code)
    op(b"\x5b", PUSH1(6), PUSH1(0), b"\x52", PUSH1(32), PUSH1(0), b"\xf3")
    labels["symbol"] = len(code)
    op(b"\x5b", PUSH1(0x20), PUSH1(0), b"\x52", PUSH1(4), PUSH1(0x20), b"\x52",
       PUSH32(b"UOLT".ljust(32, b"\0")), PUSH1(0x40), b"\x52", PUSH1(0x60), PUSH1(0), b"\xf3")
    labels["transfer"] = len(code)
    op(b"\x5b", PUSH1(0x24), b"\x35", PUSH1(0), b"\x52",                # mem[0] = amount
       PUSH1(4), b"\x35", b"\x33", PUSH32(bytes.fromhex(uol_tokens.TRANSFER[2:])),
       PUSH1(32), PUSH1(0), b"\xa3",                                     # LOG3(mem[0:32], Transfer, caller, to)
       PUSH1(1), PUSH1(0), b"\x52", PUSH1(32), PUSH1(0), b"\xf3")
    import uol_approvals
    labels["approve"] = len(code)
    op(b"\x5b", PUSH1(0x24), b"\x35", b"\x80",                          # amount, amount
       b"\x33", PUSH1(0), b"\x52", PUSH1(4), b"\x35", PUSH1(32), b"\x52",  # mem = caller . spender
       PUSH1(64), PUSH1(0), b"\x20", b"\x55",                            # SSTORE(keccak(mem[0:64]), amount)
       PUSH1(0), b"\x52", PUSH1(4), b"\x35", b"\x33",                   # mem[0] = amount
       PUSH32(bytes.fromhex(uol_approvals.APPROVAL[2:])),
       PUSH1(32), PUSH1(0), b"\xa3",                                     # LOG3(mem[0:32], Approval, caller, spender)
       PUSH1(1), PUSH1(0), b"\x52", PUSH1(32), PUSH1(0), b"\xf3")
    labels["allowance"] = len(code)
    op(b"\x5b", PUSH1(4), b"\x35", PUSH1(0), b"\x52", PUSH1(0x24), b"\x35", PUSH1(32), b"\x52",
       PUSH1(64), PUSH1(0), b"\x20", b"\x54", PUSH1(0), b"\x52", PUSH1(32), PUSH1(0), b"\xf3")
    for at, label in fixups:
        code[at:at + 2] = labels[label].to_bytes(2, "big")
    return code.hex()


@unittest.skipUnless(find_anvil(), "anvil (Foundry) not installed")
class Devnet(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.proc = subprocess.Popen(
            [find_anvil(), "--port", "8545", "--chain-id", "31337", "--silent"],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        for _ in range(80):
            try:
                with socket.create_connection(("127.0.0.1", 8545), timeout=0.2):
                    break
            except OSError:
                time.sleep(0.1)
        cls.urls = ["http://127.0.0.1:8545"]

    @classmethod
    def tearDownClass(cls):
        cls.proc.terminate()
        cls.proc.wait(timeout=5)

    def test_signed_transaction_is_accepted_and_mined(self):
        signed = uol_tx.build("eth-devnet", MNEMONIC, {"to": TO, "value": 10 ** 15}, self.urls)
        self.assertEqual(signed["chain_id"], 31337)
        self.assertEqual(signed["from"], "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266")
        result = uol_tx.send_raw(self.urls, signed["raw_tx"], signed["chain_id"])
        self.assertTrue(result["mined"], "the node did not mine the transaction")
        self.assertEqual(result["status"], 1)
        self.assertEqual(result["tx_hash"].lower(), signed["hash"].lower())

    def test_signatures_finds_nothing_in_honest_transactions(self):
        # UOL's own EIP-1559 signatures and anvil's EIP-155 legacy one: no
        # reused nonce, a chain id on each, a low s; the checker must not cry wolf
        import uol_rpc
        import uol_sigcheck
        acct = "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266"
        hashes = []
        for value in (11, 12, 13):
            signed = uol_tx.build("eth-devnet", MNEMONIC, {"to": TO, "value": value}, self.urls)
            hashes.append(uol_tx.send_raw(self.urls, signed["raw_tx"], signed["chain_id"])["tx_hash"])
        hashes.append(uol_rpc.rpc_call(self.urls[0], "eth_sendTransaction",
                                       [{"from": acct, "to": TO, "value": "0x1", "type": "0x0", "gasPrice": "0x77359400"}]))
        out = uol_sigcheck.check("eth-devnet", self.urls, hashes)
        self.assertEqual((out["checked"], out["findings"]), (4, []), out)

    def test_an_evm_transaction_and_its_receipt_are_proven_from_the_block(self):
        import uol_evmproof
        import uol_rpc
        acct = "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266"
        signed = uol_tx.build("eth-devnet", MNEMONIC, {"to": TO, "value": 10 ** 13}, self.urls)
        sent = uol_tx.send_raw(self.urls, signed["raw_tx"], signed["chain_id"])
        hashes = [sent["tx_hash"]]
        # a legacy transaction, one with an access list, and a contract creation that logs
        hashes.append(uol_rpc.rpc_call(self.urls[0], "eth_sendTransaction",
                                       [{"from": acct, "to": TO, "value": "0x1", "type": "0x0", "gasPrice": "0x77359400"}]))
        hashes.append(uol_rpc.rpc_call(self.urls[0], "eth_sendTransaction",
                                       [{"from": acct, "to": TO, "value": "0x1", "type": "0x1", "gasPrice": "0x77359400",
                                         "accessList": [{"address": TO, "storageKeys": ["0x" + "00" * 32]}]}]))
        hashes.append(uol_rpc.rpc_call(self.urls[0], "eth_sendTransaction", [{"from": acct, "data": "0x60006000a0"}]))
        kinds = []
        for txh in hashes:
            proof = uol_evmproof.inclusion("eth-devnet", self.urls, txh)
            self.assertTrue(proof["included"], proof)
            self.assertEqual(proof["status"], "success")
            self.assertEqual(proof["verified"], ["header_hash", "transactions_root", "receipts_root"])
            tx = uol_rpc.rpc_call(self.urls[0], "eth_getTransactionByHash", [txh])
            kinds.append(int(tx["type"], 16))
        self.assertEqual(sorted(kinds), [0, 1, 2, 2])
        # the contract creation's log is in the proven receipt
        self.assertEqual(len(uol_evmproof.inclusion("eth-devnet", self.urls, hashes[3])["logs"]), 1)
        # and through the language
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "inc.uol")
            with open(path, "w") as f:
                f.write('mode read\nnode eth = rpc("http://127.0.0.1:8545") chain "eth-devnet" network "devnet"\n'
                        'let p = inclusion(eth, "%s")\nprint(p["status"] + " " + p["verified"][2])\n' % hashes[0])
            binary = next((os.path.join(ROOT, "target", p, "uol") for p in ("release", "debug")
                           if os.path.exists(os.path.join(ROOT, "target", p, "uol"))), None)
            if binary is None:
                self.skipTest("build first: cargo build")
            out = subprocess.run([binary, "run", path], capture_output=True, text=True, cwd=ROOT, timeout=60)
            self.assertEqual(out.stdout.strip(), "success receipts_root", out.stderr)

    def test_wait_tx_counts_confirmations_on_anvil(self):
        import uol_wait
        signed = uol_tx.build("eth-devnet", MNEMONIC, {"to": TO, "value": 10 ** 14}, self.urls)
        result = uol_tx.send_raw(self.urls, signed["raw_tx"], signed["chain_id"])
        one = uol_wait.wait("eth-devnet", self.urls, result["tx_hash"], 1, 10)
        self.assertTrue(one["confirmed"], one)
        self.assertEqual(one["block"], result["block"])
        # anvil mines a block per transaction: two more make three confirmations
        for _ in range(2):
            uol_tx.send_raw(self.urls, uol_tx.build("eth-devnet", MNEMONIC, {"to": TO, "value": 1}, self.urls)["raw_tx"],
                            31337)
        three = uol_wait.wait("eth-devnet", self.urls, result["tx_hash"], 3, 10)
        self.assertEqual((three["confirmed"], three["confirmations"]), (True, 3), three)
        unknown = uol_wait.wait("eth-devnet", self.urls, "0x" + "00" * 32, 1, 0)
        self.assertEqual((unknown["state"], unknown["confirmed"]), ("unknown", False))

    def test_a_message_is_signed_as_anvils_eth_sign_signs_it(self):
        # anvil's eth_sign is EIP-191 personal_sign with RFC 6979: the same bytes
        import uol_message
        import uol_rpc
        for msg in ("I agree to meet at noon".encode().hex(), "00" * 32):
            out = uol_message.sign(MNEMONIC, "eth-devnet", msg)
            self.assertEqual(uol_rpc.rpc_call(self.urls[0], "eth_sign", [out["address"], "0x" + msg]),
                             out["signature"])

    def test_typed_data_is_signed_as_anvils_eth_sign_typed_data_v4_signs_it(self):
        # the EIP's own Mail example, on anvil's chain id, and a permit the
        # program agreed to: anvil signs the same digest with RFC 6979
        import copy
        import uol_rpc
        import uol_typed
        mail = json.load(open(os.path.join(ROOT, "tests", "vectors", "eip712", "mail.json")))["typed_data"]
        mail = copy.deepcopy(mail)
        mail["domain"]["chainId"] = 31337
        permit = {"types": {"EIP712Domain": [{"name": "name", "type": "string"}, {"name": "chainId", "type": "uint256"},
                                             {"name": "verifyingContract", "type": "address"}],
                            "Permit": [{"name": "owner", "type": "address"}, {"name": "spender", "type": "address"},
                                       {"name": "value", "type": "uint256"}, {"name": "nonce", "type": "uint256"},
                                       {"name": "deadline", "type": "uint256"}]},
                  "primaryType": "Permit",
                  "domain": {"name": "Token", "chainId": 31337, "verifyingContract": TO},
                  "message": {"owner": "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266", "spender": TO, "value": "1000",
                              "nonce": 0, "deadline": "1893456000"}}
        for typed, opts in ((mail, {}), (permit, {"approval": True})):
            out = uol_typed.sign(MNEMONIC, "eth-devnet", typed, opts)
            theirs = uol_rpc.rpc_call(self.urls[0], "eth_signTypedData_v4", [out["address"], json.dumps(typed)])
            self.assertEqual(theirs, out["signature"])

    def test_key_rotation_matches_anvils_own_signatures_and_sweeps_the_balance(self):
        # anvil holds the same ten accounts; its eth_sign is EIP-191 with RFC 6979,
        # so both keys' signatures over the statement must be its bytes exactly
        import uol_rotate
        import uol_rpc
        old_path, new_path = "m/44'/60'/0'/0/8", "m/44'/60'/0'/0/9"
        out = uol_rotate.rotate(MNEMONIC, MNEMONIC, "eth-devnet", {"from_path": old_path, "to_path": new_path},
                                self.urls)
        proof = out["proof"]
        msg = "0x" + proof["statement"].encode().hex()
        self.assertEqual(uol_rpc.rpc_call(self.urls[0], "eth_sign", [proof["from"], msg]), proof["old_signature"])
        self.assertEqual(uol_rpc.rpc_call(self.urls[0], "eth_sign", [proof["to"], msg]), proof["new_signature"])
        self.assertTrue(uol_rotate.verify(proof)["valid"])
        balance = lambda a: int(uol_rpc.rpc_call(self.urls[0], "eth_getBalance", [a, "latest"]), 16)
        before = balance(proof["to"])
        result = uol_tx.send_raw(self.urls, out["tx"]["raw_tx"], 31337)
        self.assertEqual(result["status"], 1)
        self.assertEqual(balance(proof["to"]) - before, int(out["tx"]["value"]))
        self.assertLessEqual(balance(proof["from"]), int(out["tx"]["left_behind_at_most"]))

    def test_the_rotate_example_moves_one_anvil_account_to_another(self):
        for profile in ("release", "debug"):
            binary = os.path.join(ROOT, "target", profile, "uol")
            if os.path.exists(binary):
                break
        else:
            self.skipTest("build first: cargo build")
        out = subprocess.run([binary, "run", os.path.join(ROOT, "examples", "rotate.uol")], capture_output=True,
                             text=True, cwd=ROOT, timeout=120)
        self.assertEqual(out.returncode, 0, out.stderr)
        lines = out.stdout.strip().splitlines()
        self.assertEqual(lines[0], "from 0x976EA74026E726554dB657fA54763abd0C3a0aa9 to "
                                   "0x14dC79964da2C08b23698B3D3cc7Ca32193d9955")
        self.assertEqual(lines[1], "proof holds: true")
        self.assertTrue(lines[2].startswith("swept ") and lines[2].endswith("confirmed true"), lines)

    def test_inspect_reads_a_deployed_contract_and_a_7702_delegation(self):
        import uol_bytecode
        import uol_rpc
        acct = "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266"
        # init code that returns the runtime 0x63f2fde38b1433ff:
        # PUSH4 transferOwnership EQ CALLER SELFDESTRUCT
        runtime = "63f2fde38b1433ff"
        init = "67" + runtime + "60005260086018f3"
        txh = uol_rpc.rpc_call(self.urls[0], "eth_sendTransaction", [{"from": acct, "data": "0x" + init}])
        receipt = uol_rpc.rpc_call(self.urls[0], "eth_getTransactionReceipt", [txh])
        out = uol_bytecode.inspect("eth-devnet", receipt["contractAddress"], self.urls)
        self.assertEqual(out["kind"], "contract")
        self.assertEqual(out["flags"], ["owner_controls", "selfdestruct"])
        victim = "0x90F79bf6EB2c4f870365E785982E1f101E93b906"
        self.assertEqual(uol_bytecode.inspect("eth-devnet", victim, self.urls)["kind"], "account")
        uol_rpc.rpc_call(self.urls[0], "anvil_setCode", [victim, "0xef0100" + receipt["contractAddress"][2:]])
        out = uol_bytecode.inspect("eth-devnet", victim, self.urls)
        self.assertEqual((out["kind"], out["delegate"].lower()), ("delegated", receipt["contractAddress"].lower()))

    def test_a_contract_is_called_and_its_events_decoded_with_a_local_abi(self):
        import uol_abi
        import uol_rpc
        contract = "0x000000000000000000000000000000000000bEEF"
        uol_rpc.rpc_call(self.urls[0], "anvil_setCode", [contract, "0x" + bump_contract_code()])
        sig = "bump(uint256 x) returns (uint256 next, address by)"
        out = uol_abi.read("eth-devnet", self.urls, contract, sig, [41])
        self.assertEqual(out["value"], {"next": "42", "by": "0x0000000000000000000000000000000000000000"})
        with self.assertRaises(uol_abi.AbiError) as caught:
            uol_abi.read("eth-devnet", self.urls, contract, sig, [0])
        self.assertEqual(caught.exception.code, "UOL-ABI-004")
        self.assertIn("Error('zero')", str(caught.exception))
        # the same calldata, signed and mined, leaves a log that events() decodes
        data = uol_abi.calldata("bump(uint256)", [7])
        signed = uol_tx.build("eth-devnet", MNEMONIC, {"to": contract, "value": 0, "data": data}, self.urls)
        mined = uol_tx.send_raw(self.urls, signed["raw_tx"], signed["chain_id"])
        self.assertEqual(mined["status"], 1)
        got = uol_abi.events("eth-devnet", self.urls, contract, "event Bumped(address indexed by, uint256 value)",
                             0, "latest")
        self.assertEqual([e["args"] for e in got["events"]], [{"by": signed["from"], "value": "7"}])

    def test_streams_of_blocks_and_events_follow_anvil(self):
        import uol_abi
        import uol_rpc
        import uol_stream
        target = {"chain": "eth-devnet", "urls": self.urls, "network": "devnet"}
        contract = "0x000000000000000000000000000000000000Ba5e"
        uol_rpc.rpc_call(self.urls[0], "anvil_setCode", [contract, "0x" + bump_contract_code()])
        event = "event Bumped(address indexed by, uint256 value)"
        blocks = uol_stream.next_items([target], [None], {"kind": "blocks"}, 0, 10)
        events = uol_stream.next_items([target], [None], {"kind": "events", "address": contract, "event": event}, 0, 10)
        self.assertEqual((blocks["items"], events["items"]), ([], []))
        sent = []
        for x in (3, 4):
            signed = uol_tx.build("eth-devnet", MNEMONIC, {"to": contract, "value": 0,
                                                           "data": uol_abi.calldata("bump(uint256)", [x])}, self.urls)
            sent.append(uol_tx.send_raw(self.urls, signed["raw_tx"], 31337))
        got = uol_stream.next_items([target], blocks["cursors"], {"kind": "blocks"}, 5, 10)
        self.assertEqual([b["height"] for b in got["items"]], [m["block"] for m in sent])
        for b in got["items"]:
            node = uol_rpc.rpc_call(self.urls[0], "eth_getBlockByNumber", [hex(b["height"]), False])
            self.assertEqual((b["hash"], b["parent"], b["reorg"], b["txs"]), (node["hash"], node["parentHash"], False, 1))
        got = uol_stream.next_items([target], events["cursors"], {"kind": "events", "address": contract,
                                                                  "event": event}, 5, 10)
        self.assertEqual([(e["args"]["value"], e["block"]) for e in got["items"]],
                         [("3", sent[0]["block"]), ("4", sent[1]["block"])])

    def test_an_eth_sign_request_signed_offline_is_mined(self):
        # the air-gapped workflow on EVM: the request asks the node, the signer
        # asks nothing, and the joined transaction is anvil's to mine
        import uol_airgap
        import uol_crypto
        import uol_rpc
        path = "m/44'/60'/0'/0/5"
        sender = uol_crypto.derive_account(MNEMONIC, "eth-devnet", path)["address"]
        req = uol_airgap.request("eth-devnet", sender, {"to": TO, "value": 12345, "path": path}, self.urls)
        original = uol_rpc.call_with_fallback
        uol_rpc.call_with_fallback = lambda *a, **k: (_ for _ in ()).throw(AssertionError("offline"))
        try:
            answer = uol_airgap.sign(MNEMONIC, "eth-devnet", req["request"])
        finally:
            uol_rpc.call_with_fallback = original
        tx = uol_airgap.attach(req["request"], answer["signature"])
        self.assertEqual(tx["raw_tx"], answer["raw_tx"])
        result = uol_tx.send_raw(self.urls, tx["raw_tx"], 31337)
        self.assertEqual((result["status"], result["tx_hash"].lower()), (1, tx["hash"].lower()))
        mined = uol_rpc.rpc_call(self.urls[0], "eth_getTransactionByHash", [tx["hash"]])
        self.assertEqual((mined["from"].lower(), int(mined["value"], 16)), (sender.lower(), 12345))

    def test_the_airgap_example_runs_on_anvil(self):
        for profile in ("release", "debug"):
            binary = os.path.join(ROOT, "target", profile, "uol")
            if os.path.exists(binary):
                break
        else:
            self.skipTest("build first: cargo build")
        out = subprocess.run([binary, "run", os.path.join(ROOT, "examples", "airgap.evm.uol")], capture_output=True,
                             text=True, cwd=ROOT, timeout=120)
        self.assertEqual(out.returncode, 0, out.stderr)
        lines = out.stdout.strip().splitlines()
        self.assertTrue(lines[0].startswith("request for nonce "), lines)
        self.assertEqual(lines[1:], ["signature checked: true", "mined true status 1"])

    def test_the_send_and_proof_examples_run_on_anvil(self):
        binary = next((os.path.join(ROOT, "target", p, "uol") for p in ("release", "debug")
                       if os.path.exists(os.path.join(ROOT, "target", p, "uol"))), None)
        if binary is None:
            self.skipTest("build first: cargo build")
        out = {}
        for name in ("send.evm.uol", "account_proof.uol"):
            proc = subprocess.run([binary, "run", os.path.join(ROOT, "examples", name)], capture_output=True,
                                  text=True, cwd=ROOT, timeout=120)
            self.assertEqual(proc.returncode, 0, "%s: %s" % (name, proc.stderr))
            out[name] = proc.stdout
        self.assertIn("status 1", out["send.evm.uol"])
        self.assertIn("verified: storage_proof", out["account_proof.uol"])

    def test_a_budget_stops_the_third_transfer_before_it_is_signed_away(self):
        binary = next((os.path.join(ROOT, "target", p, "uol") for p in ("release", "debug")
                       if os.path.exists(os.path.join(ROOT, "target", p, "uol"))), None)
        if binary is None:
            self.skipTest("build first: cargo build")
        import uol_rpc
        sender = "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266"
        before = int(uol_rpc.rpc_call(self.urls[0], "eth_getTransactionCount", [sender, "latest"]), 16)
        proc = subprocess.run([binary, "run", os.path.join(ROOT, "examples", "budget.uol")], capture_output=True,
                              text=True, cwd=ROOT, timeout=120)
        self.assertNotEqual(proc.returncode, 0)
        self.assertEqual(proc.stdout.strip().splitlines(), ["transfer 1 status 1", "transfer 2 status 1"])
        self.assertIn("UOL-SPEND-001", proc.stderr)
        # the node saw exactly the two transfers that fit, priced by its own fees
        after = int(uol_rpc.rpc_call(self.urls[0], "eth_getTransactionCount", [sender, "latest"]), 16)
        self.assertEqual(after - before, 2)

    def test_tokens_are_found_from_anvils_own_logs(self):
        import uol_abi
        import uol_rpc
        import uol_tokens
        token = "0x0000000000000000000000000000000000007070"
        holder = "0x15d34AAf54267DB7D7c367839AAf71A00a2C6A65"
        uol_rpc.rpc_call(self.urls[0], "anvil_setCode", [token, "0x" + token_contract_code()])
        start = int(uol_rpc.rpc_call(self.urls[0], "eth_blockNumber", []), 16)
        signed = uol_tx.build("eth-devnet", MNEMONIC, {"to": token, "value": 0,
                                                       "data": uol_abi.calldata("transfer(address,uint256)", [holder, 5])},
                              self.urls)
        self.assertEqual(uol_tx.send_raw(self.urls, signed["raw_tx"], 31337)["status"], 1)
        got = uol_tokens.tokens("eth-devnet", self.urls, holder, {"from": start})
        row = next(r for r in got["tokens"] if r["contract"].lower() == token.lower())
        self.assertEqual((row["standard"], row["balance"], row["decimals"], row["symbol"], row["received"],
                          row["unsolicited"]), ("erc20", "1000", 6, "UOLT", 1, True))
        sender = uol_tokens.tokens("eth-devnet", self.urls, signed["from"], {"from": start})
        row = next(r for r in sender["tokens"] if r["contract"].lower() == token.lower())
        self.assertEqual((row["sent"], row["unsolicited"]), (1, False))

    def test_approvals_are_checked_before_signing_listed_and_revoked_on_anvil(self):
        import uol_abi
        import uol_approvals
        import uol_rpc
        token = "0x0000000000000000000000000000000000007171"
        router = "0x0000000000000000000000000000000000007070"  # a contract: the token test's, or set here
        uol_rpc.rpc_call(self.urls[0], "anvil_setCode", [token, "0x" + token_contract_code()])
        uol_rpc.rpc_call(self.urls[0], "anvil_setCode", [router, "0x" + token_contract_code()])
        start = int(uol_rpc.rpc_call(self.urls[0], "eth_blockNumber", []), 16)
        most = 2 ** 256 - 1

        def approve(spender, amount, **flags):
            tx = {"to": token, "value": 0, "data": uol_abi.calldata("approve(address,uint256)", [spender, amount])}
            tx.update(flags)
            return uol_tx.build("eth-devnet", MNEMONIC, tx, self.urls)

        def code(fn, *args, **kwargs):
            with self.assertRaises(ValueError) as caught:
                fn(*args, **kwargs)
            return str(caught.exception).split(":")[0]

        self.assertEqual(code(approve, router, most), "UOL-APPROVE-001")
        self.assertEqual(code(approve, TO, most, unlimited_approval=True), "UOL-APPROVE-003")
        self.assertEqual(code(approve, TO, 500), "UOL-APPROVE-003")
        # built one after the other: each reads the nonce the one before it used
        for spender, amount, flags in ((router, most, {"unlimited_approval": True}),
                                       (TO, 500, {"spender_is_account": True})):
            signed = approve(spender, amount, **flags)
            self.assertEqual(signed["approval"]["kind"], "approve")
            self.assertEqual(uol_tx.send_raw(self.urls, signed["raw_tx"], 31337)["status"], 1)
        owner = signed["from"]
        got = uol_approvals.approvals("eth-devnet", self.urls, owner, {"from": start})
        rows = {r["spender"].lower(): r for r in got["approvals"] if r["contract"].lower() == token.lower()}
        self.assertEqual((rows[router]["amount"], rows[router]["unlimited"], rows[router]["spender_kind"],
                          rows[router]["symbol"]), (str(most), True, "contract", "UOLT"))
        self.assertEqual((rows[TO.lower()]["amount"], rows[TO.lower()]["spender_kind"]), ("500", "account"))
        # the revocation each row carries is signed with no permission, and the approval is gone
        revoke = dict(rows[TO.lower()]["revoke"])
        signed = uol_tx.build("eth-devnet", MNEMONIC, revoke, self.urls)
        self.assertEqual(uol_tx.send_raw(self.urls, signed["raw_tx"], 31337)["status"], 1)
        got = uol_approvals.approvals("eth-devnet", self.urls, owner, {"from": start})
        self.assertEqual([r["spender"].lower() for r in got["approvals"] if r["contract"].lower() == token.lower()],
                         [router])

    def test_what_a_transaction_will_move_is_read_from_anvils_trace(self):
        import uol_abi
        import uol_rpc
        token = "0x0000000000000000000000000000000000007272"
        holder = "0x15d34AAf54267DB7D7c367839AAf71A00a2C6A65"
        uol_rpc.rpc_call(self.urls[0], "anvil_setCode", [token, "0x" + token_contract_code()])
        signed = uol_tx.build("eth-devnet", MNEMONIC, {"to": token, "value": 0,
                                                       "data": uol_abi.calldata("transfer(address,uint256)", [holder, 9])},
                              self.urls)
        fx = signed["effects"]
        self.assertTrue(fx["simulated"], fx)
        self.assertEqual([(t["standard"], t["token"].lower(), t["to"], t["amount"], t["yours"]) for t in fx["transfers"]],
                         [("erc20", token, holder, "9", "out")])
        self.assertEqual(fx["leaving_your_account"], 1)
        self.assertEqual(uol_tx.send_raw(self.urls, signed["raw_tx"], 31337)["status"], 1)
        # a plain transfer of ether carries no calldata, so nothing is traced
        self.assertNotIn("effects", uol_tx.build("eth-devnet", MNEMONIC, {"to": TO, "value": 1}, self.urls))

    def test_eip1186_balance_and_storage_are_proven(self):
        import uol_mpt
        import uol_rpc
        funded = "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266"
        # a contract whose constructor stores 42 in slot 0; mining it also moves
        # the chain past genesis, whose state root anvil leaves as the empty trie
        txh = uol_rpc.rpc_call(self.urls[0], "eth_sendTransaction", [{"from": funded, "data": "0x602a60005560016000f3"}])
        created = uol_rpc.rpc_call(self.urls[0], "eth_getTransactionReceipt", [txh])["contractAddress"]
        block = uol_rpc.rpc_call(self.urls[0], "eth_getBlockByNumber", ["latest", False])
        self.assertEqual("0x" + uol_mpt.header_hash(block).hex(), block["hash"],
                         {k: v for k, v in block.items() if k not in ("transactions", "logsBloom")})
        out = uol_mpt.account_proof("eth-devnet", self.urls, funded)
        self.assertTrue(out["exists"])
        self.assertEqual(int(out["balance"]), int(uol_rpc.rpc_call(self.urls[0], "eth_getBalance", [funded, hex(out["block"])]), 16))
        self.assertIn("header_hash", out["verified"])
        out = uol_mpt.account_proof("eth-devnet", self.urls, created, ["0x0"])
        self.assertEqual(out["storage"], {"0x0": "42"})
        self.assertIn("storage_proof", out["verified"])
        # an address nobody used is proven absent
        out = uol_mpt.account_proof("eth-devnet", self.urls, "0x00000000000000000000000000000000000000ee")
        self.assertEqual((out["exists"], out["balance"]), (False, "0"))

    def test_bad_nonce_is_rejected_by_the_node_not_hidden(self):
        signed = uol_tx.build("eth-devnet", MNEMONIC, {"to": TO, "value": 1}, self.urls)
        tampered = signed["raw_tx"][:-4] + ("0000" if signed["raw_tx"][-4:] != "0000" else "1111")
        with self.assertRaises(Exception):
            uol_tx.send_raw(self.urls, tampered, 31337)

    def test_groth16_pairings_are_the_evm_precompiles_answers(self):
        # the pairing UOL computes locally gives the same answer as Ethereum's
        # ecPairing precompile (EIP-197, address 0x08) for the same four pairs
        sys.path.insert(0, os.path.join(ROOT, "tests"))
        import test_zk
        import uol_bn254
        import uol_rpc
        vk, t = test_zk.setup(2)
        public = ["5", "77"]
        proof = test_zk.prove(t, public)

        def precompile(data_hex):
            out = uol_rpc.rpc_call(self.urls[0], "eth_call",
                                   [{"to": "0x0000000000000000000000000000000000000008", "data": "0x" + data_hex},
                                    "latest"])
            return int(out, 16)
        good = uol_bn254.groth16_verify(vk, proof, public)
        bad = uol_bn254.groth16_verify(vk, proof, ["6", "77"])
        self.assertEqual((good["valid"], bad["valid"]), (True, False))
        self.assertEqual(precompile(good["pairing_input"]), 1)
        self.assertEqual(precompile(bad["pairing_input"]), 0)
        # and the curve's own addition and multiplication (0x06, 0x07) agree
        g = uol_bn254
        p = g.multiply(g.G1, 123456789)
        added = uol_rpc.rpc_call(self.urls[0], "eth_call", [{"to": "0x0000000000000000000000000000000000000006",
                                 "data": "0x" + (g.encode_g1(p) + g.encode_g1(g.G1)).hex()}, "latest"])
        self.assertEqual(added[2:], g.encode_g1(g.add(p, g.G1)).hex())
        scaled = uol_rpc.rpc_call(self.urls[0], "eth_call", [{"to": "0x0000000000000000000000000000000000000007",
                                  "data": "0x" + (g.encode_g1(p) + (987654321).to_bytes(32, "big")).hex()}, "latest"])
        self.assertEqual(scaled[2:], g.encode_g1(g.multiply(p, 987654321)).hex())


if __name__ == "__main__":
    unittest.main()


class BitcoinEncoding(unittest.TestCase):
    def test_der_is_canonical(self):
        import uol_btc
        # a high-bit r must get the 0x00 pad, a low one must not
        sig = uol_btc.der_signature(0x80, 0x7F)
        # 0x80 needs the 0x00 pad (4 bytes), 0x7F does not (3 bytes): body is 7 bytes
        self.assertEqual(sig[:2].hex(), "3007")
        self.assertEqual(sig[2:].hex(), "0202008002017f01")
        small = uol_btc.der_signature(1, 2)
        self.assertEqual(small.hex(), "300602010102010201")

    def test_varint_boundaries(self):
        import uol_btc
        self.assertEqual(uol_btc._varint(0xFC).hex(), "fc")
        self.assertEqual(uol_btc._varint(0xFD).hex(), "fdfd00")
        self.assertEqual(uol_btc._varint(0x10000).hex(), "fe00000100")

    def test_unproven_bitcoin_writes_are_refused_by_name(self):
        import uol_btc
        with self.assertRaises(ValueError) as ctx:
            uol_btc.build(MNEMONIC, "btc-mainnet", {"to": "bc1qxyz", "amount": 1000}, ["http://127.0.0.1:8332"])
        self.assertIn("UOL-CHAIN-002", str(ctx.exception))

    def test_the_mainnet_guard_is_the_registry_not_a_short_list(self):
        # the hand-kept set this guard used to read stopped at 1, 56 and 137;
        # avalanche (43114), arbitrum (42161), optimism (10) and base (8453) were
        # never in it. The registry knows all of them.
        import uol_mesh
        for chain_id in (1, 56, 137, 42161, 10, 8453, 43114):
            self.assertTrue(uol_mesh.is_mainnet(chain_id=chain_id), chain_id)
        self.assertFalse(uol_mesh.is_mainnet(chain_id=31337))
        self.assertFalse(uol_mesh.is_mainnet(chain_id=97))

    def test_broadcast_refuses_a_mainnet_chain_id_outside_the_old_set(self):
        import uol_rpc
        import uol_tx
        original = uol_rpc.call_with_fallback
        uol_rpc.call_with_fallback = lambda *a, **k: {"result": hex(43114)}
        try:
            with self.assertRaises(ValueError) as ctx:
                uol_tx.send_raw(["http://127.0.0.1:8555"], "0xdead", 43114, chain="avalanche-testnet")
            self.assertIn("mainnet", str(ctx.exception))
        finally:
            uol_rpc.call_with_fallback = original

    def test_a_mainnet_node_is_refused_even_for_a_proven_chain(self):
        import uol_btc
        import uol_rpc
        original = uol_rpc.call_with_fallback
        uol_rpc.call_with_fallback = lambda *a, **k: {"result": {"chain": "main"}}
        try:
            with self.assertRaises(ValueError) as ctx:
                uol_btc.build(MNEMONIC, "btc-regtest", {"to": "bc1qxyz", "amount": 1000}, ["http://127.0.0.1:18443"])
            self.assertIn("mainnet", str(ctx.exception))
        finally:
            uol_rpc.call_with_fallback = original


def find_bitcoind():
    candidate = "/tmp/bitcoin-27.1/bin/bitcoind"
    return candidate if os.path.exists(candidate) else shutil.which("bitcoind")


class CliError(subprocess.CalledProcessError):
    """A bitcoin-cli failure that shows bitcoin-cli's own error text."""

    def __str__(self):
        return "%s: %s" % (super().__str__(), (self.stderr or "").strip())


@unittest.skipUnless(find_bitcoind() and shutil.which("bitcoin-cli") or os.path.exists("/tmp/bitcoin-27.1/bin/bitcoin-cli"),
                     "bitcoind (Bitcoin Core) not installed")
class Regtest(unittest.TestCase):
    """A transaction that bitcoind accepts and mines is the only proof that counts."""

    @classmethod
    def setUpClass(cls):
        cls.datadir = "/tmp/uol-btcdata"
        shutil.rmtree(cls.datadir, ignore_errors=True)
        os.makedirs(cls.datadir, exist_ok=True)
        cls.bitcoind = find_bitcoind()
        cls.cli = os.path.join(os.path.dirname(cls.bitcoind), "bitcoin-cli")
        cls.proc = subprocess.Popen(
            [cls.bitcoind, "-regtest", "-datadir=" + cls.datadir, "-rpcuser=u", "-rpcpassword=p",
             "-rpcport=18444", "-fallbackfee=0.0002", "-txindex", "-listen=0"],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        cls.urls = ["http://127.0.0.1:18444"]
        os.environ["UOL_RPC_AUTH"] = '{"http://127.0.0.1:18444":"u:p"}'
        for _ in range(100):
            try:
                with socket.create_connection(("127.0.0.1", 18444), timeout=0.2):
                    break
            except OSError:
                time.sleep(0.1)
        # an open port is not a ready node: bitcoind answers -28 (warming up)
        # while it loads, and bitcoin-cli exits 28
        for _ in range(300):
            try:
                cls.rpc("getblockchaininfo")
                break
            except subprocess.CalledProcessError as exc:
                if exc.returncode != 28:
                    raise
                time.sleep(0.1)
        cls.rpc("createwallet", "test")
        cls.miner = cls.cli_call("-rpcwallet=test", "getnewaddress", "", "bech32")
        cls.cli_call("-rpcwallet=test", "generatetoaddress", "101", cls.miner)

    @classmethod
    def rpc(cls, *args):
        return cls.cli_call(*args)

    @classmethod
    def cli_call(cls, *args):
        out = subprocess.run([cls.cli, "-regtest", "-datadir=" + cls.datadir, "-rpcuser=u", "-rpcpassword=p",
                              "-rpcport=18444", *args], capture_output=True, text=True)
        if out.returncode != 0:
            raise CliError(out.returncode, out.args, out.stdout, out.stderr)
        return out.stdout.strip()

    @classmethod
    def tearDownClass(cls):
        cls.proc.terminate()
        cls.proc.wait(timeout=10)

    def test_transaction_is_accepted_and_mined(self):
        import uol_btc
        import uol_crypto
        our = uol_crypto.derive_account(MNEMONIC, "btc-regtest")["address"]
        self.cli_call("-rpcwallet=test", "sendtoaddress", our, "1.0")
        self.cli_call("-rpcwallet=test", "generatetoaddress", "1", self.miner)

        signed = uol_btc.build(MNEMONIC, "btc-regtest",
                               {"to": self.miner, "amount": 100000, "fee": 2000}, self.urls)
        result = uol_btc.send_raw(self.urls, signed["raw_tx"], "btc-regtest")
        self.assertEqual(result["tx_hash"].lower(), signed["hash"].lower(),
                         "the locally computed txid must match the node's")
        self.cli_call("-rpcwallet=test", "generatetoaddress", "1", self.miner)
        raw = json.loads(self.cli_call("-rpcwallet=test", "getrawtransaction", result["tx_hash"], "true"))
        self.assertEqual(raw["confirmations"], 1)
        self.assertEqual(raw["vout"][0]["value"], 0.001)

    def test_key_rotation_sweeps_every_output_and_bitcoind_checks_the_signature(self):
        import base64
        import uol_btc
        import uol_crypto
        import uol_rotate
        old_path, new_path = "m/84'/1'/0'/0/21", "m/84'/1'/0'/0/22"
        old = uol_crypto.derive_account(MNEMONIC, "btc-regtest", old_path)["address"]
        for amount in ("0.2", "0.3"):
            self.cli_call("-rpcwallet=test", "sendtoaddress", old, amount)
        self.cli_call("-rpcwallet=test", "generatetoaddress", "1", self.miner)
        out = uol_rotate.rotate(MNEMONIC, MNEMONIC, "btc-regtest",
                                {"from_path": old_path, "to_path": new_path, "fee": 2000}, self.urls)
        self.assertTrue(out["tx"]["sweep"])
        self.assertEqual((out["tx"]["inputs"], out["tx"]["outputs"]), (2, 1))
        self.assertEqual(int(out["tx"]["value"]), 50_000_000 - 2000)
        uol_btc.send_raw(self.urls, out["tx"]["raw_tx"], "btc-regtest")
        self.cli_call("-rpcwallet=test", "generatetoaddress", "1", self.miner)
        scan = lambda a: json.loads(self.cli_call("scantxoutset", "start", json.dumps(["addr(%s)" % a])))
        self.assertEqual(scan(old)["unspents"], [])
        self.assertEqual(round(scan(out["to"])["total_amount"] * 10 ** 8), 50_000_000 - 2000)

        # BIP-137 differs between address kinds only by its header byte, so the
        # same signature with the legacy header is the legacy address's: bitcoind's
        # verifymessage reads that one, and signmessagewithprivkey makes the same
        # bytes (RFC 6979 on both sides)
        proof = out["proof"]
        self.assertTrue(uol_rotate.verify(proof)["valid"])
        sig = base64.b64decode(proof["old_signature"])
        legacy = base64.b64encode(bytes([sig[0] - 8]) + sig[1:]).decode()
        priv, _ = uol_crypto.bip32_derive(uol_crypto.mnemonic_to_seed(MNEMONIC), old_path)
        pub = uol_crypto._ref_pubkey_compressed(priv)
        payload = b"\x6f" + uol_crypto.hash160(pub)
        p2pkh = uol_crypto.b58encode(payload + uol_crypto._dsha(payload)[:4])
        self.assertEqual(self.cli_call("verifymessage", p2pkh, legacy, proof["statement"]), "true")
        wif = b"\xef" + priv + b"\x01"
        wif = uol_crypto.b58encode(wif + uol_crypto._dsha(wif)[:4])
        self.assertEqual(self.cli_call("signmessagewithprivkey", wif, proof["statement"]), legacy)

    def test_a_message_signature_is_what_bitcoind_signs_and_checks(self):
        # a P2WPKH account's BIP-137 signature, with the legacy header, is the
        # legacy address's: bitcoind's verifymessage checks it, and
        # signmessagewithprivkey makes the same bytes
        import base64
        import uol_crypto
        import uol_message
        path = "m/84'/1'/0'/0/3"
        text = "I agree to meet at noon"
        out = uol_message.sign(MNEMONIC, "btc-regtest", text.encode().hex(), path)
        self.assertEqual(out["scheme"], "bip137")
        sig = base64.b64decode(out["signature"])
        self.assertTrue(39 <= sig[0] <= 42, "a P2WPKH header")
        legacy = base64.b64encode(bytes([sig[0] - 8]) + sig[1:]).decode()
        priv, _ = uol_crypto.bip32_derive(uol_crypto.mnemonic_to_seed(MNEMONIC), path)
        pub = uol_crypto._ref_pubkey_compressed(priv)
        payload = b"\x6f" + uol_crypto.hash160(pub)
        p2pkh = uol_crypto.b58encode(payload + uol_crypto._dsha(payload)[:4])
        self.assertEqual(self.cli_call("verifymessage", p2pkh, legacy, text), "true")
        self.assertEqual(self.cli_call("verifymessage", p2pkh, legacy, text + "!"), "false")
        wif = b"\xef" + priv + b"\x01"
        wif = uol_crypto.b58encode(wif + uol_crypto._dsha(wif)[:4])
        self.assertEqual(self.cli_call("signmessagewithprivkey", wif, text), legacy)

    def test_a_block_stream_follows_bitcoind_and_marks_a_replaced_block(self):
        import tempfile
        import uol_stream
        target = {"chain": "btc-regtest", "urls": self.urls, "network": "regtest"}
        first = uol_stream.next_items([target], [None], {"kind": "blocks"}, 0, 10)
        self.assertEqual(first["items"], [])
        start = first["cursors"][0]["next"]
        mined = json.loads(self.cli_call("-rpcwallet=test", "generatetoaddress", "3", self.miner))
        got = uol_stream.next_items([target], first["cursors"], {"kind": "blocks"}, 5, 10)
        self.assertEqual([(b["height"], b["hash"], b["reorg"]) for b in got["items"]],
                         [(start + i, h, False) for i, h in enumerate(mined)])
        # the last block is replaced by another branch: the stream's next block
        # sits on a parent it did not give, and says so
        self.cli_call("invalidateblock", mined[-1])
        fresh = self.cli_call("-rpcwallet=test", "getnewaddress", "", "bech32")
        self.cli_call("-rpcwallet=test", "generatetoaddress", "2", fresh)
        after = uol_stream.next_items([target], got["cursors"], {"kind": "blocks"}, 5, 10)
        self.assertEqual([(b["height"], b["reorg"]) for b in after["items"]], [(start + 3, True)])
        # the same stream in the language, through the interpreter and the sidecar
        binary = next((os.path.join(ROOT, "target", p, "uol") for p in ("release", "debug")
                       if os.path.exists(os.path.join(ROOT, "target", p, "uol"))), None)
        if binary is None:
            return
        src = ('mode read\nnode btc = rpc("http://127.0.0.1:18444") chain "btc-regtest" network "regtest"\n'
               'for b in stream(btc, "blocks", {"from": %d, "count": 3, "seconds": 10}) do\n'
               '  print(str(b["height"]) + " " + b["hash"])\nend\n' % start)
        with tempfile.NamedTemporaryFile("w", suffix=".uol", delete=False) as fh:
            fh.write(src)
        try:
            out = subprocess.run([binary, "run", fh.name, "--read-only"], capture_output=True, text=True,
                                 cwd=ROOT, timeout=60)
        finally:
            os.unlink(fh.name)
        self.assertEqual(out.returncode, 0, out.stderr)
        want = ["%d %s" % (start + i, self.cli_call("getblockhash", str(start + i))) for i in range(3)]
        self.assertEqual(out.stdout.strip().splitlines(), want)

    def test_psbt_built_online_signed_offline_is_accepted(self):
        # the air-gapped workflow: the online side has no key, the offline side
        # asks no node, and bitcoind reads, finalises and accepts the result
        import uol_crypto
        import uol_psbt
        import uol_rpc
        our = uol_crypto.derive_account(MNEMONIC, "btc-regtest")["address"]
        self.cli_call("-rpcwallet=test", "sendtoaddress", our, "0.7")
        self.cli_call("-rpcwallet=test", "generatetoaddress", "1", self.miner)
        made = uol_psbt.create("btc-regtest", our, {"to": self.miner, "amount": 70000, "fee": 2000}, self.urls)
        self.assertTrue(made["amounts_proven"], "with -txindex the previous transaction is included")
        decoded = json.loads(self.cli_call("decodepsbt", made["psbt"]))
        self.assertEqual(decoded["fee"], 0.00002)
        analysis = json.loads(self.cli_call("analyzepsbt", made["psbt"]))
        # bitcoind sees every input's UTXO and nothing final; it asks for an
        # "updater" because the PSBT carries no BIP-32 paths (deviations 46)
        self.assertNotIn("error", analysis)
        self.assertTrue(all(i["has_utxo"] and not i["is_final"] for i in analysis["inputs"]), analysis)

        original = uol_rpc.call_with_fallback
        uol_rpc.call_with_fallback = lambda *a, **k: (_ for _ in ()).throw(AssertionError("offline"))
        try:
            signed = uol_psbt.sign(MNEMONIC, "btc-regtest", made["psbt"])
        finally:
            uol_rpc.call_with_fallback = original
        self.assertTrue(signed["complete"])
        final = json.loads(self.cli_call("finalizepsbt", signed["psbt"]))
        self.assertTrue(final["complete"])
        self.assertEqual(final["hex"], signed["raw_tx"])
        accepted = json.loads(self.cli_call("testmempoolaccept", json.dumps([signed["raw_tx"]])))
        self.assertTrue(accepted[0]["allowed"], accepted)

    def test_uol_signs_a_psbt_that_bitcoind_built(self):
        import uol_crypto
        import uol_psbt
        our = uol_crypto.derive_account(MNEMONIC, "btc-regtest")["address"]
        txid = self.cli_call("-rpcwallet=test", "sendtoaddress", our, "0.3")
        self.cli_call("-rpcwallet=test", "generatetoaddress", "1", self.miner)
        tx = json.loads(self.cli_call("getrawtransaction", txid, "true"))
        vout = next(o["n"] for o in tx["vout"] if o["scriptPubKey"].get("address") == our)
        psbt = self.cli_call("createpsbt", json.dumps([{"txid": txid, "vout": vout}]),
                             json.dumps([{self.miner: 0.2999}]))
        psbt = self.cli_call("utxoupdatepsbt", psbt, json.dumps(["addr(%s)" % our]))
        signed = uol_psbt.sign(MNEMONIC, "btc-regtest", psbt)
        self.assertTrue(signed["complete"])
        final = json.loads(self.cli_call("finalizepsbt", signed["psbt"]))
        self.assertTrue(final["complete"])
        accepted = json.loads(self.cli_call("testmempoolaccept", json.dumps([final["hex"]])))
        self.assertTrue(accepted[0]["allowed"], accepted)

    def test_taproot_address_and_spend_are_bitcoinds(self):
        # BIP-86: bitcoind derives the same address from the internal key, and
        # accepts and mines a key-path spend signed by uol-signer
        import uol_btc
        import uol_crypto
        acct = uol_crypto.derive_account(MNEMONIC, "btc-regtest", "m/86'/1'/0'/0/0")
        desc = json.loads(self.cli_call("getdescriptorinfo", "tr(%s)" % acct["internal_key"]))["descriptor"]
        self.assertEqual(json.loads(self.cli_call("deriveaddresses", desc)), [acct["address"]])
        self.cli_call("-rpcwallet=test", "sendtoaddress", acct["address"], "0.4")
        self.cli_call("-rpcwallet=test", "generatetoaddress", "1", self.miner)
        signed = uol_btc.build(MNEMONIC, "btc-regtest",
                               {"to": self.miner, "amount": 40000, "fee": 1500, "path": "m/86'/1'/0'/0/0"}, self.urls)
        self.assertEqual(signed["type"], "p2tr")
        result = uol_btc.send_raw(self.urls, signed["raw_tx"], "btc-regtest")
        self.assertEqual(result["tx_hash"].lower(), signed["hash"].lower())
        self.cli_call("-rpcwallet=test", "generatetoaddress", "1", self.miner)
        raw = json.loads(self.cli_call("getrawtransaction", result["tx_hash"], "true"))
        self.assertEqual(raw["confirmations"], 1)

    def test_taproot_psbt_is_finalised_and_accepted_by_bitcoind(self):
        import uol_crypto
        import uol_psbt
        path = "m/86'/1'/0'/0/1"
        our = uol_crypto.derive_account(MNEMONIC, "btc-regtest", path)["address"]
        self.cli_call("-rpcwallet=test", "sendtoaddress", our, "0.25")
        self.cli_call("-rpcwallet=test", "generatetoaddress", "1", self.miner)
        made = uol_psbt.create("btc-regtest", our, {"to": self.miner, "amount": 30000, "fee": 1500}, self.urls)
        signed = uol_psbt.sign(MNEMONIC, "btc-regtest", made["psbt"], {"path": path})
        self.assertTrue(signed["complete"])
        final = json.loads(self.cli_call("finalizepsbt", signed["psbt"]))
        self.assertTrue(final["complete"])
        self.assertEqual(final["hex"], signed["raw_tx"])
        accepted = json.loads(self.cli_call("testmempoolaccept", json.dumps([signed["raw_tx"]])))
        self.assertTrue(accepted[0]["allowed"], accepted)

    def test_musig2_shared_address_and_spend_are_bitcoinds(self):
        # MuSig2 (BIP-327): bitcoind derives the same address from the aggregate
        # key with tr(), and accepts and mines a spend that both signers made
        import uol_btc
        import uol_crypto
        import uol_musig
        other = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
        pks = [uol_crypto.derive_account(m, "btc-regtest", None)["public_key"] for m in (MNEMONIC, other)]
        shared = uol_musig.shared_key("btc-regtest", pks)
        desc = json.loads(self.cli_call("getdescriptorinfo", "tr(%s)" % shared["aggregate_key"]))["descriptor"]
        self.assertEqual(json.loads(self.cli_call("deriveaddresses", desc)), [shared["address"]])
        self.cli_call("-rpcwallet=test", "sendtoaddress", shared["address"], "0.3")
        self.cli_call("-rpcwallet=test", "generatetoaddress", "1", self.miner)
        signed = uol_btc.build([other, MNEMONIC], "btc-regtest", {"to": self.miner, "amount": 25000, "fee": 1500},
                               self.urls)
        self.assertEqual((signed["type"], signed["from"], signed["signers"]), ("p2tr", shared["address"], 2))
        result = uol_btc.send_raw(self.urls, signed["raw_tx"], "btc-regtest")
        self.assertEqual(result["tx_hash"].lower(), signed["hash"].lower())
        self.cli_call("-rpcwallet=test", "generatetoaddress", "1", self.miner)
        raw = json.loads(self.cli_call("getrawtransaction", result["tx_hash"], "true"))
        self.assertEqual(raw["confirmations"], 1)
        # one key alone cannot spend the shared address: its own address is another one
        alone = uol_crypto.derive_account(MNEMONIC, "btc-regtest", None)["address"]
        self.assertNotEqual(alone, shared["address"])

    def test_musig2_across_machines_in_a_psbt_is_accepted_by_bitcoind(self):
        # BIP-373: a PSBT built online with no key, then two rounds on two
        # "machines" (two state directories), and the result mined by bitcoind
        import tempfile
        import uol_crypto
        import uol_musig
        import uol_psbt
        other = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
        keys = [uol_crypto.derive_account(m, "btc-regtest", None)["public_key"] for m in (MNEMONIC, other)]
        shared = uol_musig.shared_key("btc-regtest", keys)
        self.cli_call("-rpcwallet=test", "sendtoaddress", shared["address"], "0.2")
        self.cli_call("-rpcwallet=test", "generatetoaddress", "1", self.miner)
        made = uol_psbt.create("btc-regtest", shared["address"],
                               {"to": self.miner, "amount": 40000, "fee": 1500, "musig": keys}, self.urls)
        # bitcoind reads the PSBT; a version that knows BIP-373 names the field,
        # an older one keeps it under "unknown" with its key type, 0x1a
        decoded = json.dumps(json.loads(self.cli_call("decodepsbt", made["psbt"])))
        self.assertTrue("musig2_participant_pubkeys" in decoded or '"1a' in decoded, decoded[:500])
        states = [tempfile.mkdtemp(), tempfile.mkdtemp()]
        text = made["psbt"]
        for round_ in ("nonce", "sign"):
            for phrase, state in ((MNEMONIC, states[0]), (other, states[1])):
                os.environ["UOL_STATE_DIR"] = state
                try:
                    out = uol_psbt.sign(phrase, "btc-regtest", text, {"musig": round_})
                finally:
                    os.environ.pop("UOL_STATE_DIR", None)
                text = out["psbt"]
        self.assertTrue(out["complete"])
        accepted = json.loads(self.cli_call("testmempoolaccept", json.dumps([out["raw_tx"]])))
        self.assertTrue(accepted[0]["allowed"], accepted)
        txid = self.cli_call("sendrawtransaction", out["raw_tx"])
        self.cli_call("-rpcwallet=test", "generatetoaddress", "1", self.miner)
        self.assertEqual(json.loads(self.cli_call("getrawtransaction", txid, "true"))["confirmations"], 1)

    def test_frost_two_of_three_spend_is_accepted_and_mined_by_bitcoind(self):
        # FROST (RFC 9591, BIP-340 variant): a dealer makes a 2-of-3 key;
        # bitcoind derives the same address from the internal key with tr();
        # signers 1 and 3, each with only their share and their own state
        # directory, spend it through a PSBT, and bitcoind mines the result
        import shutil
        import tempfile
        import uol_frost
        import uol_frost_psbt
        import uol_psbt
        work = tempfile.mkdtemp()
        try:
            dealt = uol_frost.deal("btc-regtest", 2, 3, os.path.join(work, "keys"))
            with open(dealt["group"]) as fh:
                group = json.load(fh)
            desc = json.loads(self.cli_call("getdescriptorinfo", "tr(%s)" % group["internal_key"]))["descriptor"]
            self.assertEqual(json.loads(self.cli_call("deriveaddresses", desc)), [group["address"]])
            self.cli_call("-rpcwallet=test", "sendtoaddress", group["address"], "0.2")
            self.cli_call("-rpcwallet=test", "generatetoaddress", "1", self.miner)
            made = uol_psbt.create("btc-regtest", group["address"],
                                   {"to": self.miner, "amount": 40000, "fee": 1500, "frost": group["group_key"]},
                                   self.urls)
            decoded = json.loads(self.cli_call("decodepsbt", made["psbt"]))
            self.assertEqual(decoded["inputs"][0].get("taproot_internal_key"), group["internal_key"])
            text = made["psbt"]
            for round_ in ("nonce", "sign"):
                for i in (1, 3):
                    os.environ["UOL_STATE_DIR"] = os.path.join(work, "state-%d" % i)
                    try:
                        fn = uol_frost_psbt.nonce_round if round_ == "nonce" else uol_frost_psbt.sign_round
                        out = fn(dealt["shares"][i - 1], "btc-regtest", text)
                    finally:
                        os.environ.pop("UOL_STATE_DIR", None)
                    text = out["psbt"]
            self.assertTrue(out["complete"])
            accepted = json.loads(self.cli_call("testmempoolaccept", json.dumps([out["raw_tx"]])))
            self.assertTrue(accepted[0]["allowed"], accepted)
            txid = self.cli_call("sendrawtransaction", out["raw_tx"])
            self.cli_call("-rpcwallet=test", "generatetoaddress", "1", self.miner)
            self.assertEqual(json.loads(self.cli_call("getrawtransaction", txid, "true"))["confirmations"], 1)
        finally:
            shutil.rmtree(work, ignore_errors=True)

    def test_frost_key_with_no_dealer_spends_two_of_three_on_bitcoind(self):
        # the distributed key generation: three participants, no machine ever
        # holds the key; participants 2 and 3 then spend from its address
        import shutil
        import tempfile
        import uol_frost_dkg
        import uol_frost_psbt
        import uol_psbt
        work = tempfile.mkdtemp()
        try:
            dirs = {i: os.path.join(work, "p%d" % i) for i in (1, 2, 3)}
            r1 = {i: uol_frost_dkg.begin("btc-regtest", 2, 3, i, d)["round1"] for i, d in dirs.items()}
            for i, d in dirs.items():
                uol_frost_dkg.round2(d, [r1[j] for j in dirs if j != i])
            out = {i: uol_frost_dkg.finish(d, [os.path.join(dirs[j], "round2-%d-to-%d.json" % (j, i))
                                               for j in dirs if j != i]) for i, d in dirs.items()}
            with open(out[1]["group"]) as fh:
                group = json.load(fh)
            desc = json.loads(self.cli_call("getdescriptorinfo", "tr(%s)" % group["internal_key"]))["descriptor"]
            self.assertEqual(json.loads(self.cli_call("deriveaddresses", desc)), [group["address"]])
            self.cli_call("-rpcwallet=test", "sendtoaddress", group["address"], "0.15")
            self.cli_call("-rpcwallet=test", "generatetoaddress", "1", self.miner)
            made = uol_psbt.create("btc-regtest", group["address"],
                                   {"to": self.miner, "amount": 30000, "fee": 1500, "frost": group["group_key"]},
                                   self.urls)
            text = made["psbt"]
            for round_ in ("nonce", "sign"):
                for i in (2, 3):
                    os.environ["UOL_STATE_DIR"] = os.path.join(work, "state-%d" % i)
                    try:
                        fn = uol_frost_psbt.nonce_round if round_ == "nonce" else uol_frost_psbt.sign_round
                        result = fn(out[i]["share"], "btc-regtest", text)
                    finally:
                        os.environ.pop("UOL_STATE_DIR", None)
                    text = result["psbt"]
            self.assertTrue(result["complete"])
            txid = self.cli_call("sendrawtransaction", result["raw_tx"])
            self.cli_call("-rpcwallet=test", "generatetoaddress", "1", self.miner)
            self.assertEqual(json.loads(self.cli_call("getrawtransaction", txid, "true"))["confirmations"], 1)
        finally:
            shutil.rmtree(work, ignore_errors=True)

    def test_musig2_rounds_in_parallel_combined_are_accepted_by_bitcoind(self):
        # BIP-174's combiner: each signer fills their own copy of the PSBT, the
        # copies are merged, and the combiner finalises the MuSig2 spend
        import tempfile
        import uol_crypto
        import uol_musig
        import uol_psbt
        other = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
        keys = [uol_crypto.derive_account(m, "btc-regtest", None)["public_key"] for m in (MNEMONIC, other)]
        shared = uol_musig.shared_key("btc-regtest", keys)
        self.cli_call("-rpcwallet=test", "sendtoaddress", shared["address"], "0.12")
        self.cli_call("-rpcwallet=test", "generatetoaddress", "1", self.miner)
        made = uol_psbt.create("btc-regtest", shared["address"],
                               {"to": self.miner, "amount": 20000, "fee": 1500, "musig": keys}, self.urls)
        states = {MNEMONIC: tempfile.mkdtemp(), other: tempfile.mkdtemp()}
        text = made["psbt"]
        for round_ in ("nonce", "sign"):
            copies = []
            for phrase, state in states.items():
                os.environ["UOL_STATE_DIR"] = state
                try:
                    copies.append(uol_psbt.sign(phrase, "btc-regtest", text, {"musig": round_})["psbt"])
                finally:
                    os.environ.pop("UOL_STATE_DIR", None)
            # bitcoind's own combiner reads the copies the same way
            theirs = self.cli_call("combinepsbt", json.dumps(copies)).strip()
            ours = uol_psbt.combine(copies)
            if not ours["complete"]:
                # bitcoind leaves out the whole previous transaction (field 0x00)
                # of a Taproot input; every other field must be the same
                def fields(text):
                    return [sorted(e for e in m if e[0][:1] != b"\x00") for m in uol_psbt.decode(text)["inputs"]]
                self.assertEqual(fields(theirs), fields(ours["psbt"]))
            text = ours["psbt"]
        self.assertTrue(ours["complete"])
        txid = self.cli_call("sendrawtransaction", ours["raw_tx"])
        self.cli_call("-rpcwallet=test", "generatetoaddress", "1", self.miner)
        self.assertEqual(json.loads(self.cli_call("getrawtransaction", txid, "true"))["confirmations"], 1)

    def test_wait_tx_follows_a_transaction_from_mempool_to_six_confirmations(self):
        import uol_wait
        other = self.cli_call("-rpcwallet=test", "getnewaddress", "", "bech32")
        txid = self.cli_call("-rpcwallet=test", "sendtoaddress", other, "0.01")
        pending = uol_wait.wait("btc-regtest", self.urls, txid, 1, 0)
        self.assertEqual((pending["state"], pending["confirmed"]), ("pending", False))
        self.cli_call("-rpcwallet=test", "generatetoaddress", "6", self.miner)
        done = uol_wait.wait("btc-regtest", self.urls, txid, 6, 10)
        self.assertEqual((done["state"], done["confirmed"], done["confirmations"]), ("mined", True, 6), done)
        self.assertEqual(done["block"], json.loads(self.cli_call("getblockcount")) - 5)

    def test_zz_a_three_block_reorg_is_measured_and_a_dead_endpoint_is_named(self):
        # named zz so it runs last: invalidateblock rewrites the chain under
        # every other test in this class
        import tempfile
        import uol_chainstate
        self.cli_call("-rpcwallet=test", "generatetoaddress", "5", self.miner)
        # the reorg guardian, from the example, as a scheduled job would run it:
        # once before the reorg and once after, each a separate process
        binary = next((os.path.join(ROOT, "target", p, "uol") for p in ("release", "debug")
                       if os.path.exists(os.path.join(ROOT, "target", p, "uol"))), None)
        state = tempfile.mkdtemp()
        guardian = os.path.join(state, "guardian.uol")
        with open(os.path.join(ROOT, "examples", "reorg_guardian.uol"), encoding="utf-8") as fh:
            src = fh.read()
        with open(guardian, "w", encoding="utf-8") as fh:
            fh.write(src.replace("127.0.0.1:18443", "127.0.0.1:18444"))

        def guard():
            env = dict(os.environ, UOL_STATE_DIR=state)
            proc = subprocess.run([binary, "run", guardian], capture_output=True, text=True, cwd=ROOT,
                                  timeout=120, env=env)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            return proc.stdout

        if binary:
            self.assertIn("first run: tip", guard())
            self.assertIn("no reorg of 3 blocks or more", guard())
        before = uol_chainstate.tip("btc-regtest", self.urls)
        h = before["height"]
        self.cli_call("invalidateblock", before["hashes"][str(h - 2)])
        other = self.cli_call("-rpcwallet=test", "getnewaddress", "", "bech32")
        self.cli_call("-rpcwallet=test", "generatetoaddress", "4", other)
        if binary:
            self.assertIn("ALERT: reorg of 3 block(s) on btc-regtest", guard())
            self.assertIn("no reorg of 3 blocks or more", guard())
            agents = os.path.join(state, "agents")
            self.assertEqual(len(os.listdir(agents)), 1)
            self.assertEqual(os.stat(os.path.join(agents, os.listdir(agents)[0])).st_mode & 0o777, 0o600)
        out = uol_chainstate.reorg("btc-regtest", self.urls, before)
        self.assertEqual((out["reorged"], out["depth"], out["common_height"]), (True, 3, h - 3), out)
        self.assertEqual(out["height"], h + 1)
        self.assertEqual(out["new_tip"], self.cli_call("getbestblockhash"))
        same = uol_chainstate.reorg("btc-regtest", self.urls, uol_chainstate.tip("btc-regtest", self.urls))
        self.assertEqual((same["reorged"], same["depth"]), (False, 0))
        # a deep one, eleven blocks, still inside the twelve-block window
        before = uol_chainstate.tip("btc-regtest", self.urls)
        h = before["height"]
        self.cli_call("invalidateblock", before["hashes"][str(h - 10)])
        # to a new address, so no new block can be byte for byte one of the
        # blocks just invalidated (same parent, payee and second), which
        # bitcoind refuses as a block it already knows to be invalid
        fresh = self.cli_call("-rpcwallet=test", "getnewaddress", "", "bech32")
        self.cli_call("-rpcwallet=test", "generatetoaddress", "12", fresh)
        deep = uol_chainstate.reorg("btc-regtest", self.urls, before)
        self.assertEqual((deep["reorged"], deep["depth"], deep["beyond_window"]), (True, 11, False), deep)
        health = uol_chainstate.health("btc-regtest", self.urls + ["http://127.0.0.1:18499"])
        self.assertEqual([n["state"] for n in health["nodes"]], ["healthy", "unreachable"])

    def test_finality_detail_counts_confirmations(self):
        import uol_crypto
        import uol_rpc
        addr = uol_crypto.derive_account(MNEMONIC, "btc-regtest", "m/84'/1'/0'/0/9")["address"]
        self.cli_call("-rpcwallet=test", "sendtoaddress", addr, "0.01")
        self.cli_call("-rpcwallet=test", "generatetoaddress", "1", self.miner)
        out = uol_rpc.balance("btc-regtest", addr, self.urls)
        self.assertEqual((out["finality"], out["finality_detail"], out["confirmations"]),
                         ("unfinalized", "confirmed(1)", 1))
        self.cli_call("-rpcwallet=test", "generatetoaddress", "5", self.miner)
        out = uol_rpc.balance("btc-regtest", addr, self.urls)
        self.assertEqual((out["finality"], out["finality_detail"], out["confirmations"]), ("finalized", "finalized", 6))

    def test_spv_proves_a_mined_transaction(self):
        import uol_spv
        import uol_crypto
        addr = uol_crypto.derive_account(MNEMONIC, "btc-regtest", "m/84'/1'/0'/0/11")["address"]
        txid = self.cli_call("-rpcwallet=test", "sendtoaddress", addr, "0.02")
        self.cli_call("-rpcwallet=test", "generatetoaddress", "3", self.miner)
        out = uol_spv.inclusion("btc-regtest", self.urls, txid)
        self.assertTrue(out["included"])
        self.assertEqual(out["confirmations"], 3)
        self.assertEqual(out["confirmations"], json.loads(self.cli_call("-rpcwallet=test", "gettransaction", txid))["confirmations"])
        # a proof for another transaction does not prove this one
        other = self.cli_call("-rpcwallet=test", "sendtoaddress", addr, "0.01")
        self.cli_call("-rpcwallet=test", "generatetoaddress", "1", self.miner)
        raw = bytes.fromhex(self.cli_call("gettxoutproof", json.dumps([other])))
        with self.assertRaises(ValueError) as ctx:
            uol_spv.verify_merkle_block(raw, txid, "regtest")
        self.assertIn("UOL-SPV-004", str(ctx.exception))

    def test_spv_from_a_checkpoint_on_the_chain_with_the_most_work(self):
        import uol_spv
        import uol_crypto
        addr = uol_crypto.derive_account(MNEMONIC, "btc-regtest", "m/84'/1'/0'/0/13")["address"]
        start = int(self.cli_call("getblockcount"))
        cp = {"height": start, "hash": self.cli_call("getblockhash", str(start))}
        txid = self.cli_call("-rpcwallet=test", "sendtoaddress", addr, "0.02")
        self.cli_call("-rpcwallet=test", "generatetoaddress", "4", self.miner)
        # two endpoints of the one node (bitcoind serves its RPC on a wallet path
        # too), so the answer compares two chains
        second = self.urls[0] + "/wallet/test"
        with mock.patch.dict(os.environ, {"UOL_RPC_AUTH": json.dumps({self.urls[0]: "u:p", second: "u:p"})}):
            out = uol_spv.inclusion("btc-regtest", self.urls + [second], txid, checkpoint=cp)
        self.assertEqual((out["rules"], out["confirmations"], out["agree"]), ("regtest", 4, True), out["endpoints"])
        self.assertEqual(len(out["endpoints"]), 2)
        self.assertEqual(out["tip"], self.cli_call("getbestblockhash"))
        self.assertEqual(out["height"], start + 1)
        self.assertIn("difficulty_rules", out["verified"])
        # a checkpoint that is not on this node's chain proves nothing
        with self.assertRaises(ValueError) as ctx:
            uol_spv.inclusion("btc-regtest", self.urls, txid, checkpoint={"height": start, "hash": "11" * 32})
        self.assertIn("UOL-SPV-008", str(ctx.exception))
        # nor does one above the transaction's block
        tip = int(self.cli_call("getblockcount"))
        with self.assertRaises(ValueError) as ctx:
            uol_spv.inclusion("btc-regtest", self.urls, txid,
                              checkpoint={"height": tip, "hash": self.cli_call("getblockhash", str(tip))})
        self.assertIn("UOL-SPV-009", str(ctx.exception))

    def test_a_program_proves_inclusion_from_a_checkpoint(self):
        import tempfile
        import uol_crypto
        binary = next((os.path.join(ROOT, "target", p, "uol") for p in ("release", "debug")
                       if os.path.exists(os.path.join(ROOT, "target", p, "uol"))), None)
        if binary is None:
            self.skipTest("build first: cargo build")
        addr = uol_crypto.derive_account(MNEMONIC, "btc-regtest", "m/84'/1'/0'/0/14")["address"]
        start = int(self.cli_call("getblockcount"))
        cp_hash = self.cli_call("getblockhash", str(start))
        txid = self.cli_call("-rpcwallet=test", "sendtoaddress", addr, "0.01")
        self.cli_call("-rpcwallet=test", "generatetoaddress", "3", self.miner)
        src = ('mode read\n'
               'node btc = rpc("http://127.0.0.1:18444") chain "btc-regtest" network "regtest"\n'
               'let p = inclusion(btc, "%s", {"checkpoint": {"height": %d, "hash": "%s"}})\n'
               'print("proven " + p["confirmations"] + " under " + p["rules"] + " rules")\n'
               % (txid, start, cp_hash))
        with tempfile.NamedTemporaryFile("w", suffix=".uol", delete=False) as fh:
            fh.write(src)
        try:
            proc = subprocess.run([binary, "run", fh.name], capture_output=True, text=True, cwd=ROOT, timeout=120)
        finally:
            os.unlink(fh.name)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("proven 3 under regtest rules", proc.stdout)

    def test_the_spv_example_runs_on_regtest(self):
        import tempfile
        import uol_crypto
        binary = next((os.path.join(ROOT, "target", p, "uol") for p in ("release", "debug")
                       if os.path.exists(os.path.join(ROOT, "target", p, "uol"))), None)
        if binary is None:
            self.skipTest("build first: cargo build")
        addr = uol_crypto.derive_account(MNEMONIC, "btc-regtest", "m/84'/1'/0'/0/12")["address"]
        txid = self.cli_call("-rpcwallet=test", "sendtoaddress", addr, "0.03")
        self.cli_call("-rpcwallet=test", "generatetoaddress", "2", self.miner)
        with open(os.path.join(ROOT, "examples", "spv.uol"), encoding="utf-8") as fh:
            src = fh.read()
        # the example names a transaction to replace and the usual regtest port
        self.assertIn("0" * 64, src)
        src = src.replace("0" * 64, txid).replace("127.0.0.1:18443", "127.0.0.1:18444")
        with tempfile.NamedTemporaryFile("w", suffix=".uol", delete=False) as fh:
            fh.write(src)
        try:
            proc = subprocess.run([binary, "run", fh.name], capture_output=True, text=True, cwd=ROOT, timeout=120)
        finally:
            os.unlink(fh.name)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("confirmations proven: 2", proc.stdout)

    def test_tampered_signature_is_rejected_by_the_node(self):
        import uol_btc
        import uol_crypto
        our = uol_crypto.derive_account(MNEMONIC, "btc-regtest")["address"]
        self.cli_call("-rpcwallet=test", "sendtoaddress", our, "0.5")
        self.cli_call("-rpcwallet=test", "generatetoaddress", "1", self.miner)
        signed = uol_btc.build(MNEMONIC, "btc-regtest",
                               {"to": self.miner, "amount": 50000, "fee": 2000}, self.urls)
        raw = signed["raw_tx"][:-10] + ("0" * 10 if signed["raw_tx"][-10:] != "0" * 10 else "1" * 10)
        with self.assertRaises(Exception):
            uol_btc.send_raw(self.urls, raw, "btc-regtest")
