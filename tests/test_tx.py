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
import time
import unittest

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
                uol_tx.sign_evm_eip1559(MNEMONIC, "eth", {"to": TO, "value": 1}, ["http://127.0.0.1:8545"])
            self.assertIn("mainnet", str(ctx.exception))
        finally:
            uol_rpc.call_with_fallback = original

    def test_non_evm_chain_is_refused_not_faked(self):
        with self.assertRaises(ValueError) as ctx:
            uol_tx.build("btc", MNEMONIC, {"to": TO}, ["http://127.0.0.1:8545"])
        self.assertIn("not implemented", str(ctx.exception))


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
        signed = uol_tx.build("eth", MNEMONIC, {"to": TO, "value": 10 ** 15}, self.urls)
        self.assertEqual(signed["chain_id"], 31337)
        self.assertEqual(signed["from"], "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266")
        result = uol_tx.send_raw(self.urls, signed["raw_tx"], signed["chain_id"])
        self.assertTrue(result["mined"], "the node did not mine the transaction")
        self.assertEqual(result["status"], 1)
        self.assertEqual(result["tx_hash"].lower(), signed["hash"].lower())

    def test_bad_nonce_is_rejected_by_the_node_not_hidden(self):
        signed = uol_tx.build("eth", MNEMONIC, {"to": TO, "value": 1}, self.urls)
        tampered = signed["raw_tx"][:-4] + ("0000" if signed["raw_tx"][-4:] != "0000" else "1111")
        with self.assertRaises(Exception):
            uol_tx.send_raw(self.urls, tampered, 31337)


if __name__ == "__main__":
    unittest.main()
