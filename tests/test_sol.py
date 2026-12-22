"""Solana construction against a real validator.

solana-test-validator (Agave) is the only proof that counts here: the transfer is
built, signed locally, submitted, and the recipient's balance is read back. When
the binary is missing the test skips and says so.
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

import uol_crypto  # noqa: E402
import uol_rpc  # noqa: E402
import uol_sol  # noqa: E402

MNEMONIC = "test test test test test test test test test test test junk"
OTHER = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"


def find_validator():
    candidate = os.path.expanduser("~/.local/share/solana/install/active_release/bin/solana-test-validator")
    return candidate if os.path.exists(candidate) else shutil.which("solana-test-validator")


class Encoding(unittest.TestCase):
    def test_shortvec(self):
        self.assertEqual(uol_sol.shortvec(0).hex(), "00")
        self.assertEqual(uol_sol.shortvec(127).hex(), "7f")
        self.assertEqual(uol_sol.shortvec(128).hex(), "8001")
        self.assertEqual(uol_sol.shortvec(300).hex(), "ac02")

    def test_message_layout(self):
        payer = bytes(range(32))
        recipient = bytes(range(32, 64))
        blockhash = bytes(range(32))
        msg = uol_sol.compile_transfer(payer, recipient, 1000, blockhash)
        self.assertEqual(msg[0:3], bytes([1, 0, 1]), "header")
        self.assertEqual(msg[3], 3, "three account keys")
        self.assertEqual(msg[3 + 1: 3 + 33], payer)
        self.assertEqual(msg[3 + 33: 3 + 65], recipient)
        self.assertEqual(msg[-8:], (1000).to_bytes(8, "little"), "lamports end the instruction data")

    def test_mainnet_genesis_is_refused_before_any_socket(self):
        self.assertEqual(uol_sol.GENESIS["5eykt4UsFv8P8NJdTREpY1vzqKqZKvdpKuc147dw2N9d"], "mainnet")
        original = uol_rpc.call_with_fallback
        uol_rpc.call_with_fallback = lambda *a, **k: {"result": "5eykt4UsFv8P8NJdTREpY1vzqKqZKvdpKuc147dw2N9d"}
        try:
            with self.assertRaises(ValueError) as ctx:
                uol_sol.build(MNEMONIC, "sol-local", {"to": "HAgk14JpMQLgt6rVgv7cBQFJWFto5Dqxi472uT3DKpqk", "amount": 1},
                              ["http://127.0.0.1:8899"])
            self.assertIn("mainnet", str(ctx.exception))
        finally:
            uol_rpc.call_with_fallback = original


@unittest.skipUnless(find_validator(), "solana-test-validator not installed")
class Validator(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.ledger = "/tmp/uol-sol-ledger"
        shutil.rmtree(cls.ledger, ignore_errors=True)
        cls.proc = subprocess.Popen(
            [find_validator(), "--ledger", cls.ledger, "--reset", "--quiet"],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        cls.urls = ["http://127.0.0.1:8899"]
        for _ in range(120):
            try:
                with socket.create_connection(("127.0.0.1", 8899), timeout=0.2):
                    break
            except OSError:
                time.sleep(0.25)
        cls.payer = uol_crypto.derive_account(MNEMONIC, "sol-devnet")["address"]
        uol_rpc.rpc_call(cls.urls[0], "requestAirdrop", [cls.payer, 2_000_000_000])
        for _ in range(20):
            bal = uol_rpc.call_with_fallback("sol-local", cls.urls, "getBalance", [cls.payer, {"commitment": "confirmed"}])["result"]["value"]
            if bal:
                break
            time.sleep(0.5)

    @classmethod
    def tearDownClass(cls):
        cls.proc.terminate()
        cls.proc.wait(timeout=20)

    def test_transfer_is_accepted_and_the_recipient_is_credited(self):
        recipient = uol_crypto.derive_account(OTHER, "sol-devnet")["address"]
        before = uol_rpc.call_with_fallback("sol-local", self.urls, "getBalance", [recipient, {"commitment": "confirmed"}])["result"]["value"]
        signed = uol_sol.build(MNEMONIC, "sol-local", {"to": recipient, "amount": 1_000_000}, self.urls)
        result = uol_sol.send_raw(self.urls, signed["raw_tx"], "sol-local")
        self.assertTrue(result["mined"], "the validator did not confirm the transfer")
        after = uol_rpc.call_with_fallback("sol-local", self.urls, "getBalance", [recipient, {"commitment": "confirmed"}])["result"]["value"]
        self.assertEqual(after - before, 1_000_000)

    def balance(self, who):
        return uol_rpc.call_with_fallback("sol-local", self.urls, "getBalance",
                                          [who, {"commitment": "confirmed"}])["result"]["value"]

    def test_a_sol_sign_request_signed_offline_is_confirmed(self):
        # the air-gapped workflow on Solana: the request asks the validator, the
        # signer asks nothing, and the joined transaction is the validator's
        import uol_airgap
        recipient = uol_crypto.derive_account(OTHER, "sol-devnet")["address"]
        before = self.balance(recipient)
        req = uol_airgap.request("sol-local", self.payer, {"to": recipient, "amount": 1_500_000}, self.urls)
        original = uol_rpc.call_with_fallback
        uol_rpc.call_with_fallback = lambda *a, **k: (_ for _ in ()).throw(AssertionError("offline"))
        try:
            answer = uol_airgap.sign(MNEMONIC, "sol-local", req["request"])
        finally:
            uol_rpc.call_with_fallback = original
        tx = uol_airgap.attach(req["request"], answer["signature"])
        self.assertEqual(tx["raw_tx"], answer["raw_tx"])
        result = uol_sol.send_raw(self.urls, tx["raw_tx"], "sol-local")
        self.assertTrue(result["mined"], "the validator did not confirm the transfer")
        self.assertEqual(result["tx_hash"], tx["hash"])
        self.assertEqual(self.balance(recipient) - before, 1_500_000)

    def test_the_solana_examples_run_on_the_validator(self):
        binary = next((os.path.join(ROOT, "target", p, "uol") for p in ("release", "debug")
                       if os.path.exists(os.path.join(ROOT, "target", p, "uol"))), None)
        if binary is None:
            self.skipTest("build first: cargo build")
        for name, expect in (("send.sol.uol", "confirmed true"), ("airgap.sol.uol", "confirmed true")):
            out = subprocess.run([binary, "run", os.path.join(ROOT, "examples", name)], capture_output=True,
                                 text=True, cwd=ROOT, timeout=180)
            self.assertEqual(out.returncode, 0, "%s: %s" % (name, out.stderr))
            self.assertIn(expect, out.stdout, name)

    def test_a_transfer_is_proven_by_its_signatures_and_the_rest_is_labelled(self):
        import uol_solproof
        recipient = uol_crypto.derive_account(OTHER, "sol-devnet")["address"]
        signed = uol_sol.build(MNEMONIC, "sol-local", {"to": recipient, "amount": 1_250_000}, self.urls)
        result = uol_sol.send_raw(self.urls, signed["raw_tx"], "sol-local")
        self.assertTrue(result["mined"], "the validator did not confirm the transfer")
        sig = result["tx_hash"]
        proof = None
        for _ in range(120):  # finalized is about 32 slots behind, some 13 seconds here
            try:
                proof = uol_solproof.inclusion("sol-local", self.urls, sig)
                break
            except uol_solproof.SolProofError as exc:
                if "UOL-SPV-012" not in str(exc):
                    raise
                time.sleep(0.5)
        self.assertIsNotNone(proof, "the transfer never became finalized")
        self.assertEqual(proof["txid"], sig)
        self.assertEqual(proof["status"], "success")
        self.assertEqual(proof["fee_payer"], self.payer)
        self.assertEqual(proof["instructions"][0]["kind"], "transfer")
        self.assertEqual((proof["instructions"][0]["to"], proof["instructions"][0]["lamports"]), (recipient, 1_250_000))
        self.assertEqual(proof["verified"], ["signatures", "txid"])
        self.assertIn("status", proof["node_reported"])
        # the same proof through the language, from the example program
        binary = next((os.path.join(ROOT, "target", p, "uol") for p in ("release", "debug")
                       if os.path.exists(os.path.join(ROOT, "target", p, "uol"))), None)
        if binary is None:
            self.skipTest("build first: cargo build")
        with open(os.path.join(ROOT, "examples", "inclusion.sol.uol")) as f:
            program = f.read().replace("1" * 64, sig)
        path = os.path.join(self.ledger + "-programs", "inclusion.uol")
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w") as f:
            f.write(program)
        out = subprocess.run([binary, "run", path], capture_output=True, text=True, cwd=ROOT, timeout=120)
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertIn("transfer 1250000 lamports to " + recipient, out.stdout)
        self.assertIn("status success (the endpoints' word)", out.stdout)

    def test_unfunded_payer_is_refused_by_the_validator_not_hidden(self):
        """A payer with no lamports must not produce a reported success.

        Two things made this test wrong until 2026-12-20, and both were found by
        running it on a scheduled CI job rather than by reading it. It used the
        same mnemonic as the transfer test's recipient, so depending on test order
        the "unfunded" payer had lamports from an earlier test. And it required an
        exception specifically, when the claim being tested is that UOL does not
        report success for a transfer the validator refused: a validator may
        refuse at preflight or accept the transaction into a block and fail it
        there, and both are refusals.

        So: a mnemonic nothing else in this file uses, and the assertion is about
        what is reported, not about which layer did the refusing.
        """
        broke = "legal winner thank year wave sausage worth useful legal winner thank yellow"
        recipient = uol_crypto.derive_account(MNEMONIC, "sol-devnet")["address"]
        signed = uol_sol.build(broke, "sol-local", {"to": recipient, "amount": 1_000_000}, self.urls)
        try:
            result = uol_sol.send_raw(self.urls, signed["raw_tx"], "sol-local")
        except Exception as exc:  # noqa: BLE001 - any refusal is fine, silence is not
            self.assertIn("rejected", str(exc).lower(), "the refusal must name itself: %s" % exc)
        else:
            self.assertFalse(result["mined"], "UOL reported a mined transfer from an unfunded payer")


if __name__ == "__main__":
    unittest.main()
