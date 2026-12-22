"""A Solana transaction's signatures and signed content, checked rather than reported.

Transactions are built here by UOL's own Solana builder (legacy) and by hand
(version 0, two signers, a lookup table), signed with known keys, and served by a
fake endpoint. Each change a node could make (a byte of the message, a
signature, the transaction swapped for another, two endpoints that disagree) is
refused. A real validator's transaction is in test_sol.
"""

from __future__ import annotations

import base64
import os
import sys
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "sidecar"))

import uol_crypto  # noqa: E402
import uol_sol  # noqa: E402
import uol_solproof as sp  # noqa: E402

PAYER = bytes(range(1, 33))
SECOND = bytes(range(33, 65))
BLOCKHASH = bytes(range(100, 132))


def pub(seed):
    return uol_crypto.ed25519_pubkey(seed)


def transfer(lamports=1_000_000):
    recipient = pub(bytes(32))
    message = uol_sol.compile_transfer(pub(PAYER), recipient, lamports, BLOCKHASH)
    raw = uol_sol.wire_transaction(uol_crypto.ed25519_sign(PAYER, message), message)
    return raw, recipient


def v0_two_signers():
    """A version-0 message with two signers, one program and a lookup table."""
    program = bytes([7]) * 32
    keys = [pub(PAYER), pub(SECOND), program]
    message = (bytes([0x80, 2, 1, 1]) + uol_sol.shortvec(3) + b"".join(keys) + BLOCKHASH
               + uol_sol.shortvec(1) + bytes([2]) + uol_sol.shortvec(3) + bytes([0, 1, 3])
               + uol_sol.shortvec(2) + b"hi"
               + uol_sol.shortvec(1) + bytes([9]) * 32 + uol_sol.shortvec(1) + bytes([4]) + uol_sol.shortvec(0))
    sigs = [uol_crypto.ed25519_sign(PAYER, message), uol_crypto.ed25519_sign(SECOND, message)]
    return uol_sol.shortvec(2) + b"".join(sigs) + message


def sig_of(raw):
    return uol_crypto.b58encode(raw[1:65])


def answer(raw, slot=77, err=None):
    return {"slot": slot, "blockTime": 1700000000, "meta": {"err": err, "fee": 5000},
            "transaction": [base64.b64encode(raw).decode(), "base64"], "version": "legacy"}


def serving(by_url):
    def ask(chain, url, signature, timeout, network):
        got = by_url[url]
        if isinstance(got, Exception):
            raise got
        return {"result": got, "source": url}
    return mock.patch.object(sp, "_ask", ask)


A, B, C = "http://127.0.0.1:8899", "http://127.0.0.1:8900", "http://127.0.0.1:8901"


class Parsing(unittest.TestCase):
    def test_a_legacy_transfer_is_read_back_as_signed(self):
        raw, recipient = transfer(1_234_567)
        out = sp.verify(raw, sig_of(raw))
        self.assertEqual(out["version"], "legacy")
        self.assertEqual(out["signers"], [uol_crypto.b58encode(pub(PAYER))])
        self.assertEqual(out["fee_payer"], uol_crypto.b58encode(pub(PAYER)))
        self.assertEqual(out["recent_blockhash"], uol_crypto.b58encode(BLOCKHASH))
        self.assertEqual(out["instructions"], [{
            "program": "11111111111111111111111111111111", "accounts": 2, "kind": "transfer",
            "from": uol_crypto.b58encode(pub(PAYER)), "to": uol_crypto.b58encode(recipient), "lamports": 1_234_567}])

    def test_a_version_0_message_with_two_signers_and_a_lookup_table(self):
        raw = v0_two_signers()
        out = sp.verify(raw, sig_of(raw))
        self.assertEqual(out["version"], 0)
        self.assertEqual(out["signers"], [uol_crypto.b58encode(pub(PAYER)), uol_crypto.b58encode(pub(SECOND))])
        self.assertEqual(out["writable_signers"], [uol_crypto.b58encode(pub(PAYER))])
        self.assertEqual(out["lookup_tables"], [uol_crypto.b58encode(bytes([9]) * 32)])
        self.assertEqual(out["instructions"][0]["kind"], "other")

    def test_every_byte_of_the_message_is_covered(self):
        raw, _ = transfer()
        for i in range(65, len(raw)):
            bad = bytearray(raw)
            bad[i] ^= 1
            with self.assertRaises(sp.SolProofError, msg="byte %d" % i) as ctx:
                sp.verify(bytes(bad), sig_of(raw))
            self.assertRegex(str(ctx.exception), "UOL-SPV-01[01]")

    def test_the_second_signature_is_checked_too(self):
        raw = bytearray(v0_two_signers())
        raw[1 + 64 + 10] ^= 1
        with self.assertRaises(sp.SolProofError) as ctx:
            sp.verify(bytes(raw))
        self.assertIn("UOL-SPV-011", str(ctx.exception))
        self.assertIn("signature 1", str(ctx.exception))

    def test_another_signers_transaction_is_not_the_one_asked_for(self):
        raw, _ = transfer(1)
        other, _ = transfer(2)
        with self.assertRaises(sp.SolProofError) as ctx:
            sp.verify(other, sig_of(raw))
        self.assertIn("UOL-SPV-011", str(ctx.exception))

    def test_malformed_transactions(self):
        raw, _ = transfer()
        cases = {
            "truncated": raw[:-1],
            "trailing bytes": raw + b"\x00",
            "no signature": uol_sol.shortvec(0) + raw[65:],
            "two signatures for one signer": uol_sol.shortvec(2) + raw[1:65] * 2 + raw[65:],
            "version 1": raw[:65] + b"\x81" + raw[65:],
            "long length": b"\x81\x00" + raw[1:],
        }
        for name, bad in cases.items():
            with self.assertRaises(sp.SolProofError, msg=name) as ctx:
                sp.parse(bad)
            self.assertIn("UOL-SPV-010", str(ctx.exception), name)


class Endpoints(unittest.TestCase):
    def test_one_endpoint(self):
        raw, _ = transfer()
        with serving({A: answer(raw)}):
            out = sp.inclusion("sol-local", [A], sig_of(raw))
        self.assertEqual((out["slot"], out["status"], out["fee"]), (77, "success", 5000))
        self.assertEqual(out["verified"], ["signatures", "txid"])
        self.assertIn("slot", out["node_reported"])
        self.assertIn("status", out["node_reported"])
        self.assertEqual(out["endpoints"], {"agreed": 1, "asked": 1, "silent": [], "unreachable": []})

    def test_a_failed_transaction_is_reported_failed(self):
        raw, _ = transfer()
        err = {"InstructionError": [0, {"Custom": 1}]}
        with serving({A: answer(raw, err=err)}):
            out = sp.inclusion("sol-local", [A], sig_of(raw))
        self.assertEqual(out["status"], "failed")
        self.assertEqual(out["error"], err)

    def test_endpoints_that_agree_and_one_that_is_silent_or_down(self):
        raw, _ = transfer()
        with serving({A: answer(raw), B: None, C: OSError("refused")}):
            out = sp.inclusion("sol-local", [A, B, C], sig_of(raw))
        self.assertEqual(out["endpoints"], {"agreed": 1, "asked": 3, "silent": [B], "unreachable": [C]})
        with serving({A: answer(raw), B: answer(raw)}):
            self.assertEqual(sp.inclusion("sol-local", [A, B], sig_of(raw))["endpoints"]["agreed"], 2)

    def test_endpoints_that_disagree_are_refused(self):
        raw, _ = transfer()
        for name, other in {"slot": answer(raw, slot=78), "outcome": answer(raw, err={"x": 1})}.items():
            with serving({A: answer(raw), B: other}), self.assertRaises(sp.SolProofError, msg=name) as ctx:
                sp.inclusion("sol-local", [A, B], sig_of(raw))
            self.assertIn("UOL-SPV-013", str(ctx.exception))
            self.assertIn(name, str(ctx.exception))

    def test_a_node_that_serves_a_forged_transaction(self):
        raw, _ = transfer()
        bad = bytearray(raw)
        bad[-1] ^= 1  # the lamports, changed after signing
        with serving({A: answer(bytes(bad))}), self.assertRaises(sp.SolProofError) as ctx:
            sp.inclusion("sol-local", [A], sig_of(raw))
        self.assertIn("UOL-SPV-011", str(ctx.exception))

    def test_unknown_and_malformed(self):
        raw, _ = transfer()
        with serving({A: None}), self.assertRaises(sp.SolProofError) as ctx:
            sp.inclusion("sol-local", [A], sig_of(raw))
        self.assertIn("UOL-SPV-012", str(ctx.exception))
        with serving({A: OSError("down")}), self.assertRaises(sp.SolProofError) as ctx:
            sp.inclusion("sol-local", [A], sig_of(raw))
        self.assertIn("down", str(ctx.exception))
        for bad in ("not-base58!", uol_crypto.b58encode(b"x" * 32)):
            with self.assertRaises(sp.SolProofError) as ctx:
                sp.inclusion("sol-local", [A], bad)
            self.assertIn("UOL-SPV-010", str(ctx.exception))
        with serving({A: {"slot": 1, "meta": {}, "transaction": ["x", "json"]}}), \
                self.assertRaises(sp.SolProofError) as ctx:
            sp.inclusion("sol-local", [A], sig_of(raw))
        self.assertIn("UOL-SPV-010", str(ctx.exception))


if __name__ == "__main__":
    unittest.main()
