"""PSBT (BIP-174): built online with no key, signed offline with no node.

The node is a fake that answers the reads `create` needs. The real-node proof
(tests/test_tx.py) has bitcoind decode, finalise and accept what UOL signs, and
has UOL sign a PSBT that bitcoind built.
"""

import base64
import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "sidecar"))

import uol_btc  # noqa: E402
import uol_crypto  # noqa: E402
import uol_psbt  # noqa: E402
import uol_rpc  # noqa: E402

M = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
OTHER = "test " * 11 + "junk"
CHAIN = "btc-regtest"
TO = "bcrt1q6rz28mcfaxtmd6v789l9rrlrusdprr9pz3cppk"


def code(fn, *args, **kwargs):
    try:
        fn(*args, **kwargs)
    except ValueError as exc:
        return str(exc).split(":", 1)[0]
    raise AssertionError("expected a refusal")


TAPROOT = "m/86'/1'/0'/0/0"


class Fixture:
    def __init__(self, sats=100_000_000, prev_available=True, path=None):
        acct = uol_crypto.derive_account(M, CHAIN, path)
        self.address = acct["address"]
        script = uol_btc.output_script(self.address, "regtest")
        prev = {"version": 2,
                "inputs": [{"txid_le": b"\x11" * 32, "vout": 0, "script_sig": b"\x51", "sequence": 0xFFFFFFFF}],
                "outputs": [{"value": 5000, "script": b"\x6a"}, {"value": sats, "script": script}],
                "locktime": 0}
        self.prev_raw = uol_psbt.serialize_tx(prev)
        self.txid = uol_btc._dsha(self.prev_raw)[::-1].hex()
        self.sats = sats
        self.prev_available = prev_available
        self.calls = []

    def call(self, chain, urls, method, params, **kwargs):
        self.calls.append(method)
        if method == "getblockchaininfo":
            return {"result": {"chain": "regtest"}}
        if method == "scantxoutset":
            return {"result": {"unspents": [{"txid": self.txid, "vout": 1, "amount": self.sats / 1e8,
                                             "height": 100}]}}
        if method == "getrawtransaction":
            if not self.prev_available:
                raise RuntimeError("No such mempool or blockchain transaction")
            return {"result": self.prev_raw.hex()}
        raise AssertionError("unexpected node call %s" % method)


def create(fx, tx=None):
    with mock.patch.object(uol_rpc, "call_with_fallback", fx.call):
        return uol_psbt.create(CHAIN, fx.address, tx or {"to": TO, "amount": 25_000_000, "fee": 2000},
                               ["http://127.0.0.1:18443"])


def no_node(*_a, **_k):
    raise AssertionError("signing a PSBT must not ask a node anything")


class CreateAndSign(unittest.TestCase):
    def test_create_needs_no_key_and_proves_amounts(self):
        fx = Fixture()
        out = create(fx)
        self.assertEqual(out["inputs"], 1)
        self.assertEqual(out["outputs"], 2)
        self.assertTrue(out["amounts_proven"])
        self.assertFalse(out["signed"])
        psbt = uol_psbt.decode(out["psbt"])
        self.assertEqual(uol_psbt.encode(psbt), out["psbt"])
        s = uol_psbt.summary(out["psbt"], CHAIN)
        self.assertEqual(s["outputs"][0], {"address": TO, "value": "25000000"})
        self.assertEqual(s["outputs"][1]["address"], fx.address)
        self.assertEqual(s["fee"], "2000")

    def test_offline_signature_is_the_same_transaction_as_a_direct_send(self):
        fx = Fixture()
        made = create(fx)
        with mock.patch.object(uol_rpc, "call_with_fallback", no_node):
            signed = uol_psbt.sign(M, CHAIN, made["psbt"])
        self.assertTrue(signed["complete"])
        self.assertEqual(signed["signed_inputs"], 1)
        with mock.patch.object(uol_rpc, "call_with_fallback", fx.call):
            direct = uol_btc.build(M, CHAIN, {"to": TO, "amount": 25_000_000, "fee": 2000},
                                   ["http://127.0.0.1:18443"])
        self.assertEqual(signed["raw_tx"], direct["raw_tx"])
        self.assertEqual(signed["hash"], direct["hash"])
        self.assertEqual(signed["outputs"][1]["change"], True)

    def test_unproven_amounts_are_reported(self):
        fx = Fixture(prev_available=False)
        made = create(fx)
        self.assertFalse(made["amounts_proven"])
        signed = uol_psbt.sign(M, CHAIN, made["psbt"])
        self.assertFalse(signed["amounts_proven"])
        self.assertTrue(signed["complete"])

    def test_a_lie_about_the_amount_is_refused(self):
        fx = Fixture()
        psbt = uol_psbt.decode(create(fx)["psbt"])
        entries = psbt["inputs"][0]
        script = uol_btc.output_script(fx.address, "regtest")
        psbt["inputs"][0] = [(k, uol_psbt._txout(1, script) if k == b"\x01" else v) for k, v in entries]
        self.assertEqual(code(uol_psbt.sign, M, CHAIN, uol_psbt.encode(psbt)), "UOL-PSBT-003")

    def test_another_key_has_nothing_to_sign(self):
        made = create(Fixture())
        self.assertEqual(code(uol_psbt.sign, OTHER, CHAIN, made["psbt"]), "UOL-PSBT-005")

    def test_only_sighash_all(self):
        psbt = uol_psbt.decode(create(Fixture())["psbt"])
        psbt["inputs"][0] = [(k, (2).to_bytes(4, "little") if k == b"\x03" else v) for k, v in psbt["inputs"][0]]
        self.assertEqual(code(uol_psbt.sign, M, CHAIN, uol_psbt.encode(psbt)), "UOL-PSBT-007")

    def test_fee_bounds_hold_when_signing(self):
        fx = Fixture()
        psbt = uol_psbt.decode(create(fx)["psbt"])
        # shrink the change output so the fee becomes absurd
        psbt["tx"]["outputs"][1]["value"] = 1000
        psbt["global"] = [(b"\x00", uol_psbt.serialize_tx(psbt["tx"]))]
        self.assertEqual(code(uol_psbt.sign, M, CHAIN, uol_psbt.encode(psbt)), "UOL-FEE-002")

    def test_mainnet_is_refused(self):
        made = create(Fixture())
        self.assertIn("mainnet", str(self._err(uol_psbt.sign, M, "btc-mainnet", made["psbt"])))

    def _err(self, fn, *args):
        try:
            fn(*args)
        except ValueError as exc:
            return exc
        raise AssertionError("expected a refusal")


class Taproot(unittest.TestCase):
    def test_taproot_psbt_is_signed_on_the_key_path(self):
        fx = Fixture(path=TAPROOT)
        self.assertTrue(fx.address.startswith("bcrt1p"))
        made = create(fx)
        psbt = uol_psbt.decode(made["psbt"])
        self.assertIsNone(uol_psbt._get(psbt["inputs"][0], uol_psbt.IN_SIGHASH_TYPE))
        with mock.patch.object(uol_rpc, "call_with_fallback", no_node):
            signed = uol_psbt.sign(M, CHAIN, made["psbt"], {"path": TAPROOT})
        self.assertTrue(signed["complete"])
        raw = uol_psbt.parse_tx(bytes.fromhex(signed["raw_tx"]))
        witness = raw["witnesses"][0]
        self.assertEqual(len(witness), 1)
        self.assertEqual(len(witness[0]), 64)
        # the final witness in the PSBT is the same one-item witness
        final = uol_psbt._get(uol_psbt.decode(signed["psbt"])["inputs"][0], uol_psbt.IN_FINAL_SCRIPTWITNESS)
        self.assertEqual(final, b"\x01\x40" + witness[0])
        out_key = bytes.fromhex(uol_crypto.derive_account(M, CHAIN, TAPROOT)["output_key"])
        script = uol_btc.output_script(fx.address, "regtest")
        digest = uol_btc.sighash_taproot(2, 0, raw["inputs"], [(fx.sats, script)], raw["outputs"], 0)
        self.assertTrue(uol_crypto.schnorr_verify(out_key, digest, witness[0]))
        # the direct send of the same payment is the same transaction (same txid)
        with mock.patch.object(uol_rpc, "call_with_fallback", fx.call):
            direct = uol_btc.build(M, CHAIN, {"to": TO, "amount": 25_000_000, "fee": 2000, "path": TAPROOT},
                                   ["http://127.0.0.1:18443"])
        self.assertEqual(direct["hash"], signed["hash"])
        self.assertEqual(direct["type"], "p2tr")

    def test_the_segwit_v0_key_has_nothing_to_sign_in_a_taproot_psbt(self):
        made = create(Fixture(path=TAPROOT))
        self.assertEqual(code(uol_psbt.sign, M, CHAIN, made["psbt"]), "UOL-PSBT-005")


class Container(unittest.TestCase):
    def test_garbage_is_refused(self):
        self.assertEqual(code(uol_psbt.decode, "not base64!"), "UOL-PSBT-001")
        self.assertEqual(code(uol_psbt.decode, base64.b64encode(b"hello").decode()), "UOL-PSBT-001")
        self.assertEqual(code(uol_psbt.decode, base64.b64encode(b"psbt\xff\x01").decode()), "UOL-PSBT-001")

    def test_a_duplicate_key_is_refused(self):
        made = create(Fixture())
        raw = base64.b64decode(made["psbt"])
        psbt = uol_psbt.decode(made["psbt"])
        glob = psbt["global"][0]
        doubled = uol_psbt.MAGIC + uol_psbt._write_map([glob, glob])
        rest = raw[len(uol_psbt.MAGIC) + len(uol_psbt._write_map([glob])):]
        self.assertEqual(code(uol_psbt.decode, base64.b64encode(doubled + rest).decode()), "UOL-PSBT-002")

    def test_unknown_keys_survive_a_signature(self):
        psbt = uol_psbt.decode(create(Fixture())["psbt"])
        psbt["global"].append((b"\xfc\x05hello", b"world"))
        signed = uol_psbt.decode(uol_psbt.sign(M, CHAIN, uol_psbt.encode(psbt))["psbt"])
        self.assertIn((b"\xfc\x05hello", b"world"), signed["global"])

    def test_every_truncation_is_a_refusal_not_a_crash(self):
        raw = base64.b64decode(create(Fixture())["psbt"])
        for n in range(len(raw)):
            text = base64.b64encode(raw[:n]).decode()
            try:
                uol_psbt.decode(text)
            except ValueError as exc:
                self.assertTrue(str(exc).startswith("UOL-PSBT-"), str(exc))


if __name__ == "__main__":
    unittest.main()
