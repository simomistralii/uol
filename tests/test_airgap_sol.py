"""Air-gapped Solana signing: sol-sign-request and sol-signature (Keystone's layout).

The validator runs the whole round in tests/test_sol.py.
"""

import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "sidecar"))

import uol_airgap  # noqa: E402
import uol_airgap_sol as ag  # noqa: E402
import uol_crypto  # noqa: E402
import uol_rpc  # noqa: E402
import uol_sol  # noqa: E402
import uol_ur  # noqa: E402

PHRASE = "test test test test test test test test test test test junk"
OTHER = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
URLS = ["http://127.0.0.1:8899"]


def code(fn, *args):
    try:
        fn(*args)
    except ValueError as exc:
        return str(exc).split(":")[0]
    return None


class Round(unittest.TestCase):
    def setUp(self):
        self.saved = uol_rpc.call_with_fallback
        self.genesis = "EtWTRABZaYq6iMfeYKouRu166VU2xqa1wcaWoxPkrZBG"
        self.payer = uol_crypto.derive_account(PHRASE, "sol-devnet")["address"]
        self.to = uol_crypto.derive_account(OTHER, "sol-devnet")["address"]

        def node(chain, urls, method, params, timeout=5.0, network=None, verify_identity=True):
            if method == "getGenesisHash":
                return {"result": self.genesis}
            if method == "getLatestBlockhash":
                return {"result": {"value": {"blockhash": uol_crypto.b58encode(bytes(range(32))),
                                             "lastValidBlockHeight": 99}}}
            raise KeyError(method)
        uol_rpc.call_with_fallback = node

    def tearDown(self):
        uol_rpc.call_with_fallback = self.saved

    def request(self, **tx):
        return uol_airgap.request("sol-devnet", self.payer, dict({"to": self.to, "amount": 5000}, **tx), URLS)

    def test_a_transfer_goes_round_and_comes_back_signed(self):
        req = self.request()
        self.assertTrue(req["request"].startswith("ur:sol-sign-request/"))
        self.assertEqual((req["from"], req["to"], req["value"], req["path"]), (self.payer, self.to, "5000",
                                                                               "m/44'/501'/0'/0'"))
        signed = uol_airgap.sign(PHRASE, "sol-devnet", req["request"])
        self.assertTrue(signed["signature"].startswith("ur:sol-signature/"))
        done = uol_airgap.attach(req["request"], signed["signature"])
        self.assertTrue(done["signature_checked"])
        self.assertEqual(done["raw_tx"], signed["raw_tx"])
        # the same transfer signed online gives the same message
        _t, m = uol_ur.decode(req["request"], ag.REQUEST)
        self.assertEqual(m[2], uol_sol.compile_transfer(uol_crypto.b58decode(self.payer), uol_crypto.b58decode(self.to),
                                                        5000, bytes(range(32))))
        self.assertEqual((m[4], m[5], m[6]), (uol_crypto.b58decode(self.payer), "uol", 1))

    def test_the_request_as_an_animated_qr_code(self):
        req = self.request(max_fragment=30)
        self.assertGreater(len(req["parts"]), 2)
        self.assertTrue(all(p.startswith("ur:sol-sign-request/") for p in req["parts"]))
        # in any order; frames missing are tested on fixed vectors in test_fountain,
        # since the request's random id decides which fragments each frame mixes
        signed = uol_airgap.sign(PHRASE, "sol-devnet", req["parts"][::-1])
        done = uol_airgap.attach(req["parts"][::-1], signed["signature"])
        self.assertEqual(done["raw_tx"], signed["raw_tx"])

    def test_the_request_layout_is_keystones(self):
        _t, m = uol_ur.decode(self.request(xfp="12345678")["request"], ag.REQUEST)
        self.assertEqual(sorted(m), [1, 2, 3, 4, 5, 6])
        self.assertEqual((m[1].tag, len(m[1].value), m[3].tag), (37, 16, 304))
        self.assertEqual(m[3].value, {1: [44, True, 501, True, 0, True, 0, True], 2: 0x12345678})

    def test_another_key_and_another_answer_are_refused(self):
        req = self.request()
        self.assertEqual(code(uol_airgap.sign, OTHER, "sol-devnet", req["request"]), "UOL-UR-005")
        signed = uol_airgap.sign(PHRASE, "sol-devnet", req["request"])
        other = self.request()
        self.assertEqual(code(uol_airgap.attach, other["request"], signed["signature"]), "UOL-UR-005")
        _t, sig = uol_ur.decode(signed["signature"], ag.SIGNATURE)
        bad = uol_ur.encode(ag.SIGNATURE, {1: sig[1], 2: bytes(64)})
        self.assertEqual(code(uol_airgap.attach, req["request"], bad), "UOL-UR-005")

    def test_only_a_plain_transfer_paid_by_the_named_address_is_signed(self):
        _t, m = uol_ur.decode(self.request()["request"], ag.REQUEST)
        for change in ({6: 2}, {4: bytes(32)}, {2: m[2][:-1]}, {2: bytes([2, 0, 1]) + m[2][3:]},
                       {2: m[2][:-12] + (3).to_bytes(4, "little") + m[2][-8:]}):
            body = {**m, **change}
            self.assertEqual(code(uol_airgap.sign, PHRASE, "sol-devnet", uol_ur.encode(ag.REQUEST, body)),
                             "UOL-UR-004", change)

    def test_mainnet_and_bad_amounts_are_refused_before_anything_is_signed(self):
        self.assertEqual(code(self.request, ), None)
        self.assertEqual(code(lambda: self.request(amount=0)), "UOL-UR-004")
        self.assertEqual(code(lambda: self.request(amount="all")), "UOL-UR-004")
        self.genesis = "5eykt4UsFv8P8NJdTREpY1vzqKqZKvdpKuc147dw2N9d"
        self.assertEqual(code(self.request), "UOL-UR-004")


if __name__ == "__main__":
    unittest.main()
