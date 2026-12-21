"""Air-gapped EVM signing: Uniform Resources, the ERC-4527 request and
signature, and the three steps (request online, sign offline, attach online).

Bytewords and URs are held to Blockchain Commons' published examples
(tests/vectors/ur). The steps run here against a scripted node; anvil mines
the result in tests/test_tx.py.
"""

import json
import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "sidecar"))

import uol_airgap as ag  # noqa: E402
import uol_crypto  # noqa: E402
import uol_rpc  # noqa: E402
import uol_tx  # noqa: E402
import uol_ur as ur  # noqa: E402

VECTORS = json.load(open(os.path.join(ROOT, "tests", "vectors", "ur", "bcr.json")))
J = "test test test test test test test test test test test junk"
A = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
TO = "0x70997970C51812dc3A010C7d01b50e0d17dc79C8"
FROM = "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266"


def code(fn, *args, **kw):
    try:
        fn(*args, **kw)
    except ValueError as exc:
        return str(exc).split(":")[0]
    raise AssertionError("no refusal")


class Bytewords(unittest.TestCase):
    def test_the_published_word_list(self):
        self.assertEqual(VECTORS["words"], ur._WORD)
        self.assertEqual(len({w[0] + w[3] for w in ur._WORD}), 256, "first and last letters are unique")

    def test_the_published_examples(self):
        for v in VECTORS["bytewords"]:
            body = bytes.fromhex(v["body"])
            self.assertEqual(ur._crc(body).hex(), v["crc32"])
            self.assertEqual(ur.bytewords_minimal(body), v["minimal"])
            self.assertEqual(ur.from_bytewords_minimal(v["minimal"]), body)
            if "words" in v:
                self.assertEqual(ur.bytewords_words(body), v["words"])

    def test_a_changed_letter_is_caught(self):
        text = VECTORS["bytewords"][0]["minimal"]
        for i in range(0, len(text), 2):
            for repl in ("ab", "zo"):
                if text[i:i + 2] != repl:
                    bad = text[:i] + repl + text[i + 2:]
                    self.assertEqual(code(ur.from_bytewords_minimal, bad), "UOL-UR-001")
        self.assertEqual(code(ur.from_bytewords_minimal, "tantjzoe"), "UOL-UR-001")
        self.assertEqual(code(ur.from_bytewords_minimal, "xxtantjzoeadgdst"), "UOL-UR-001")


class Resources(unittest.TestCase):
    def test_the_published_urs_decode_and_encode_back(self):
        for text in VECTORS["ur"]:
            kind, value = ur.decode(text)
            self.assertEqual(kind, "seed")
            self.assertIsInstance(value[1], bytes)
            self.assertEqual(ur.encode(kind, value), text)
        self.assertEqual(ur.decode(VECTORS["ur"][0].upper())[0], "seed")

    def test_what_uol_does_not_read_is_refused(self):
        self.assertEqual(code(ur.decode, VECTORS["multipart"][0]), "UOL-UR-002")
        self.assertEqual(code(ur.decode, "seed/oyadgd"), "UOL-UR-001")
        self.assertEqual(code(ur.decode, "ur:Seed!/oyad"), "UOL-UR-001")
        self.assertEqual(code(ur.decode, VECTORS["ur"][0], "eth-signature"), "UOL-UR-001")
        self.assertEqual(code(ur.decode, "ur:seed/" + "ab" * 20000), "UOL-UR-001")

    def test_cbor_round_trips_and_its_refusals(self):
        values = [0, 23, 24, 255, 256, 2 ** 32, -1, -500, b"", b"\x00" * 30, "", "é", [], [1, [2, [3]]],
                  {1: b"x", 2: "y"}, True, False, None, ur.Tag(37, b"\x01" * 16), ur.Tag(304, {1: [44, True]})]
        for v in values:
            self.assertEqual(ur.cbor_decode(ur.cbor_encode(v)), v)
        self.assertEqual(ur.cbor_encode({2: 1, 1: 2}).hex(), "a201020201")   # keys sorted
        for bad in ("5f", "9f", "fa00000000", "a1", "8201", "a2010101" + "01", "0000", "61ff", "1c", "a1810000"):
            self.assertEqual(code(ur.cbor_decode, bytes.fromhex(bad)), "UOL-UR-003", bad)
        deep = bytes.fromhex("81" * 40 + "00")
        self.assertEqual(code(ur.cbor_decode, deep), "UOL-UR-003")


class Rlp(unittest.TestCase):
    def test_round_trips(self):
        for item in ([], [b"", b"\x01", b"\x80", b"x" * 60, [b"a", []]], b"x" * 300):
            self.assertEqual(uol_tx.rlp_decode(uol_tx.rlp_encode(item)), item)

    def test_non_canonical_is_refused(self):
        for bad in ("8100", "b80100", "c0ff", "f80100", "c2", "8201"):
            with self.assertRaises(ValueError, msg=bad):
                uol_tx.rlp_decode(bytes.fromhex(bad))


class Node:
    def __init__(self, nonce=5, chain_id=31337):
        self.answers = {"eth_chainId": hex(chain_id), "eth_getTransactionCount": hex(nonce),
                        "eth_estimateGas": "0x5208", "eth_getBlockByNumber": {"baseFeePerGas": hex(10 ** 9)},
                        "eth_call": "0x"}

    def __call__(self, chain, urls, method, params, timeout=5.0, network=None, verify_identity=True):
        return {"result": self.answers[method]}


def offline(*a, **k):
    raise AssertionError("the offline signer asked a node")


class Steps(unittest.TestCase):
    def setUp(self):
        self.original = uol_rpc.call_with_fallback
        uol_rpc.call_with_fallback = Node()

    def tearDown(self):
        uol_rpc.call_with_fallback = self.original

    def request(self, tx=None, frm=FROM):
        uol_rpc.call_with_fallback = Node()
        return ag.request("eth-devnet", frm, tx or {"to": TO, "value": 10 ** 15}, ["http://x"])

    def sign(self, text, phrase=J, opts=None):
        uol_rpc.call_with_fallback = offline
        return ag.sign(phrase, "eth-devnet", text, opts)

    def test_request_sign_attach_gives_the_transaction_uol_signs_directly(self):
        req = self.request()
        self.assertTrue(req["request"].startswith("ur:eth-sign-request/"))
        self.assertEqual((req["from"], req["to"], req["nonce"], req["chain_id"]), (FROM, TO, 5, 31337))
        self.assertFalse(req["signed_locally"])
        signed = self.sign(req["request"])
        self.assertTrue(signed["signature"].startswith("ur:eth-signature/"))
        uol_rpc.call_with_fallback = Node()
        direct = uol_tx.build("eth-devnet", J, {"to": TO, "value": 10 ** 15}, ["http://x"])
        self.assertEqual(signed["raw_tx"], direct["raw_tx"], "RFC 6979: the same transaction, the same bytes")
        joined = ag.attach(req["request"], signed["signature"])
        self.assertEqual((joined["raw_tx"], joined["hash"]), (signed["raw_tx"], signed["hash"]))
        self.assertTrue(joined["signature_checked"])

    def test_the_request_as_an_animated_qr_code(self):
        req = self.request({"to": TO, "value": 10 ** 15, "max_fragment": 40})
        parts = req["parts"]
        self.assertGreater(len(parts), 2)
        self.assertTrue(all(p.startswith("ur:eth-sign-request/") and p.count("/") == 2 for p in parts))
        self.assertEqual(ur.decode(parts), ur.decode(req["request"]), "the parts carry the request itself")
        # the signer reads the frames it caught, in any order (frames missing are
        # tested on fixed vectors in test_fountain: the request's random id decides
        # which fragments each frame mixes)
        caught = parts[::-1]
        signed = self.sign(caught)
        self.assertEqual(signed["raw_tx"], self.sign(req["request"])["raw_tx"])
        joined = ag.attach(caught, [signed["signature"]])
        self.assertEqual(joined["raw_tx"], signed["raw_tx"])
        # by default one fragment of 200 bytes carries a transfer: one UR, alone
        plain = self.request()
        self.assertEqual(plain["parts"], [plain["request"]])
        self.assertEqual(code(self.request, {"to": TO, "value": 1, "max_fragment": 5}), "UOL-UR-004")
        self.assertEqual(code(self.sign, parts[:1]), "UOL-UR-006")

    def test_the_request_is_erc_4527(self):
        req = self.request({"to": TO, "value": 7, "path": "m/44'/60'/0'/0/1", "xfp": "73c5da0a"},
                           frm=uol_crypto.derive_account(J, "eth-devnet", "m/44'/60'/0'/0/1")["address"])
        kind, m = ur.decode(req["request"])
        self.assertEqual(kind, "eth-sign-request")
        self.assertEqual(sorted(m), [1, 2, 3, 4, 5, 6, 7])
        self.assertEqual((m[1].tag, len(m[1].value)), (37, 16))
        self.assertEqual(m[1].value[6] >> 4, 4, "a version 4 UUID")
        self.assertEqual(m[2], bytes.fromhex(req["unsigned"][2:]))
        self.assertEqual((m[3], m[4], m[7]), (4, 31337, "uol"))
        self.assertEqual(m[5], ur.Tag(304, {1: [44, True, 60, True, 0, True, 0, False, 1, False], 2: 0x73C5DA0A}))
        self.assertEqual("0x" + m[6].hex(), req["from"].lower())
        signed = self.sign(req["request"])
        kind, s = ur.decode(signed["signature"])
        self.assertEqual((kind, sorted(s), s[1], len(s[2]), s[2][64] in (0, 1)), ("eth-signature", [1, 2, 3], m[1], 65, True))

    def test_the_offline_signer_checks_before_it_signs(self):
        req = self.request()
        self.assertEqual(code(self.sign, req["request"], A), "UOL-UR-005")   # another key
        self.assertEqual(code(self.sign, req["request"], J, {"max_fee_total": 1000}), "UOL-FEE-004")
        kind, m = ur.decode(req["request"])

        def variant(changes):
            return ur.encode(kind, {**m, **changes})
        fields = uol_tx.rlp_decode(m[2][1:])
        unsigned = lambda f: b"\x02" + uol_tx.rlp_encode(f)  # noqa: E731
        cases = {
            "personal message": variant({3: 3}),
            "legacy transaction": variant({2: uol_tx.rlp_encode(fields[1:]), 3: 1}),
            "chain id disagrees": variant({4: 1337}),
            "mainnet": variant({2: unsigned([b"\x01"] + fields[1:]), 4: 1}),
            "contract creation": variant({2: unsigned(fields[:5] + [b""] + fields[6:])}),
            "access list": variant({2: unsigned(fields[:8] + [[[b"\x11" * 20, []]]])}),
            "trailing field": variant({2: unsigned(fields + [b"\x01"])}),
            "no path": variant({5: ur.Tag(304, {1: []})}),
        }
        for name, text in cases.items():
            self.assertEqual(code(self.sign, text), "UOL-UR-004", name)
        self.assertEqual(code(self.sign, req["request"].replace("ur:eth-sign-request", "ur:eth-signature")),
                         "UOL-UR-001")

    def test_attach_takes_only_the_requests_own_signer(self):
        req = self.request()
        signed = self.sign(req["request"])
        other = self.request()
        self.assertEqual(code(ag.attach, other["request"], signed["signature"]), "UOL-UR-005")  # another id
        kind, s = ur.decode(signed["signature"])
        flipped = bytearray(s[2])
        flipped[64] ^= 1   # the other recovery id: another key
        self.assertEqual(code(ag.attach, req["request"], ur.encode(kind, {**s, 2: bytes(flipped)})), "UOL-UR-005")
        high = bytearray(s[2])
        high[32:64] = (uol_crypto.N_SECP - int.from_bytes(s[2][32:64], "big")).to_bytes(32, "big")
        self.assertEqual(code(ag.attach, req["request"], ur.encode(kind, {**s, 2: bytes(high)})), "UOL-UR-005")
        v27 = bytearray(s[2])
        v27[64] += 27   # wallets that write v as 27 or 28 are read too
        self.assertEqual(ag.attach(req["request"], ur.encode(kind, {**s, 2: bytes(v27)}))["raw_tx"],
                         signed["raw_tx"])
        kind_r, m = ur.decode(req["request"])
        no_address = ur.encode(kind_r, {k: v for k, v in m.items() if k != 6})
        self.assertEqual(code(ag.attach, no_address, signed["signature"]), "UOL-UR-005")

    def test_a_request_needs_a_recipient_and_a_checksummed_sender(self):
        self.assertEqual(code(self.request, {"value": 1, "create": True, "data": "0x00"}), "UOL-UR-004")
        self.assertEqual(code(self.request, None, FROM.lower()), "UOL-ADDR-003")


if __name__ == "__main__":
    unittest.main()
