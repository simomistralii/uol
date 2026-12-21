"""MuSig2 (BIP-327) against every published test vector.

The vectors are BIP-327's own (tests/vectors/bip327, copied from the BIPs
repository). Each test runs twice where a secret is involved: once through the
Python reference and once through uol-signer, when it is built, so the Rust code
that holds the secret nonces is held to the same vectors. Deterministic signing
(DeterministicSign) is optional in BIP-327 and not built; its vectors are left out.
"""

import hashlib
import hmac
import json
import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "sidecar"))

import uol_crypto  # noqa: E402
import uol_musig as m  # noqa: E402
import uol_signer  # noqa: E402

VEC = os.path.join(ROOT, "tests", "vectors", "bip327")


def load(name):
    with open(os.path.join(VEC, name)) as f:
        return json.load(f)


def h(x):
    return bytes.fromhex(x)


def unseal(sk: bytes, pubnonce: bytes, sealed: bytes) -> bytes:
    stream, n = b"", 0
    while len(stream) < len(sealed):
        stream += hmac.new(sk, b"uol/musig/secnonce" + pubnonce + n.to_bytes(4, "big"), hashlib.sha256).digest()
        n += 1
    return bytes(a ^ b for a, b in zip(sealed, stream))


class Backends:
    """Run a block with the native signer, then with the reference."""

    def each(self):
        modes = ["reference"]
        if uol_signer.available():
            modes.insert(0, "native")
        for mode in modes:
            saved = uol_signer.available
            if mode == "reference":
                uol_signer.available = lambda: False
            try:
                yield mode
            finally:
                uol_signer.available = saved


def expect_error(test, err, fn):
    if err["type"] == "invalid_contribution":
        with test.assertRaises(m.InvalidContribution) as cm:
            fn()
        test.assertEqual(cm.exception.signer, err["signer"])
        if "contrib" in err:
            test.assertEqual(cm.exception.contrib, err["contrib"])
    else:
        with test.assertRaises(ValueError) as cm:
            fn()
        test.assertNotIsInstance(cm.exception, m.InvalidContribution)


class KeyVectors(unittest.TestCase):
    def test_key_sort(self):
        d = load("key_sort_vectors.json")
        self.assertEqual(m.key_sort([h(k) for k in d["pubkeys"]]), [h(k) for k in d["sorted_pubkeys"]])

    def test_key_agg(self):
        d = load("key_agg_vectors.json")
        pks = [h(k) for k in d["pubkeys"]]
        for case in d["valid_test_cases"]:
            ctx = m.key_agg([pks[i] for i in case["key_indices"]])
            self.assertEqual(ctx.xonly(), h(case["expected"]))
        tweaks = [h(t) for t in d["tweaks"]]
        for case in d["error_test_cases"]:
            def run(case=case):
                ctx = m.key_agg([pks[i] for i in case["key_indices"]])
                for i, x in zip(case["tweak_indices"], case["is_xonly"]):
                    ctx = m.apply_tweak(ctx, tweaks[i], x)
            with self.subTest(case=case["comment"]):
                expect_error(self, case["error"], run)


class NonceVectors(unittest.TestCase, Backends):
    def test_nonce_gen(self):
        for mode in self.each():
            for case in load("nonce_gen_vectors.json")["test_cases"]:
                opt = lambda k: None if case[k] is None else h(case[k])  # noqa: E731
                with self.subTest(mode=mode, case=case["expected_secnonce"][:16]):
                    sec, pub = m.nonce_gen(opt("sk"), h(case["pk"]), opt("aggpk"), opt("msg"), opt("extra_in"),
                                           h(case["rand_"]))
                    if isinstance(sec, m.SealedNonce):
                        # made by uol-signer, it leaves sealed (ChaCha20-Poly1305, so it
                        # cannot be opened here): its public nonce, which the secret
                        # nonce alone determines, is the vector's
                        self.assertEqual(mode, "native")
                        self.assertEqual(len(sec.sealed), 12 + 97 + 16)
                        self.assertEqual(pub, h(case["expected_pubnonce"]))
                        continue
                    self.assertEqual(bytes(sec), h(case["expected_secnonce"]))
                    self.assertEqual(pub, h(case["expected_pubnonce"]))

    def test_nonce_agg(self):
        d = load("nonce_agg_vectors.json")
        pn = [h(x) for x in d["pnonces"]]
        for case in d["valid_test_cases"]:
            self.assertEqual(m.nonce_agg([pn[i] for i in case["pnonce_indices"]]), h(case["expected"]))
        for case in d["error_test_cases"]:
            with self.subTest(case=case["comment"]):
                expect_error(self, case["error"], lambda case=case: m.nonce_agg([pn[i] for i in case["pnonce_indices"]]))


class SignVectors(unittest.TestCase, Backends):
    def setUp(self):
        self.d = load("sign_verify_vectors.json")
        d = self.d
        self.sk = h(d["sk"])
        self.pks = [h(k) for k in d["pubkeys"]]
        self.secnonces = [h(s) for s in d["secnonces"]]
        self.pnonces = [h(p) for p in d["pnonces"]]
        self.aggnonces = [h(a) for a in d["aggnonces"]]
        self.msgs = [h(x) for x in d["msgs"]]

    def test_sign_and_verify(self):
        for mode in self.each():
            for case in self.d["valid_test_cases"]:
                pubkeys = [self.pks[i] for i in case["key_indices"]]
                pubnonces = [self.pnonces[i] for i in case["nonce_indices"]]
                aggnonce = self.aggnonces[case["aggnonce_index"]]
                self.assertEqual(m.nonce_agg(pubnonces), aggnonce)
                msg = self.msgs[case["msg_index"]]
                session = m.Session(aggnonce, pubkeys, [], [], msg)
                with self.subTest(mode=mode, case=case["expected"][:16]):
                    psig = m.sign(bytearray(self.secnonces[0]), self.sk, session)
                    self.assertEqual(psig, h(case["expected"]))
                    self.assertTrue(m.partial_sig_verify(psig, pubnonces, pubkeys, [], [], msg, case["signer_index"]))

    def test_sign_errors(self):
        for mode in self.each():
            for case in self.d["sign_error_test_cases"]:
                def run(case=case):
                    pubkeys = [self.pks[i] for i in case["key_indices"]]
                    session = m.Session(self.aggnonces[case["aggnonce_index"]], pubkeys, [], [],
                                        self.msgs[case["msg_index"]])
                    m.sign(bytearray(self.secnonces[case["secnonce_index"]]), self.sk, session)
                with self.subTest(mode=mode, case=case["comment"]):
                    expect_error(self, case["error"], run)

    def test_verify_fails_and_errors(self):
        for case in self.d["verify_fail_test_cases"]:
            pubkeys = [self.pks[i] for i in case["key_indices"]]
            pubnonces = [self.pnonces[i] for i in case["nonce_indices"]]
            with self.subTest(case=case["comment"]):
                try:
                    ok = m.partial_sig_verify(h(case["sig"]), pubnonces, pubkeys, [], [], self.msgs[case["msg_index"]],
                                              case["signer_index"])
                except ValueError:
                    ok = False
                self.assertFalse(ok)
        for case in self.d["verify_error_test_cases"]:
            pubkeys = [self.pks[i] for i in case["key_indices"]]
            pubnonces = [self.pnonces[i] for i in case["nonce_indices"]]
            with self.subTest(case=case["comment"]):
                expect_error(self, case["error"], lambda: m.partial_sig_verify(
                    h(case["sig"]), pubnonces, pubkeys, [], [], self.msgs[case["msg_index"]], case["signer_index"]))

    def test_a_secret_nonce_signs_once(self):
        for mode in self.each():
            case = self.d["valid_test_cases"][0]
            pubkeys = [self.pks[i] for i in case["key_indices"]]
            session = m.Session(self.aggnonces[0], pubkeys, [], [], self.msgs[0])
            secnonce = bytearray(self.secnonces[0])
            m.sign(secnonce, self.sk, session)
            with self.assertRaises(ValueError):
                m.sign(secnonce, self.sk, session)

    def test_a_sealed_nonce_signs_once_even_from_a_copy(self):
        if not uol_signer.available():
            self.skipTest("uol-signer is not built")
        keys = [bytes([7]) * 32, bytes([9]) * 32]
        pks = [uol_crypto.pubkey_compressed(k) for k in keys]
        msg = hashlib.sha256(b"sealed").digest()
        nonces = [m.nonce_gen(k, pk, None, msg) for k, pk in zip(keys, pks)]
        sealed, pub = nonces[0]
        self.assertIsInstance(sealed, m.SealedNonce)
        self.assertEqual(len(sealed.sealed), 12 + 97 + 16)
        # the stream of earlier builds no longer opens it
        self.assertNotEqual(unseal(keys[0], pub, sealed.sealed[:97])[64:], pks[0])
        session = m.Session(m.nonce_agg([p for _s, p in nonces]), pks, [], [], msg)
        m.sign(sealed, keys[0], session)
        with self.assertRaises(ValueError):
            m.sign(sealed, keys[0], session)  # this object knows it was used
        with self.assertRaises(ValueError):
            m.sign(m.SealedNonce(sealed.sealed, pub), keys[0], session)  # and uol-signer refuses a copy
        bent = bytearray(nonces[1][0].sealed)
        bent[0] ^= 1
        with self.assertRaises(ValueError):
            m.sign(m.SealedNonce(bytes(bent), nonces[1][1]), keys[1], session)


class TweakVectors(unittest.TestCase, Backends):
    def test_tweaks(self):
        d = load("tweak_vectors.json")
        sk, pks = h(d["sk"]), [h(k) for k in d["pubkeys"]]
        pn, tweaks, msg, aggnonce = [h(p) for p in d["pnonces"]], [h(t) for t in d["tweaks"]], h(d["msg"]), h(d["aggnonce"])
        for mode in self.each():
            for case in d["valid_test_cases"]:
                pubkeys = [pks[i] for i in case["key_indices"]]
                tw = [tweaks[i] for i in case["tweak_indices"]]
                session = m.Session(aggnonce, pubkeys, tw, case["is_xonly"], msg)
                with self.subTest(mode=mode, case=case["comment"]):
                    psig = m.sign(bytearray(h(d["secnonce"])), sk, session)
                    self.assertEqual(psig, h(case["expected"]))
                    self.assertTrue(m.partial_sig_verify(psig, [pn[i] for i in case["nonce_indices"]], pubkeys, tw,
                                                         case["is_xonly"], msg, case["signer_index"]))
            for case in d["error_test_cases"]:
                pubkeys = [pks[i] for i in case["key_indices"]]
                tw = [tweaks[i] for i in case["tweak_indices"]]
                expect_error(self, case["error"], lambda: m.Session(aggnonce, pubkeys, tw, case["is_xonly"], msg))


class AggregateVectors(unittest.TestCase):
    def test_sig_agg(self):
        d = load("sig_agg_vectors.json")
        pks, pn = [h(k) for k in d["pubkeys"]], [h(p) for p in d["pnonces"]]
        tweaks, psigs, msg = [h(t) for t in d["tweaks"]], [h(s) for s in d["psigs"]], h(d["msg"])
        for case in d["valid_test_cases"]:
            pubkeys = [pks[i] for i in case["key_indices"]]
            aggnonce = h(case["aggnonce"])
            self.assertEqual(m.nonce_agg([pn[i] for i in case["nonce_indices"]]), aggnonce)
            tw = [tweaks[i] for i in case["tweak_indices"]]
            session = m.Session(aggnonce, pubkeys, tw, case["is_xonly"], msg)
            sig = m.partial_sig_agg([psigs[i] for i in case["psig_indices"]], session)
            self.assertEqual(sig, h(case["expected"]))
            self.assertTrue(uol_crypto.schnorr_verify(session.ctx.xonly(), msg, sig))
        for case in d["error_test_cases"]:
            pubkeys = [pks[i] for i in case["key_indices"]]
            tw = [tweaks[i] for i in case["tweak_indices"]]
            session = m.Session(h(case["aggnonce"]), pubkeys, tw, case["is_xonly"], msg)
            expect_error(self, case["error"], lambda: m.partial_sig_agg([psigs[i] for i in case["psig_indices"]], session))


class WholeProtocol(unittest.TestCase, Backends):
    def test_three_signers_make_one_taproot_signature(self):
        keys = [bytes([i]) * 32 for i in (3, 5, 7)]
        msg = b"\x42" * 32
        pks = [uol_crypto.pubkey_compressed(k) for k in keys]
        ctx = m.taproot_context(pks)
        tweak = uol_crypto.tagged_hash("TapTweak", m.key_agg(m.key_sort(pks)).xonly())
        for mode in self.each():
            out = m.sign_all(keys, msg, [tweak], [True])
            self.assertEqual(out["aggregate_key"], ctx.xonly())
            self.assertTrue(uol_crypto.schnorr_verify(ctx.xonly(), msg, out["signature"]))

    def test_the_order_of_the_keys_does_not_matter(self):
        pks = [uol_crypto.pubkey_compressed(bytes([i]) * 32) for i in (3, 5, 7)]
        self.assertEqual(m.taproot_context(pks).xonly(), m.taproot_context(pks[::-1]).xonly())


class SharedKey(unittest.TestCase):
    PKS = ["0330d54fd0dd420a6e5f8d3624f5f3482cae350f79d5f0753bf5beef9c2d91af3c",
           "03fc2a760d930aa1459b35185f45784f4b42050311b232ed490f05db13f448e154"]

    def test_the_address_is_the_tweaked_aggregate(self):
        out = m.shared_key("btc-regtest", self.PKS)
        ctx = m.taproot_context([bytes.fromhex(k) for k in self.PKS])
        self.assertEqual(out["output_key"], ctx.xonly().hex())
        self.assertEqual(out["address"], uol_crypto.bech32_encode("bcrt", 1, ctx.xonly()))
        self.assertTrue(m.shared_key("btc-mainnet", self.PKS)["address"].startswith("bc1p"))

    def test_bad_inputs_are_refused(self):
        def code(fn, *a):
            try:
                fn(*a)
            except ValueError as exc:
                return str(exc).split(":")[0]
        self.assertEqual(code(m.shared_key, "btc-regtest", self.PKS[:1]), "UOL-MUSIG-002")
        self.assertEqual(code(m.shared_key, "btc-regtest", [self.PKS[0], self.PKS[0]]), "UOL-MUSIG-002")
        self.assertEqual(code(m.shared_key, "btc-regtest", [self.PKS[0], "04" + "00" * 32]), "UOL-MUSIG-001")
        self.assertEqual(code(m.shared_key, "eth-mainnet", self.PKS), "UOL-MUSIG-002")


if __name__ == "__main__":
    unittest.main()
