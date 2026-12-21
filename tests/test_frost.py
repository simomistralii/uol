"""FROST (RFC 9591): the published vectors, the dealer's files, and the two
rounds across machines in a PSBT.

No node is needed: the PSBT is built here around made-up outputs of the group's
address. The real spend is proven on regtest in tests/test_tx.py.
"""

import json
import os
import shutil
import stat
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "sidecar"))
import uol_btc  # noqa: E402
import uol_crypto  # noqa: E402
import uol_frost as f  # noqa: E402
import uol_frost_psbt as fp  # noqa: E402
import uol_psbt  # noqa: E402

VECTORS = os.path.join(ROOT, "tests", "vectors", "frost")
CHAIN = "btc-regtest"
TO = "bcrt1q6rz28mcfaxtmd6v789l9rrlrusdprr9pz3cppk"


def code(fn, *args, **kw):
    try:
        fn(*args, **kw)
    except ValueError as exc:
        return str(exc).split(":")[0]
    raise AssertionError("no refusal")


class Vectors(unittest.TestCase):
    def run_vector(self, name, suite):
        with open(os.path.join(VECTORS, name)) as fh:
            v = json.load(fh)
        S = f.Suite(suite)
        inp = v["inputs"]
        k, n = int(v["config"]["MIN_PARTICIPANTS"]), int(v["config"]["MAX_PARTICIPANTS"])
        made = f.split(int(inp["group_secret_key"], 16), k, n,
                       coefficients=[int(c, 16) for c in inp["share_polynomial_coefficients"]])
        for ps in inp["participant_shares"]:
            self.assertEqual(made["shares"][ps["identifier"]], int(ps["participant_share"], 16))
            self.assertTrue(f.vss_verify(made["shares"][ps["identifier"]], ps["identifier"], made["commitment"]))
        group_key = made["group_key"]
        self.assertEqual(f.ser_element(group_key).hex(), inp["verifying_key_key"])
        msg = bytes.fromhex(inp["message"])
        verifying = {i: f.verifying_share(made["commitment"], i) for i in inp["participant_list"]}
        nonces, commitments = {}, {}
        for o in v["round_one_outputs"]["outputs"]:
            i = o["identifier"]
            (h, b), (d, e) = f.commit(S, made["shares"][i], bytes.fromhex(o["hiding_nonce_randomness"]),
                                      bytes.fromhex(o["binding_nonce_randomness"]))
            self.assertEqual((f.ser_scalar(h).hex(), f.ser_scalar(b).hex()), (o["hiding_nonce"], o["binding_nonce"]))
            self.assertEqual((f.ser_element(d).hex(), f.ser_element(e).hex()),
                             (o["hiding_nonce_commitment"], o["binding_nonce_commitment"]))
            nonces[i], commitments[i] = (h, b), (d, e)
        public = f.KeyPackage(0, None, group_key, verifying, k)
        factors = f.binding_factors(S, public.even_y().group_key if S.taproot else group_key, commitments, msg)
        for o in v["round_one_outputs"]["outputs"]:
            self.assertEqual(f.ser_scalar(factors[o["identifier"]]).hex(), o["binding_factor"])
        shares = {}
        for o in v["round_two_outputs"]["outputs"]:
            i = o["identifier"]
            pkg = f.KeyPackage(i, made["shares"][i], group_key, verifying, k)
            shares[i] = f.sign_share(S, pkg, nonces[i], commitments, msg)
            self.assertEqual(f.ser_scalar(shares[i]).hex(), o["sig_share"])
            self.assertTrue(f.verify_share(S, public, i, shares[i], commitments, msg))
        sig = f.aggregate(S, public, shares, commitments, msg)
        self.assertEqual(sig.hex(), v["final_output"]["sig"])
        return S, public, shares, commitments, msg, sig

    def test_rfc9591_secp256k1(self):
        _S, public, _sh, _c, msg, sig = self.run_vector("rfc9591-secp256k1.json", f.RFC)
        self.assertTrue(f.verify(public.group_key, msg, sig))
        self.assertFalse(f.verify(public.group_key, msg + b"!", sig))

    def test_rfc9591_secp256k1_big_identifiers(self):
        self.run_vector("rfc9591-secp256k1-big-identifier.json", f.RFC)

    def test_taproot_variant_signs_bip340(self):
        _S, public, _sh, _c, msg, sig = self.run_vector("taproot.json", f.TAPROOT)
        self.assertEqual(len(sig), 64)
        self.assertTrue(uol_crypto.schnorr_verify(f._xonly(public.even_y().group_key), msg, sig))

    def test_taproot_variant_big_identifiers(self):
        self.run_vector("taproot-big-identifier.json", f.TAPROOT)

    def test_a_wrong_share_is_blamed_on_its_signer(self):
        S, public, shares, commitments, msg, _sig = self.run_vector("taproot.json", f.TAPROOT)
        shares[3] = (shares[3] + 1) % f.N
        with self.assertRaises(f.InvalidShare) as ctx:
            f.aggregate(S, public, shares, commitments, msg)
        self.assertEqual(ctx.exception.identifier, 3)
        self.assertTrue(str(ctx.exception).startswith("UOL-FROST-001"))

    def test_any_k_of_n_sign_for_odd_and_even_keys(self):
        # random keys, so both parities of the group key and of R are met
        for trial in range(6):
            secret = f._random_scalar()
            made = f.split(secret, 3, 5)
            verifying = {i: f.verifying_share(made["commitment"], i) for i in range(1, 6)}
            for suite in f.SUITES:
                S = f.Suite(suite)
                for signers in ([1, 2, 3], [2, 4, 5], [1, 3, 4, 5]):
                    base = [f.KeyPackage(i, made["shares"][i], made["group_key"], verifying, 3) for i in signers]
                    pkgs = [p.tweaked() for p in base] if S.taproot else base
                    public = f.KeyPackage(0, None, made["group_key"], verifying, 3)
                    public = public.tweaked() if S.taproot else public
                    msg = os.urandom(32)
                    rounds = {p.identifier: f.commit(S, p.share) for p in pkgs}
                    commitments = {i: c for i, (_n, c) in rounds.items()}
                    shares = {p.identifier: f.sign_share(S, p, rounds[p.identifier][0], commitments, msg) for p in pkgs}
                    sig = f.aggregate(S, public, shares, commitments, msg)
                    if S.taproot:
                        self.assertTrue(uol_crypto.schnorr_verify(f._xonly(public.group_key), msg, sig))
                    else:
                        self.assertTrue(f.verify(made["group_key"], msg, sig))

    def test_fewer_than_the_threshold_cannot_sign(self):
        made = f.split(f._random_scalar(), 3, 5)
        verifying = {i: f.verifying_share(made["commitment"], i) for i in range(1, 6)}
        S = f.Suite(f.TAPROOT)
        pkgs = [f.KeyPackage(i, made["shares"][i], made["group_key"], verifying, 3) for i in (1, 2)]
        rounds = {p.identifier: f.commit(S, p.share) for p in pkgs}
        commitments = {i: c for i, (_n, c) in rounds.items()}
        self.assertEqual(code(f.sign_share, S, pkgs[0], rounds[1][0], commitments, b"m" * 32), "UOL-FROST-003")

    def test_split_refuses_impossible_thresholds(self):
        self.assertEqual(code(f.split, 5, 1, 3), "UOL-FROST-002")
        self.assertEqual(code(f.split, 5, 4, 3), "UOL-FROST-002")
        self.assertEqual(code(f.split, 0, 2, 3), "UOL-FROST-002")
        self.assertEqual(code(f.lagrange, [1, 1, 2], 1), "UOL-FROST-002")

    def test_expand_message_xmd_rfc9380_vectors(self):
        # RFC 9380, appendix K.1 (expand_message_xmd, SHA-256)
        dst = b"QUUX-V01-CS02-with-expander-SHA256-128"
        self.assertEqual(f.expand_message_xmd(b"", dst, 0x20).hex(),
                         "68a985b87eb6b46952128911f2a4412bbc302a9d759667f87f7a21d803f07235")
        self.assertEqual(f.expand_message_xmd(b"abc", dst, 0x20).hex(),
                         "d8ccab23b5985ccea865c6c97b6e5b8350e794e603b4b97902f53a8a0d605615")


class Dealer(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.dir, True)
        self.keys = os.path.join(self.dir, "keys")
        self.out = f.deal(CHAIN, 2, 3, self.keys)

    def test_files_and_modes(self):
        self.assertEqual(sorted(os.listdir(self.keys)), ["group.json", "share-1.json", "share-2.json", "share-3.json"])
        for path in self.out["shares"]:
            self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o600)
        with open(os.path.join(self.keys, "group.json")) as fh:
            group = json.load(fh)
        self.assertNotIn("signing_share", group)
        self.assertEqual(group["address"], self.out["address"])
        self.assertTrue(self.out["address"].startswith("bcrt1p"))
        for i in (1, 2, 3):
            self.assertEqual(f.check(os.path.join(self.keys, "share-%d.json" % i))["identifier"], i)
        self.assertNotIn("identifier", f.check(os.path.join(self.keys, "group.json")))

    def test_a_damaged_share_or_a_share_of_another_key_is_refused(self):
        path = self.out["shares"][0]
        with open(path) as fh:
            data = json.load(fh)
        data["signing_share"] = f.ser_scalar(int(data["signing_share"], 16) + 1).hex()
        bad = os.path.join(self.dir, "bad.json")
        with open(bad, "w") as fh:
            json.dump(data, fh)
        self.assertEqual(code(f.check, bad), "UOL-FROST-004")
        other = f.deal(CHAIN, 2, 3, os.path.join(self.dir, "other"))
        with open(other["shares"][0]) as fh:
            foreign = json.load(fh)
        data = dict(json.load(open(path)), signing_share=foreign["signing_share"])
        with open(bad, "w") as fh:
            json.dump(data, fh)
        self.assertEqual(code(f.check, bad), "UOL-FROST-004")

    def test_refusals(self):
        self.assertEqual(code(f.deal, CHAIN, 2, 3, self.keys), "UOL-FROST-004")  # not empty
        self.assertEqual(code(f.deal, "btc-mainnet", 2, 3, os.path.join(self.dir, "m")), "UOL-FROST-002")
        self.assertEqual(code(f.deal, "eth-sepolia", 2, 3, os.path.join(self.dir, "e")), "UOL-FROST-002")
        self.assertEqual(code(f.deal, CHAIN, 3, 2, os.path.join(self.dir, "t")), "UOL-FROST-002")
        self.assertEqual(code(f.load, os.path.join(self.keys, "group.json"), True), "UOL-FROST-004")


def make_psbt(group, inputs=2, amount=100_000, pay=60_000):
    script = uol_btc.output_script(group["address"], "regtest")
    tx = {"version": 2,
          "inputs": [{"txid_le": bytes([0x33 + n]) * 32, "vout": n, "script_sig": b"", "sequence": 0xFFFFFFFD}
                     for n in range(inputs)],
          "outputs": [{"value": pay, "script": uol_btc.output_script(TO, "regtest")},
                      {"value": amount * inputs - pay - 1500, "script": script}], "locktime": 0}
    psbt = {"global": [(b"\x00", uol_psbt.serialize_tx(tx))], "tx": tx,
            "inputs": [[(bytes([uol_psbt.IN_WITNESS_UTXO]), uol_psbt._txout(amount, script))] for _ in range(inputs)],
            "outputs": [[], []]}
    fp.add_group(psbt, group["group_key"], script)
    return uol_psbt.encode(psbt)


class AcrossMachines(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.dir, True)
        self.group = f.deal(CHAIN, 2, 3, os.path.join(self.dir, "keys"))
        self.states = {i: os.path.join(self.dir, "state-%d" % i) for i in (1, 2, 3)}
        self.addCleanup(os.environ.pop, "UOL_STATE_DIR", None)

    def round(self, i, text, which):
        os.environ["UOL_STATE_DIR"] = self.states[i]
        fn = fp.nonce_round if which == "nonce" else fp.sign_round
        return fn(self.group["shares"][i - 1], CHAIN, text)

    def kept(self, i):
        d = os.path.join(self.states[i], "frost")
        return os.listdir(d) if os.path.isdir(d) else []

    def spend(self, signers, order=None):
        text = make_psbt(self.group)
        for i in signers:
            text = self.round(i, text, "nonce")["psbt"]
        for i in order or signers:
            out = self.round(i, text, "sign")
            text = out["psbt"]
        return out

    def check_final(self, out):
        self.assertTrue(out["complete"])
        raw = bytes.fromhex(out["raw_tx"])
        self.assertEqual(uol_btc._dsha(uol_psbt.serialize_tx(uol_psbt.decode(make_psbt(self.group))["tx"]))[::-1].hex(),
                         out["hash"])
        self.assertGreater(len(raw), 0)

    def test_every_pair_of_three_can_spend(self):
        for pair in ([1, 2], [1, 3], [2, 3], [3, 1]):
            out = self.spend(pair, order=list(reversed(pair)))
            self.check_final(out)
            self.assertEqual(out["signers"], sorted(pair))
        for i in (1, 2, 3):
            self.assertEqual(self.kept(i), [])

    def test_all_three_can_spend_too(self):
        self.check_final(self.spend([2, 1, 3]))

    def test_the_final_witness_is_a_bip340_signature_for_the_output_key(self):
        out = self.spend([1, 2])
        psbt = uol_psbt.decode(out["psbt"])
        spent, digests = fp._digests(uol_psbt.decode(make_psbt(self.group)))
        with open(self.group["group"]) as fh:
            output_key = bytes.fromhex(json.load(fh)["output_key"])
        for n, entries in enumerate(psbt["inputs"]):
            final = uol_psbt._get(entries, uol_psbt.IN_FINAL_SCRIPTWITNESS)
            self.assertEqual(final[:2], b"\x01\x40")
            self.assertTrue(uol_crypto.schnorr_verify(output_key, digests[n], final[2:]))
            self.assertFalse(any(k[0] == fp.IN_PROPRIETARY for k, _v in entries))

    def test_one_signer_alone_cannot_sign(self):
        text = self.round(1, make_psbt(self.group), "nonce")["psbt"]
        self.assertEqual(code(self.round, 1, text, "sign"), "UOL-FROST-005")

    def test_round_one_is_once_per_signer_and_closes_at_the_first_share(self):
        one = self.round(1, make_psbt(self.group), "nonce")
        self.assertEqual(code(self.round, 1, one["psbt"], "nonce"), "UOL-FROST-005")
        two = self.round(2, one["psbt"], "nonce")
        self.assertTrue(two["ready_to_sign"])
        signed = self.round(1, two["psbt"], "sign")
        self.assertEqual(signed["waiting_for"], [2])
        self.assertEqual(code(self.round, 3, signed["psbt"], "nonce"), "UOL-FROST-005")
        self.assertEqual(code(self.round, 3, signed["psbt"], "sign"), "UOL-FROST-005")

    def test_a_nonce_signs_once_and_only_on_its_own_machine(self):
        one = self.round(1, make_psbt(self.group), "nonce")
        two = self.round(2, one["psbt"], "nonce")
        self.round(1, two["psbt"], "sign")
        self.assertEqual(code(self.round, 1, two["psbt"], "sign"), "UOL-FROST-006")
        # signer 2's nonces are on machine 2; machine 3 has nothing for them
        os.environ["UOL_STATE_DIR"] = self.states[3]
        self.assertEqual(code(fp.sign_round, self.group["shares"][1], CHAIN, two["psbt"]), "UOL-FROST-006")

    def test_a_changed_transaction_erases_the_nonces_unused(self):
        one = self.round(1, make_psbt(self.group), "nonce")
        two = self.round(2, one["psbt"], "nonce")
        psbt = uol_psbt.decode(two["psbt"])
        psbt["tx"]["outputs"][0]["value"] -= 1000
        psbt["tx"]["outputs"][1]["value"] += 1000
        psbt["global"] = [(b"\x00", uol_psbt.serialize_tx(psbt["tx"]))]
        self.assertEqual(code(self.round, 1, uol_psbt.encode(psbt), "sign"), "UOL-FROST-007")
        self.assertEqual(self.kept(1), [])

    def test_a_bad_share_from_one_signer_is_named(self):
        one = self.round(1, make_psbt(self.group), "nonce")
        two = self.round(2, one["psbt"], "nonce")
        signed = self.round(2, two["psbt"], "sign")
        psbt = uol_psbt.decode(signed["psbt"])
        for entries in psbt["inputs"]:
            for n, (k, v) in enumerate(entries):
                if k[0] == fp.IN_PROPRIETARY and k[10] == fp.SUB_SHARE:
                    entries[n] = (k, f.ser_scalar(int.from_bytes(v, "big") + 1))
        with self.assertRaises(f.InvalidShare) as ctx:
            self.round(1, uol_psbt.encode(psbt), "sign")
        self.assertEqual(ctx.exception.identifier, 2)

    def test_a_share_of_another_group_has_nothing_to_sign(self):
        other = f.deal(CHAIN, 2, 3, os.path.join(self.dir, "other"))
        os.environ["UOL_STATE_DIR"] = self.states[1]
        self.assertEqual(code(fp.nonce_round, other["shares"][0], CHAIN, make_psbt(self.group)), "UOL-PSBT-005")
        self.assertEqual(code(fp.nonce_round, self.group["shares"][0], "btc-testnet", make_psbt(self.group)),
                         "UOL-FROST-002")

    def test_the_psbt_must_spend_the_group_address(self):
        script = uol_btc.output_script(TO, "regtest")
        psbt = uol_psbt.decode(make_psbt(self.group))
        self.assertEqual(code(fp.add_group, psbt, self.group["group_key"], script), "UOL-FROST-002")
        self.assertEqual(code(fp.add_group, psbt, "zz", script), "UOL-FROST-002")

    def test_nonces_are_kept_sealed_and_private(self):
        self.round(1, make_psbt(self.group), "nonce")
        files = self.kept(1)
        self.assertEqual(len(files), 2)  # one per input
        for name in files:
            path = os.path.join(self.states[1], "frost", name)
            self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o600)
            with open(path) as fh:
                record = json.load(fh)
            self.assertEqual(sorted(record), ["group", "id", "msg", "sealed"])


if __name__ == "__main__":
    unittest.main()
