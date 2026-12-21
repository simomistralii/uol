"""FROST (RFC 9591): the published vectors, the dealer's files, and the two
rounds across machines in a PSBT.

No node is needed: the PSBT is built here around made-up outputs of the group's
address. The real spend is proven on regtest in tests/test_tx.py.
"""

import hashlib
import hmac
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



def opened(share: int, nonces):
    """Open nonces uol-signer sealed, with the share the test holds, to compare them."""
    if not isinstance(nonces, f.SealedNonces):
        return nonces
    stream, n = b"", 0
    while len(stream) < 64:
        stream += hmac.new(f.ser_scalar(share), b"uol/frost/nonces" + nonces.commitment + n.to_bytes(4, "big"),
                           hashlib.sha256).digest()
        n += 1
    plain = bytes(a ^ b for a, b in zip(nonces.sealed, stream))
    return int.from_bytes(plain[:32], "big"), int.from_bytes(plain[32:], "big")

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
            made_nonces, (d, e) = f.commit(S, made["shares"][i], bytes.fromhex(o["hiding_nonce_randomness"]),
                                           bytes.fromhex(o["binding_nonce_randomness"]))
            h, b = opened(made["shares"][i], made_nonces)
            self.assertEqual((f.ser_scalar(h).hex(), f.ser_scalar(b).hex()), (o["hiding_nonce"], o["binding_nonce"]))
            self.assertEqual((f.ser_element(d).hex(), f.ser_element(e).hex()),
                             (o["hiding_nonce_commitment"], o["binding_nonce_commitment"]))
            # the vectors' nonces are fixed, and a sealed nonce signs once per signer
            # process, so the vectors sign with them in the clear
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


# ------------------------------------------------------------------ no dealer: the distributed key generation

import uol_frost_dkg as dkg  # noqa: E402


class KeyGenerationVectors(unittest.TestCase):
    def test_frost_core_dkg_vectors(self):
        with open(os.path.join(VECTORS, "dkg-secp256k1.json")) as fh:
            inp = json.load(fh)["inputs"]
        commitments = {}
        for i in ("1", "2", "3"):
            p = inp[i]
            c = [f.de_element(bytes.fromhex(x)) for x in p["vss_commitments"]]
            commitments[int(i)] = c
            self.assertTrue(dkg.verify_proof(int(i), c, bytes.fromhex(p["proof_of_knowledge"])))
            self.assertFalse(dkg.verify_proof(int(i) % 3 + 1, c, bytes.fromhex(p["proof_of_knowledge"])))
        p1 = inp["1"]
        a = [int(p1["signing_key"], 16), int(p1["coefficient"], 16)]
        self.assertEqual(f.ser_element(f._mul(a[0])).hex(), p1["vss_commitments"][0])
        total = f._poly(a, 1)
        for j, s in p1["signing_shares"].items():
            self.assertTrue(f.vss_verify(int(s, 16), 1, commitments[int(j)]))
            total += int(s, 16)
        self.assertEqual(f.ser_scalar(total).hex(), p1["signing_share"])
        summed = [None, None]
        for c in commitments.values():
            summed = [f._add(x, y) for x, y in zip(summed, c)]
        self.assertEqual(f.ser_element(summed[0]).hex(), inp["verifying_key"])
        for i in ("1", "2", "3"):
            self.assertEqual(f.ser_element(f.verifying_share(summed, int(i))).hex(), inp[i]["verifying_share"])

    def test_our_own_proof_verifies_and_a_changed_one_does_not(self):
        a0 = f._random_scalar()
        proof = dkg.proof_of_knowledge(4, a0)
        self.assertTrue(dkg.verify_proof(4, [f._mul(a0)], proof))
        self.assertFalse(dkg.verify_proof(5, [f._mul(a0)], proof))
        self.assertFalse(dkg.verify_proof(4, [f._mul(a0 + 1)], proof))
        self.assertFalse(dkg.verify_proof(4, [f._mul(a0)], proof[:-1] + bytes([proof[-1] ^ 1])))
        self.assertFalse(dkg.verify_proof(4, [f._mul(a0)], b"\x02" * 10))


class KeyGeneration(unittest.TestCase):
    def setUp(self):
        self.work = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.work, True)
        self.addCleanup(os.environ.pop, "UOL_STATE_DIR", None)

    def dirs(self, n):
        return {i: os.path.join(self.work, "p%d" % i) for i in range(1, n + 1)}

    def run_all(self, k=2, n=3):
        dirs = self.dirs(n)
        r1 = {i: dkg.begin(CHAIN, k, n, i, dirs[i])["round1"] for i in dirs}
        prints = {dkg.round2(dirs[i], [r1[j] for j in dirs if j != i])["fingerprint"] for i in dirs}
        self.assertEqual(len(prints), 1)
        out = {}
        for i in dirs:
            mine = [os.path.join(dirs[j], "round2-%d-to-%d.json" % (j, i)) for j in dirs if j != i]
            out[i] = dkg.finish(dirs[i], mine)
        return dirs, r1, out

    def test_every_machine_builds_the_same_key_and_no_one_holds_it(self):
        dirs, _r1, out = self.run_all(3, 5)
        self.assertEqual(len({o["address"] for o in out.values()}), 1)
        self.assertEqual(len({o["fingerprint"] for o in out.values()}), 1)
        for i, d in dirs.items():
            self.assertNotIn("secret.json", os.listdir(d))
            self.assertEqual(stat.S_IMODE(os.stat(out[i]["share"]).st_mode), 0o600)
            self.assertEqual(f.check(out[i]["share"])["identifier"], i)
            for name in os.listdir(d):
                with open(os.path.join(d, name)) as fh:
                    text = fh.read()
                self.assertNotIn("coefficients", text)
        # any 3 of the 5 shares give the group's secret; no file held it
        shares = {i: int(json.load(open(out[i]["share"]))["signing_share"], 16) for i in out}
        secret = sum(shares[i] * f.lagrange([1, 3, 5], i) for i in (1, 3, 5)) % f.N
        self.assertEqual(f.ser_element(f._mul(secret)).hex(), out[1]["group_key"])

    def test_the_shares_spend_through_a_psbt(self):
        _dirs, _r1, out = self.run_all()
        with open(out[1]["group"]) as fh:
            group = dict(json.load(fh))
        text = make_psbt(group)
        for round_ in ("nonce", "sign"):
            for i in (3, 2):
                os.environ["UOL_STATE_DIR"] = os.path.join(self.work, "state-%d" % i)
                fn = fp.nonce_round if round_ == "nonce" else fp.sign_round
                result = fn(out[i]["share"], CHAIN, text)
                text = result["psbt"]
        self.assertTrue(result["complete"])

    def test_steps_in_order_and_every_participant_needed(self):
        dirs = self.dirs(3)
        r1 = {i: dkg.begin(CHAIN, 2, 3, i, dirs[i])["round1"] for i in dirs}
        self.assertEqual(code(dkg.begin, CHAIN, 2, 3, 1, dirs[1]), "UOL-FROST-004")
        self.assertEqual(code(dkg.finish, dirs[1], []), "UOL-FROST-011")
        self.assertEqual(code(dkg.round2, dirs[1], [r1[2]]), "UOL-FROST-011")
        self.assertEqual(code(dkg.round2, dirs[1], [r1[2], r1[2]]), "UOL-FROST-008")
        dkg.round2(dirs[1], [r1[2], r1[3], r1[1]])  # its own file again is harmless
        self.assertEqual(code(dkg.round2, dirs[1], [r1[2], r1[3]]), "UOL-FROST-011")
        dkg.round2(dirs[2], [r1[1], r1[3]])
        self.assertEqual(code(dkg.finish, dirs[1], [os.path.join(dirs[2], "round2-2-to-1.json")]),
                         "UOL-FROST-011")
        self.assertEqual(code(dkg.finish, dirs[1], [os.path.join(dirs[2], "round2-2-to-3.json")]),
                         "UOL-FROST-008")

    def test_parameters_and_impossible_keys(self):
        self.assertEqual(code(dkg.begin, CHAIN, 1, 3, 1, os.path.join(self.work, "a")), "UOL-FROST-002")
        self.assertEqual(code(dkg.begin, CHAIN, 2, 3, 4, os.path.join(self.work, "b")), "UOL-FROST-002")
        self.assertEqual(code(dkg.begin, "btc-mainnet", 2, 3, 1, os.path.join(self.work, "c")), "UOL-FROST-002")
        a = dkg.begin(CHAIN, 2, 3, 1, os.path.join(self.work, "d"))["round1"]
        b = dkg.begin(CHAIN, 2, 4, 2, os.path.join(self.work, "e"))["round1"]
        c = dkg.begin(CHAIN, 2, 3, 3, os.path.join(self.work, "g"))["round1"]
        self.assertEqual(code(dkg.round2, os.path.join(self.work, "d"), [b, c]), "UOL-FROST-008")

    def test_a_forged_commitment_is_named(self):
        dirs = self.dirs(3)
        r1 = {i: dkg.begin(CHAIN, 2, 3, i, dirs[i])["round1"] for i in dirs}
        data = json.load(open(r1[3]))
        data["commitment"][0] = f.ser_element(f._mul(7)).hex()  # a key participant 3 cannot prove
        forged = os.path.join(self.work, "forged.json")
        with open(forged, "w") as fh:
            json.dump(data, fh)
        with self.assertRaises(ValueError) as ctx:
            dkg.round2(dirs[1], [r1[2], forged])
        self.assertTrue(str(ctx.exception).startswith("UOL-FROST-009: participant 3"))

    def run_to_round2(self):
        dirs = self.dirs(3)
        r1 = {i: dkg.begin(CHAIN, 2, 3, i, dirs[i])["round1"] for i in dirs}
        for i in dirs:
            dkg.round2(dirs[i], [r1[j] for j in dirs if j != i])
        return dirs, r1

    def test_a_changed_share_is_refused_before_it_is_read(self):
        dirs, _r1 = self.run_to_round2()
        path = os.path.join(dirs[2], "round2-2-to-1.json")
        box = json.load(open(path))
        ct = bytearray(bytes.fromhex(box["ciphertext"]))
        ct[0] ^= 1
        box["ciphertext"] = ct.hex()
        with open(path, "w") as fh:
            json.dump(box, fh)
        self.assertEqual(code(dkg.finish, dirs[1], [path, os.path.join(dirs[3], "round2-3-to-1.json")]),
                         "UOL-FROST-010")

    def test_a_wrong_share_that_authenticates_is_named(self):
        # participant 2 encrypts a value off their own polynomial, properly
        dirs, r1 = self.run_to_round2()
        sec = json.load(open(os.path.join(dirs[2], "secret.json")))
        session = bytes.fromhex(sec["session"])
        enc = f.de_scalar(bytes.fromhex(sec["encryption_secret"]))
        their = f.de_element(bytes.fromhex(json.load(open(r1[1]))["encryption_key"]))
        box = dkg.seal(enc, their, session, 2, 1, 12345)
        path = os.path.join(dirs[2], "round2-2-to-1.json")
        with open(path, "w") as fh:
            json.dump(dict(box, format=dkg.ROUND2_FORMAT, sender=2, recipient=1, session=session.hex()), fh)
        with self.assertRaises(ValueError) as ctx:
            dkg.finish(dirs[1], [path, os.path.join(dirs[3], "round2-3-to-1.json")])
        self.assertTrue(str(ctx.exception).startswith("UOL-FROST-009: participant 2"))

    def test_two_different_round1_sets_do_not_mix(self):
        # participant 3 is shown another participant 2: the fingerprints differ,
        # and 3's share to 1 is refused
        dirs = self.dirs(3)
        r1 = {i: dkg.begin(CHAIN, 2, 3, i, dirs[i])["round1"] for i in dirs}
        other2 = dkg.begin(CHAIN, 2, 3, 2, os.path.join(self.work, "impostor"))["round1"]
        a = dkg.round2(dirs[1], [r1[2], r1[3]])["fingerprint"]
        dkg.round2(dirs[2], [r1[1], r1[3]])
        b = dkg.round2(dirs[3], [r1[1], other2])["fingerprint"]
        self.assertNotEqual(a, b)
        self.assertEqual(code(dkg.finish, dirs[1], [os.path.join(dirs[2], "round2-2-to-1.json"),
                                                    os.path.join(dirs[3], "round2-3-to-1.json")]), "UOL-FROST-010")


class InRust(unittest.TestCase):
    """uol-signer does the secret arithmetic; the Python reference must agree."""

    def setUp(self):
        import uol_signer
        if not uol_signer.available():
            self.skipTest("uol-signer is not built")

    def test_a_share_file_is_read_by_the_signer_only(self):
        d = tempfile.mkdtemp()
        try:
            out = f.deal("btc-regtest", 2, 3, os.path.join(d, "keys"))
            path = out["shares"][0]
            _data, pkg = f.load(path)
            self.assertIsInstance(pkg.share, f.ShareHandle)
            self.assertNotIn("signing_share", _data)
            self.assertEqual(f.check(path)["identifier"], pkg.identifier)
            pkg.share.close()
            with self.assertRaises(ValueError):
                f.commit(f.Suite(f.TAPROOT), pkg.share)
            # a share changed on disk does not match the commitment, and is refused
            with open(path) as fh:
                body = json.load(fh)
            body["signing_share"] = f.ser_scalar((int(body["signing_share"], 16) + 1) % f.N).hex()
            bad = os.path.join(d, "bad.json")
            with open(bad, "w") as fh:
                json.dump(body, fh)
            with self.assertRaises(ValueError) as ctx:
                f.load(bad)
            self.assertIn("UOL-FROST-004", str(ctx.exception))
            self.assertEqual(f.check(out["group"])["consistent"], True)
        finally:
            shutil.rmtree(d)

    def test_sealed_nonces_sign_once_and_only_for_their_commitments(self):
        S = f.Suite(f.TAPROOT)
        made = f.split(f._random_scalar(), 2, 3)
        verifying = {i: f.verifying_share(made["commitment"], i) for i in (1, 2, 3)}
        pkgs = {i: f.KeyPackage(i, made["shares"][i], made["group_key"], verifying, 2).tweaked() for i in (1, 2)}
        msg = os.urandom(32)
        nonces, commitments = {}, {}
        for i in (1, 2):
            nonces[i], commitments[i] = f.commit(S, made["shares"][i])
            self.assertIsInstance(nonces[i], f.SealedNonces)
            self.assertNotIn(f.ser_scalar(opened(made["shares"][i], nonces[i])[0]).hex(), repr(nonces[i]))
        copy = f.SealedNonces(nonces[1].sealed, nonces[1].commitment)
        bent = bytearray(nonces[2].sealed)
        bent[7] ^= 1
        shares = {i: f.sign_share(S, pkgs[i], nonces[i], commitments, msg) for i in (1, 2)}
        public = f.KeyPackage(0, None, made["group_key"], verifying, 2).tweaked()
        sig = f.aggregate(S, public, shares, commitments, msg)
        self.assertTrue(uol_crypto.schnorr_verify(f._xonly(public.even_y().group_key), msg, sig))
        with self.assertRaises(ValueError):
            f.sign_share(S, pkgs[1], nonces[1], commitments, msg)  # this object knows
        with self.assertRaises(ValueError):
            f.sign_share(S, pkgs[1], copy, commitments, msg)  # and uol-signer refuses a copy
        with self.assertRaises(ValueError):
            f.sign_share(S, pkgs[2], f.SealedNonces(bytes(bent), nonces[2].commitment), commitments, msg)

    def test_commit_and_sign_share_match_the_reference(self):
        for suite in f.SUITES:
            S = f.Suite(suite)
            for _ in range(5):
                share = f._random_scalar()
                hr, br = os.urandom(32), os.urandom(32)
                sealed, points = f.commit(S, share, hr, br)
                self.assertIsInstance(sealed, f.SealedNonces)
                self.assertEqual((opened(share, sealed), points), f._ref_commit(S, share, hr, br))
                for negate in (False, True):
                    pkg = f.KeyPackage(2, share, f._mul(5), {}, 2, negate, f._random_scalar())
                    nonces = (f._random_scalar(), f._random_scalar())
                    rho, lam, c = f._random_scalar(), f._random_scalar(), f._random_scalar()
                    for neg_nonces in (False, True):
                        import uol_signer
                        out = uol_signer.call("frost_sign", share=f.ser_scalar(share).hex(),
                                              hiding=f.ser_scalar(nonces[0]).hex(),
                                              binding=f.ser_scalar(nonces[1]).hex(), rho=f.ser_scalar(rho).hex(),
                                              challenge=f.ser_scalar(c).hex(), offset=f.ser_scalar(pkg.offset).hex(),
                                              negate_share=negate, negate_nonces=neg_nonces,
                                              **{"lambda": f.ser_scalar(lam).hex()})
                        self.assertEqual(int(out["share"], 16),
                                         f._ref_sign_share(pkg, nonces[0], nonces[1], rho, lam, c, neg_nonces))
                self.assertEqual(f._secret_mul(share), f._mul(share))

    def test_the_vectors_pass_without_the_signer_too(self):
        os.environ["UOL_SIGNER"] = "python"
        import importlib
        import uol_signer
        try:
            importlib.reload(uol_signer)
            self.assertFalse(uol_signer.available())
            Vectors("run_vector").run_vector("taproot.json", f.TAPROOT)
            Vectors("run_vector").run_vector("rfc9591-secp256k1.json", f.RFC)
        finally:
            os.environ.pop("UOL_SIGNER")
            importlib.reload(uol_signer)


class FrostInParallel(unittest.TestCase):
    setUp = AcrossMachines.setUp
    round = AcrossMachines.round
    kept = AcrossMachines.kept
    check_final = AcrossMachines.check_final

    def test_rounds_in_parallel_then_combine_then_finalize(self):
        text = make_psbt(self.group)
        copies = [self.round(i, text, "nonce")["psbt"] for i in (1, 3)]
        both = uol_psbt.combine(copies)["psbt"]
        shares = [self.round(i, both, "sign")["psbt"] for i in (3, 1)]
        merged = uol_psbt.combine(shares)
        self.assertFalse(merged["complete"])  # FROST finishes with the group file
        out = fp.finalize(self.group["group"], CHAIN, merged["psbt"])
        self.assertTrue(out["complete"])
        self.assertEqual(out["signers"], [1, 3])

    def test_finalize_refuses_a_missing_share_and_names_a_bad_one(self):
        text = make_psbt(self.group)
        both = uol_psbt.combine([self.round(i, text, "nonce")["psbt"] for i in (1, 2)])["psbt"]
        one = self.round(1, both, "sign")["psbt"]
        self.assertEqual(code(fp.finalize, self.group["group"], CHAIN, one), "UOL-FROST-005")
        two = self.round(2, both, "sign")["psbt"]
        psbt = uol_psbt.decode(two)
        for entries in psbt["inputs"]:
            for n, (k, v) in enumerate(entries):
                if k[0] == fp.IN_PROPRIETARY and k[10] == fp.SUB_SHARE:
                    entries[n] = (k, f.ser_scalar(int.from_bytes(v, "big") + 1))
        with self.assertRaises(f.InvalidShare) as ctx:
            fp.finalize(self.group["group"], CHAIN, uol_psbt.combine([one, uol_psbt.encode(psbt)])["psbt"])
        self.assertEqual(ctx.exception.identifier, 2)
        self.assertEqual(code(fp.finalize, self.group["group"], "btc-testnet", two), "UOL-FROST-002")
