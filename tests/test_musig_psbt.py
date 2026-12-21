"""MuSig2 across machines (BIP-373): each signer adds a nonce, then a partial
signature, to one PSBT passed from machine to machine.

No node is needed: the PSBT is built here around a made-up output of the shared
address. The real spend is proven on regtest in tests/test_tx.py.
"""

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
import uol_musig  # noqa: E402
import uol_musig_psbt  # noqa: E402
import uol_psbt  # noqa: E402

A = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
B = "test test test test test test test test test test test junk"
C = "legal winner thank year wave sausage worth useful legal winner thank yellow"
CHAIN = "btc-regtest"
TO = "bcrt1q6rz28mcfaxtmd6v789l9rrlrusdprr9pz3cppk"


def pubkey(m):
    return uol_crypto.derive_account(m, CHAIN, None)["public_key"]


def make_psbt(signers=(A, B), amount=100_000, pay=60_000):
    keys = [pubkey(m) for m in signers]
    shared = uol_musig.shared_key(CHAIN, keys)
    script = uol_btc.output_script(shared["address"], "regtest")
    tx = {"version": 2, "inputs": [{"txid_le": b"\x33" * 32, "vout": 0, "script_sig": b"", "sequence": 0xFFFFFFFD}],
          "outputs": [{"value": pay, "script": uol_btc.output_script(TO, "regtest")},
                      {"value": amount - pay - 1500, "script": script}], "locktime": 0}
    psbt = {"global": [(b"\x00", uol_psbt.serialize_tx(tx))], "tx": tx,
            "inputs": [[(bytes([uol_psbt.IN_WITNESS_UTXO]), uol_psbt._txout(amount, script))]],
            "outputs": [[], []]}
    uol_musig_psbt.add_participants(psbt, keys, script)
    return uol_psbt.encode(psbt), shared


def code(fn, *args):
    try:
        fn(*args)
    except ValueError as exc:
        return str(exc).split(":")[0]
    raise AssertionError("no refusal")


class AcrossMachines(unittest.TestCase):
    def setUp(self):
        self.state = tempfile.mkdtemp()
        os.environ["UOL_STATE_DIR"] = self.state
        self.addCleanup(shutil.rmtree, self.state, True)
        self.addCleanup(os.environ.pop, "UOL_STATE_DIR", None)

    def round(self, mnemonic, text, which, **extra):
        return uol_psbt.sign(mnemonic, CHAIN, text, dict({"musig": which}, **extra))

    def kept(self):
        return [os.path.join(self.state, "musig", f) for f in os.listdir(os.path.join(self.state, "musig"))]

    def test_two_signers_in_any_order_make_a_valid_key_path_spend(self):
        text, shared = make_psbt()
        one = self.round(B, text, "nonce")
        self.assertEqual((one["nonces_added"], one["ready_to_sign"]), (1, False))
        self.assertEqual(one["waiting_for"], [pubkey(A)])
        two = self.round(A, one["psbt"], "nonce")
        self.assertTrue(two["ready_to_sign"])
        self.assertEqual(len(self.kept()), 2)
        three = self.round(A, two["psbt"], "sign")
        self.assertEqual((three["complete"], three["waiting_for"]), (False, [pubkey(B)]))
        done = self.round(B, three["psbt"], "sign")
        self.assertTrue(done["complete"])
        self.assertEqual(self.kept(), [], "every secret nonce is erased once used")
        # the witness is one 64-byte Schnorr signature by the shared output key
        raw = bytes.fromhex(done["raw_tx"])
        tx = uol_psbt.parse_tx(raw)
        sig = raw[-(4 + 64):-4]
        digest = uol_btc.sighash_taproot(tx["version"], tx["locktime"], tx["inputs"],
                                         [(100_000, uol_btc.output_script(shared["address"], "regtest"))],
                                         tx["outputs"], 0)
        self.assertTrue(uol_crypto.schnorr_verify(bytes.fromhex(shared["output_key"]), digest, sig))
        self.assertEqual(done["fee"], "1500")

    def test_three_signers(self):
        text, _ = make_psbt((A, B, C))
        for m in (C, A, B):
            text = self.round(m, text, "nonce")["psbt"]
        for m in (B, C):
            text = self.round(m, text, "sign")["psbt"]
        self.assertTrue(self.round(A, text, "sign")["complete"])

    def test_the_secret_nonce_on_disk_is_sealed_and_private(self):
        text, _ = make_psbt()
        self.round(A, text, "nonce")
        (path,) = self.kept()
        self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o600)
        body = open(path).read()
        self.assertNotIn("secnonce", body)
        path = uol_crypto.derive_account(A, CHAIN, None)["path"]
        priv, _ = uol_crypto.bip32_derive(uol_crypto.mnemonic_to_seed(A), path)
        self.assertNotIn(priv.hex(), body)

    def test_round_two_waits_for_every_nonce(self):
        text, _ = make_psbt()
        one = self.round(A, text, "nonce")
        self.assertEqual(code(self.round, A, one["psbt"], "sign"), "UOL-MUSIG-005")

    def test_a_second_nonce_for_the_same_psbt_is_refused(self):
        text, _ = make_psbt()
        one = self.round(A, text, "nonce")
        self.assertEqual(code(self.round, A, one["psbt"], "nonce"), "UOL-MUSIG-005")

    def test_a_nonce_signs_once(self):
        text, _ = make_psbt()
        text = self.round(B, self.round(A, text, "nonce")["psbt"], "nonce")["psbt"]
        signed = self.round(A, text, "sign")
        # the same PSBT signed again by A: the partial signature is there, nothing to do
        again = self.round(A, signed["psbt"], "sign")
        self.assertEqual(again["partial_signatures_added"], 0)
        # the PSBT from before A signed, signed a second time: its nonce is gone
        self.assertEqual(code(self.round, A, text, "sign"), "UOL-MUSIG-006")

    def test_a_psbt_changed_between_rounds_is_refused_and_its_nonce_erased(self):
        text, _ = make_psbt()
        text = self.round(B, self.round(A, text, "nonce")["psbt"], "nonce")["psbt"]
        psbt = uol_psbt.decode(text)
        psbt["tx"]["outputs"][0]["value"] -= 1  # someone moved one satoshi
        psbt["tx"]["outputs"][1]["value"] += 1
        psbt["global"] = [(b"\x00", uol_psbt.serialize_tx(psbt["tx"]))]
        changed = uol_psbt.encode(psbt)
        self.assertEqual(code(self.round, A, changed, "sign"), "UOL-MUSIG-007")
        self.assertEqual(code(self.round, A, text, "sign"), "UOL-MUSIG-006")

    def test_a_key_that_is_not_a_participant_has_nothing_to_do(self):
        text, _ = make_psbt()
        self.assertEqual(code(self.round, C, text, "nonce"), "UOL-PSBT-005")

    def test_a_forged_partial_signature_is_named(self):
        text, _ = make_psbt()
        text = self.round(B, self.round(A, text, "nonce")["psbt"], "nonce")["psbt"]
        signed = uol_psbt.decode(self.round(A, text, "sign")["psbt"])
        entries = signed["inputs"][0]
        for i, (k, v) in enumerate(entries):
            if k[0] == uol_musig_psbt.IN_MUSIG2_PARTIAL_SIG:
                entries[i] = (k, bytes([v[0] ^ 1]) + v[1:])
        self.assertEqual(code(self.round, B, uol_psbt.encode(signed), "sign"), "UOL-MUSIG-001")

    def test_the_participants_must_be_the_sending_address(self):
        keys = [pubkey(A), pubkey(C)]
        script = uol_btc.output_script(uol_musig.shared_key(CHAIN, [pubkey(A), pubkey(B)])["address"], "regtest")
        psbt = {"inputs": [[]]}
        self.assertEqual(code(uol_musig_psbt.add_participants, psbt, keys, script), "UOL-MUSIG-004")
        self.assertEqual(code(self.round, A, make_psbt()[0], "both"), "UOL-PSBT-006")


if __name__ == "__main__":
    unittest.main()


class InParallel(unittest.TestCase):
    """Each signer fills their own copy; a combiner merges them (BIP-174)."""
    setUp = AcrossMachines.setUp
    round = AcrossMachines.round
    kept = AcrossMachines.kept


    def test_copies_signed_in_parallel_combine_and_finalise(self):
        text, _shared = make_psbt()
        a = self.round(A, text, "nonce")["psbt"]
        b = self.round(B, text, "nonce")["psbt"]
        both = uol_psbt.combine([a, b])
        self.assertFalse(both["complete"])
        a2 = self.round(A, both["psbt"], "sign")["psbt"]
        b2 = self.round(B, both["psbt"], "sign")["psbt"]
        done = uol_psbt.combine([b2, a2])
        self.assertTrue(done["complete"])
        self.assertTrue(done["raw_tx"])
        self.assertEqual(self.kept(), [])

    def test_the_same_copy_twice_is_harmless_and_conflicts_are_refused(self):
        text, _shared = make_psbt()
        a = self.round(A, text, "nonce")["psbt"]
        self.assertEqual(uol_psbt.decode(uol_psbt.combine([a, a])["psbt"]), uol_psbt.decode(a))
        # a second nonce for the same signer, made on another machine, conflicts
        other = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, other, True)
        os.environ["UOL_STATE_DIR"] = other
        a_again = uol_psbt.sign(A, CHAIN, text, {"musig": "nonce"})["psbt"]
        self.assertEqual(code(uol_psbt.combine, [a, a_again]), "UOL-PSBT-011")

    def test_copies_of_different_transactions_do_not_combine(self):
        one, _ = make_psbt()
        two, _ = make_psbt(pay=50_000)
        self.assertEqual(code(uol_psbt.combine, [one, two]), "UOL-PSBT-010")
        self.assertEqual(code(uol_psbt.combine, [one]), "UOL-PSBT-010")
        self.assertEqual(code(uol_psbt.combine, "not a list"), "UOL-PSBT-010")
