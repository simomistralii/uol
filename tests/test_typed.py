"""EIP-712 typed data: hashed by the EIP's own rules, refused when it would be
replayed on another chain or hand an approval to someone, and signed otherwise.

The EIP's own example (tests/vectors/eip712) is checked byte for byte: the
encoded type, the domain separator, the message's hash, the digest and the
signature. anvil's eth_signTypedData_v4 signs the same bytes in tests/test_tx.py.
"""

import copy
import json
import os
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "sidecar"))

import uol_crypto  # noqa: E402
import uol_rotate  # noqa: E402
import uol_typed as T  # noqa: E402

V = json.load(open(os.path.join(ROOT, "tests", "vectors", "eip712", "mail.json"), encoding="utf-8"))
J = "test test test test test test test test test test test junk"
BIN = os.path.join(ROOT, "target", "debug", "uol")
SPENDER = "0x70997970C51812dc3A010C7d01b50e0d17dc79C8"
TOKEN = "0x5FbDB2315678afecb367f032d93F642f64180aa3"


def code(fn, *args, **kw):
    try:
        fn(*args, **kw)
    except ValueError as exc:
        return str(exc).split(":")[0]
    raise AssertionError("no refusal")


def mail(chain_id=31337):
    d = copy.deepcopy(V["typed_data"])
    d["domain"]["chainId"] = chain_id
    return d


def permit(value, chain_id=31337):
    return {
        "types": {"Permit": [{"name": "owner", "type": "address"}, {"name": "spender", "type": "address"},
                             {"name": "value", "type": "uint256"}, {"name": "nonce", "type": "uint256"},
                             {"name": "deadline", "type": "uint256"}]},
        "primaryType": "Permit",
        "domain": {"name": "Token", "version": "1", "chainId": chain_id, "verifyingContract": TOKEN},
        "message": {"owner": "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266", "spender": SPENDER, "value": str(value),
                    "nonce": 0, "deadline": "1893456000"},
    }


class TheEipsExample(unittest.TestCase):
    def test_every_step_of_the_mail_example(self):
        t = T.Typed(V["typed_data"])
        self.assertEqual(t.encode_type("Mail"), V["encode_type"])
        self.assertEqual(t.domain_separator().hex(), V["domain_separator"])
        self.assertEqual(t.hash_struct("Mail", V["typed_data"]["message"]).hex(), V["hash_struct"])
        self.assertEqual(t.digest().hex(), V["digest"])
        r, s, rec = uol_crypto.ecdsa_sign_recoverable(uol_crypto.keccak256(b"cow"), t.digest())
        self.assertEqual((27 + rec, "%064x" % r, "%064x" % s), (V["v"], V["r"], V["s"]))

    def test_the_domain_type_is_inferred_when_left_out(self):
        d = copy.deepcopy(V["typed_data"])
        del d["types"]["EIP712Domain"]
        self.assertEqual(T.Typed(d).digest().hex(), V["digest"])

    def test_arrays_bytes_and_signed_integers(self):
        d = {"types": {"Box": [{"name": "items", "type": "uint8[]"}, {"name": "tag", "type": "bytes4"},
                               {"name": "blob", "type": "bytes"}, {"name": "delta", "type": "int16"},
                               {"name": "ok", "type": "bool"}]},
             "primaryType": "Box", "domain": {"chainId": 31337},
             "message": {"items": [1, 2, 3], "tag": "0x01020304", "blob": "0xdead", "delta": -5, "ok": True}}
        t = T.Typed(d)
        k = uol_crypto.keccak256
        enc = t.type_hash("Box") + k(b"".join(i.to_bytes(32, "big") for i in (1, 2, 3))) + \
            bytes.fromhex("01020304").ljust(32, b"\0") + k(bytes.fromhex("dead")) + \
            ((-5) % (1 << 256)).to_bytes(32, "big") + (1).to_bytes(32, "big")
        self.assertEqual(t.hash_struct("Box", d["message"]), k(enc))
        self.assertEqual(t.encode_type("Box"), "Box(uint8[] items,bytes4 tag,bytes blob,int16 delta,bool ok)")


class Signing(unittest.TestCase):
    def test_a_message_for_this_chain_is_signed_and_recovers_to_the_key(self):
        out = T.sign(J, "eth-devnet", mail())
        self.assertEqual((out["scheme"], out["primary_type"], out["approval"], out["blind"]),
                         ("eip712", "Mail", False, False))
        sig = bytes.fromhex(out["signature"][2:])
        q = uol_rotate._recover(bytes.fromhex(out["digest"][2:]), int.from_bytes(sig[:32], "big"),
                                int.from_bytes(sig[32:64], "big"), sig[64] - 27)
        raw = q[0].to_bytes(32, "big") + q[1].to_bytes(32, "big")
        self.assertEqual("0x" + uol_crypto.keccak256(raw)[-20:].hex(), out["address"].lower())

    def test_another_chain_or_none_is_refused(self):
        self.assertEqual(code(T.sign, J, "eth-devnet", mail(1)), "UOL-TYPED-002", "mainnet's id")
        self.assertEqual(code(T.sign, J, "eth-devnet", mail(11155111)), "UOL-TYPED-002", "a testnet's id on a devnet")
        self.assertEqual(code(T.sign, J, "eth-sepolia", mail(97)), "UOL-TYPED-002", "BNB's testnet id")
        self.assertEqual(code(T.sign, J, "eth-sepolia", mail(17000)), "UOL-TYPED-002", "Holesky's id on Sepolia")
        self.assertEqual(code(T.sign, J, "bnb-testnet", mail(11155111)), "UOL-TYPED-002")
        self.assertEqual(T.sign(J, "bnb-testnet", mail(97))["domain_chainId"], 97)
        no_id = mail()
        del no_id["domain"]["chainId"]
        self.assertEqual(code(T.sign, J, "eth-devnet", no_id), "UOL-TYPED-002")
        self.assertEqual(T.sign(J, "eth-sepolia", mail(11155111))["domain_chainId"], 11155111)
        self.assertEqual(code(T.sign, J, "sol-devnet", mail()), "UOL-TYPED-001")

    def test_a_permit_needs_the_program_to_say_so_and_unlimited_twice(self):
        self.assertEqual(code(T.sign, J, "eth-devnet", permit(1000)), "UOL-TYPED-003")
        out = T.sign(J, "eth-devnet", permit(1000), {"approval": True})
        self.assertEqual((out["approval"], out["spender"], out["amount"], out["deadline"]),
                         (True, SPENDER, "1000", "1893456000"))
        self.assertEqual(code(T.sign, J, "eth-devnet", permit(2 ** 256 - 1), {"approval": True}), "UOL-APPROVE-001")
        self.assertTrue(T.sign(J, "eth-devnet", permit(2 ** 256 - 1), {"approval": True,
                                                                         "unlimited_approval": True})["approval"])
        order = mail()
        order["primaryType"] = "OrderComponents"
        order["types"]["OrderComponents"] = order["types"].pop("Mail")
        self.assertEqual(code(T.sign, J, "eth-devnet", order), "UOL-TYPED-003")

    def test_malformed_typed_data_is_refused(self):
        bad = []
        d = mail(); d["message"]["contents"] = 5; bad.append(d)
        d = mail(); d["message"]["extra"] = "x"; bad.append(d)
        d = mail(); del d["message"]["to"]; bad.append(d)
        d = mail(); d["message"]["from"]["wallet"] = "0x123"; bad.append(d)
        d = mail(); d["types"]["Person"].append({"name": "age", "type": "uint7"}); bad.append(d)
        d = mail(); d["types"]["Person"].append({"name": "x", "type": "Unknown"}); bad.append(d)
        d = mail(); d["primaryType"] = "Nope"; bad.append(d)
        d = mail(); d["types"]["Person"].append({"name": "name", "type": "string"}); bad.append(d)
        bad.append({"types": {}, "message": {}})
        for d in bad:
            self.assertEqual(code(T.sign, J, "eth-devnet", d), "UOL-TYPED-001", d)
        loop = mail()
        loop["types"]["Person"].append({"name": "self", "type": "Person"})
        loop["message"]["from"]["self"] = {}
        self.assertEqual(code(T.sign, J, "eth-devnet", loop), "UOL-TYPED-001")


@unittest.skipUnless(os.path.exists(BIN), "build first: cargo build")
class FromAProgram(unittest.TestCase):
    def run_program(self, typed):
        src = """mode sign
secure {
  @secret let phrase = "%s"
  let out = sign(phrase, "eth-devnet", {"typed_data": %s})
  print(out["scheme"] + " " + out["signature"])
}
""" % (J, json.dumps(typed))
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "t.uol")
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(src)
            return subprocess.run([BIN, "run", path], capture_output=True, text=True, timeout=60)

    def test_sign_with_typed_data_in_a_uol_program(self):
        out = self.run_program(mail())
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertEqual(out.stdout.strip(), "eip712 " + T.sign(J, "eth-devnet", mail())["signature"])
        refused = self.run_program(permit(5))
        self.assertEqual(refused.returncode, 1)
        self.assertIn("UOL-TYPED-003", refused.stderr)


if __name__ == "__main__":
    unittest.main()
