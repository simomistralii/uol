"""The Solidity ABI, encoded and decoded locally: contracts without an explorer.

The encodings are checked against the examples of the Solidity ABI
specification (tests/vectors/abi). Decoding is checked mostly for what it
refuses, since what it reads comes from a node.
"""

import json
import os
import sys
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "sidecar"))
import uol_abi  # noqa: E402
import uol_crypto  # noqa: E402

VECTORS = json.load(open(os.path.join(ROOT, "tests", "vectors", "abi", "solidity-spec.json")))
TOKEN = "0x70997970C51812dc3A010C7d01b50e0d17dc79C8"
URLS = ["http://127.0.0.1:8545"]


def word(n):
    return (n % (1 << 256)).to_bytes(32, "big")


def code(fn, *args, **kwargs):
    try:
        fn(*args, **kwargs)
    except uol_abi.AbiError as exc:
        return exc.code
    raise AssertionError("no refusal")


class Encoding(unittest.TestCase):
    def test_the_specification_examples(self):
        for case in VECTORS["cases"]:
            self.assertEqual(uol_abi.calldata(case["signature"], case["args"]), case["calldata"], case["signature"])

    def test_and_they_decode_back(self):
        for case in VECTORS["cases"]:
            sig = uol_abi.parse_signature(case["signature"])
            values = uol_abi.decode([t for t, _, _ in sig.inputs], bytes.fromhex(case["calldata"][10:]))
            self.assertEqual(uol_abi.calldata(case["signature"], values), case["calldata"])

    def test_erc20_transfer(self):
        data = uol_abi.calldata("transfer(address to, uint256 amount)", [TOKEN, "1000000000000000000"])
        self.assertEqual(data[:10], "0xa9059cbb")
        self.assertEqual(data[10:], "00" * 12 + TOKEN[2:].lower() + "0de0b6b3a7640000".rjust(64, "0"))

    def test_numbers_as_ints_decimal_strings_or_hex(self):
        a = uol_abi.calldata("f(uint256)", [255])
        self.assertEqual(a, uol_abi.calldata("f(uint256)", ["255"]))
        self.assertEqual(a, uol_abi.calldata("f(uint256)", ["0xff"]))
        self.assertTrue(uol_abi.calldata("f(int8)", [-1]).endswith("ff" * 32))

    def test_what_does_not_fit_is_refused(self):
        self.assertEqual(code(uol_abi.calldata, "f(uint8)", [256]), "UOL-ABI-002")
        self.assertEqual(code(uol_abi.calldata, "f(uint256)", [-1]), "UOL-ABI-002")
        self.assertEqual(code(uol_abi.calldata, "f(int8)", [128]), "UOL-ABI-002")
        self.assertEqual(code(uol_abi.calldata, "f(bool)", [1]), "UOL-ABI-002")
        self.assertEqual(code(uol_abi.calldata, "f(uint256)", [True]), "UOL-ABI-002")
        self.assertEqual(code(uol_abi.calldata, "f(bytes4)", ["0x0102"]), "UOL-ABI-002")
        self.assertEqual(code(uol_abi.calldata, "f(uint8[2])", [[1]]), "UOL-ABI-002")
        self.assertEqual(code(uol_abi.calldata, "f(uint8,uint8)", [1]), "UOL-ABI-002")
        self.assertEqual(code(uol_abi.calldata, "f(uint256)", ["1.5"]), "UOL-ABI-002")

    def test_an_address_in_calldata_needs_its_checksum(self):
        # it can be where money goes, as in transfer(to, amount)
        self.assertEqual(code(uol_abi.calldata, "transfer(address,uint256)", [TOKEN.lower(), 1]), "UOL-ABI-002")
        bad = TOKEN[:-1] + ("8" if TOKEN[-1] != "8" else "9")
        self.assertEqual(code(uol_abi.calldata, "transfer(address,uint256)", [bad, 1]), "UOL-ABI-002")

    def test_a_tuple_takes_a_list_or_a_map_of_its_names(self):
        sig = "f((uint8 a, bool b) x)"
        self.assertEqual(uol_abi.calldata(sig, [[1, True]]), uol_abi.calldata(sig, [{"a": 1, "b": True}]))
        self.assertEqual(code(uol_abi.calldata, sig, [{"a": 1}]), "UOL-ABI-002")


class Signatures(unittest.TestCase):
    def test_the_forms_found_in_source_and_abis(self):
        for text, canonical in (
            ("balanceOf(address)", "balanceOf(address)"),
            ("function balanceOf(address owner) external view returns (uint256)", "balanceOf(address)"),
            ("f(uint, int, bytes memory b, string calldata s)", "f(uint256,int256,bytes,string)"),
            ("g(tuple(uint8, address)[] xs, (bool, bytes32[2]) y)", "g((uint8,address)[],(bool,bytes32[2]))"),
            ("pay(address payable to)", "pay(address)"),
        ):
            self.assertEqual(uol_abi.parse_signature(text).canonical(), canonical)

    def test_the_selector_and_the_topic(self):
        self.assertEqual(uol_abi.parse_signature("transfer(address,uint256)").selector().hex(), "a9059cbb")
        topic = uol_abi.parse_signature("event Transfer(address indexed from, address indexed to, uint256 value)").topic()
        self.assertEqual(topic.hex(), "ddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef")

    def test_what_is_refused(self):
        for text in ("", "f(", "f(uint7)", "f(uint264)", "f(bytes0)", "f(bytes33)", "f(fixed128x18)", "f(function)",
                     "f(widget)", "f(uint256[0])", "f(uint256[99999])", "f() banana", "f(uint8 indexed x)",
                     "event E(uint8 indexed a, uint8 indexed b, uint8 indexed c, uint8 indexed d)",
                     "event E(uint8) returns (bool)", "f(" + "(" * 20 + "uint8" + ")" * 20 + ")",
                     "f(uint8" + "[]" * 20 + ")"):
            self.assertEqual(code(uol_abi.parse_signature, text), "UOL-ABI-001", text)

    def test_a_read_must_say_what_it_returns(self):
        self.assertEqual(code(uol_abi.decode_result, "balanceOf(address)", "0x" + "00" * 32), "UOL-ABI-001")


class Decoding(unittest.TestCase):
    """What a node answers is outside bytes: strict, bounded, or refused."""

    def test_named_outputs_become_a_map(self):
        data = (word(42) + bytes(12) + bytes.fromhex(TOKEN[2:])).hex()
        out = uol_abi.decode_result("bump(uint256) returns (uint256 next, address by)", data)
        self.assertEqual(out, {"next": "42", "by": TOKEN})
        self.assertEqual(uol_abi.decode_result("f() returns (uint256)", word(7).hex()), "7")
        self.assertEqual(uol_abi.decode_result("f() returns (uint8, bool)", (word(7) + word(1)).hex()), ["7", True])

    def test_big_numbers_are_exact(self):
        big = (1 << 256) - 1
        self.assertEqual(uol_abi.decode_result("f() returns (uint256)", word(big).hex()), str(big))
        self.assertEqual(uol_abi.decode_result("f() returns (int256)", word(-5).hex()), "-5")

    def test_dirty_bits_are_refused(self):
        for sig, data in (
            ("f() returns (uint8)", word(256)),
            ("f() returns (int8)", word(200)),
            ("f() returns (bool)", word(2)),
            ("f() returns (address)", word(1 << 160)),
            ("f() returns (bytes2)", bytes.fromhex("aabbcc") + bytes(29)),
        ):
            self.assertEqual(code(uol_abi.decode_result, sig, data.hex()), "UOL-ABI-003", sig)

    def test_offsets_and_lengths_are_bounded_by_the_data(self):
        for data in (
            word(64),                               # offset past the end
            word(32) + word(1 << 200),              # a length far past the end
            word(32) + word(5) + b"abc",            # a string cut short
            word(32) + word(1 << 64),               # an array too long to fit
            b"",                                    # nothing at all
        ):
            for t in ("string", "uint256[]"):
                self.assertEqual(code(uol_abi.decode_result, "f() returns (%s)" % t, data.hex()), "UOL-ABI-003",
                                 (t, data.hex()))

    def test_a_string_must_be_utf8(self):
        data = word(32) + word(2) + b"\xff\xfe" + bytes(30)
        self.assertEqual(code(uol_abi.decode_result, "f() returns (string)", data.hex()), "UOL-ABI-003")

    def test_shared_offsets_cannot_blow_up(self):
        # every element points at the same 1000-element array: refused once the
        # values add up, instead of decoding a million of them
        inner = word(1000) + word(0) * 1000
        outer = word(32) + word(1000) + b"".join(word(32 * 1000) for _ in range(1000)) + inner
        self.assertEqual(code(uol_abi.decode_result, "f() returns (uint8[][])", outer.hex()), "UOL-ABI-003")

    def test_revert_reasons(self):
        err = "0x08c379a0" + (word(32) + word(4) + b"zero" + bytes(28)).hex()
        self.assertEqual(uol_abi.revert_reason(err), "Error('zero')")
        self.assertEqual(uol_abi.revert_reason("0x4e487b71" + word(0x11).hex()),
                         "Panic(0x11: arithmetic overflow or underflow)")
        self.assertEqual(uol_abi.revert_reason("0x12345678"), "custom error with selector 0x12345678")
        self.assertEqual(uol_abi.revert_reason(None), "no reason given")
        self.assertEqual(uol_abi.revert_reason("0x08c379a0" + word(999).hex()), "a malformed revert reason")


class Logs(unittest.TestCase):
    SIG = uol_abi.parse_signature("event Transfer(address indexed from, address indexed to, uint256 value)")

    def log(self, value=5, topics=None):
        return {"address": TOKEN, "topics": topics or ["0x" + self.SIG.topic().hex(), "0x" + word(1).hex(),
                                                       "0x" + (bytes(12) + bytes.fromhex(TOKEN[2:])).hex()],
                "data": "0x" + word(value).hex(), "blockNumber": "0x7", "logIndex": "0x0",
                "transactionHash": "0x" + "ab" * 32}

    def test_a_transfer_log(self):
        log = self.log()
        args = uol_abi.decode_log(self.SIG, log["topics"], log["data"])
        self.assertEqual(args, {"from": "0x0000000000000000000000000000000000000001", "to": TOKEN, "value": "5"})

    def test_another_event_or_a_wrong_shape_is_refused(self):
        other = ["0x" + "11" * 32] + self.log()["topics"][1:]
        self.assertEqual(code(uol_abi.decode_log, self.SIG, other, "0x" + word(5).hex()), "UOL-ABI-003")
        self.assertEqual(code(uol_abi.decode_log, self.SIG, self.log()["topics"][:2], "0x" + word(5).hex()),
                         "UOL-ABI-003")
        self.assertEqual(code(uol_abi.decode_log, self.SIG, ["0x12"] + self.log()["topics"][1:], "0x"), "UOL-ABI-003")

    def test_an_indexed_string_is_only_its_hash(self):
        sig = uol_abi.parse_signature("event Named(string indexed name)")
        h = uol_crypto.keccak256(b"alice")
        args = uol_abi.decode_log(sig, ["0x" + sig.topic().hex(), "0x" + h.hex()], "0x")
        self.assertEqual(args, {"name": {"hash": "0x" + h.hex()}})


class AbiFiles(unittest.TestCase):
    """`<abi>:<name>`: a standard ABI registry-lab ships, or a JSON file."""

    def setUp(self):
        import tempfile
        self.dir = tempfile.mkdtemp()
        self.addCleanup(__import__("shutil").rmtree, self.dir, True)

    def write(self, name, doc):
        path = os.path.join(self.dir, name)
        with open(path, "w") as fh:
            fh.write(doc if isinstance(doc, str) else json.dumps(doc))
        return path

    def test_the_standard_abis(self):
        sig = uol_abi.parse_signature("erc20:balanceOf", "function")
        self.assertEqual((sig.canonical(), [t.canonical() for t, _, _ in sig.outputs]), ("balanceOf(address)", ["uint256"]))
        self.assertEqual(uol_abi.calldata("erc20:transfer", [TOKEN, 5]),
                         uol_abi.calldata("transfer(address,uint256)", [TOKEN, 5]))
        event = uol_abi.parse_signature("erc20:Transfer", "event")
        self.assertEqual(event.topic(), Logs.SIG.topic())
        self.assertEqual([ix for _, _, ix in event.inputs], [True, True, False])

    def test_an_overloaded_name_takes_its_types(self):
        self.assertEqual(code(uol_abi.parse_signature, "erc721:safeTransferFrom", "function"), "UOL-ABI-001")
        sig = uol_abi.parse_signature("erc721:safeTransferFrom(address,address,uint256)", "function")
        self.assertEqual(sig.canonical(), "safeTransferFrom(address,address,uint256)")
        self.assertEqual(code(uol_abi.parse_signature, "erc721:safeTransferFrom(uint8)", "function"), "UOL-ABI-007")

    def test_a_foundry_artifact_or_a_plain_list(self):
        entries = [
            {"type": "function", "name": "get", "stateMutability": "view",
             "inputs": [{"name": "who", "type": "address"}],
             "outputs": [{"name": "pos", "type": "tuple", "internalType": "struct P",
                          "components": [{"name": "x", "type": "int256"}, {"name": "tags", "type": "string[]"}]}]},
            {"type": "event", "name": "Moved", "anonymous": False,
             "inputs": [{"name": "who", "type": "address", "indexed": True}, {"name": "", "type": "int256"}]},
            {"type": "constructor", "inputs": []},
        ]
        for path in (self.write("Thing.json", {"abi": entries, "bytecode": {"object": "0x"}}),
                     self.write("list.json", entries)):
            sig = uol_abi.parse_signature(path + ":get", "function")
            self.assertEqual(sig.canonical(), "get(address)")
            data = (word(32) + word(-3) + word(64) + word(1) + word(32) + word(2) + b"hi" + bytes(30)).hex()
            self.assertEqual(uol_abi.decode_result(path + ":get", data), {"x": "-3", "tags": ["hi"]})
            self.assertEqual(uol_abi.parse_signature(path + ":Moved", "event").canonical(), "Moved(address,int256)")

    def test_what_is_refused(self):
        self.assertEqual(code(uol_abi.parse_signature, "token:balanceOf"), "UOL-ABI-007")
        self.assertEqual(code(uol_abi.parse_signature, os.path.join(self.dir, "missing.json") + ":f"), "UOL-ABI-007")
        self.assertEqual(code(uol_abi.parse_signature, self.write("bad.json", "{not json") + ":f"), "UOL-ABI-007")
        self.assertEqual(code(uol_abi.parse_signature, self.write("obj.json", {"bytecode": "0x"}) + ":f"), "UOL-ABI-007")
        self.assertEqual(code(uol_abi.parse_signature, "erc20:Transfer", "function"), "UOL-ABI-007")
        odd = self.write("odd.json", [{"type": "function", "name": "f", "inputs": [{"name": "a", "type": "widget"}]}])
        self.assertEqual(code(uol_abi.parse_signature, odd + ":f"), "UOL-ABI-001")
        with mock.patch.object(uol_abi, "MAX_ABI_FILE", 10):
            self.assertEqual(code(uol_abi.parse_signature, self.write("big.json", [{}] * 10) + ":f"), "UOL-ABI-007")


class AgainstANode(unittest.TestCase):
    """read() and events() with the node replaced: what is asked, and what is believed."""

    def setUp(self):
        self.asked = []
        patches = [mock.patch("uol_rpc.check_network", return_value="devnet"),
                   mock.patch.object(uol_abi, "_node_call", side_effect=self.answer)]
        for p in patches:
            p.start()
            self.addCleanup(p.stop)
        self.logs = []

    def answer(self, chain, urls, method, params, timeout, network):
        self.asked.append((method, params))
        if method == "eth_call":
            return {"result": "0x" + (word(42) + bytes(12) + bytes.fromhex(TOKEN[2:])).hex(), "source": urls[0]}
        if method == "eth_blockNumber":
            return {"result": "0x64", "source": urls[0]}
        return {"result": self.logs, "source": urls[0]}

    def test_read_sends_the_calldata_and_decodes_the_answer(self):
        out = uol_abi.read("eth-devnet", URLS, TOKEN, "bump(uint256) returns (uint256 next, address by)", [41])
        self.assertEqual(out["value"], {"next": "42", "by": TOKEN})
        method, params = self.asked[-1]
        self.assertEqual(method, "eth_call")
        self.assertEqual(params[0], {"to": TOKEN, "data": uol_abi.calldata("bump(uint256)", [41])})

    def test_a_read_accepts_an_address_in_any_case(self):
        out = uol_abi.read("eth-devnet", URLS, TOKEN.lower(), "f(address) returns (uint256 n, address a)",
                           [TOKEN.lower()])
        self.assertEqual(out["value"]["n"], "42")

    def test_events_are_decoded_and_checked(self):
        log = Logs.log(Logs())
        self.logs = [log]
        sig = "event Transfer(address indexed from, address indexed to, uint256 value)"
        out = uol_abi.events("eth-devnet", URLS, TOKEN, sig, 0, "latest")
        self.assertEqual((out["from"], out["to"]), (0, 100))
        self.assertEqual(out["events"][0]["args"]["value"], "5")
        self.assertEqual(self.asked[-1][1][0]["topics"], ["0x" + Logs.SIG.topic().hex()])
        # a log of another contract, or from outside the range, is the node's error, not data
        self.logs = [dict(log, address="0x" + "11" * 20)]
        self.assertEqual(code(uol_abi.events, "eth-devnet", URLS, TOKEN, sig, 0, 100), "UOL-ABI-003")
        self.logs = [dict(log, blockNumber="0x999")]
        self.assertEqual(code(uol_abi.events, "eth-devnet", URLS, TOKEN, sig, 0, 100), "UOL-ABI-003")
        # a removed log (a reorg) is left out
        self.logs = [dict(log, removed=True)]
        self.assertEqual(uol_abi.events("eth-devnet", URLS, TOKEN, sig, 0, 100)["events"], [])

    def test_ranges_are_bounded(self):
        sig = "event E(uint256 v)"
        self.assertEqual(code(uol_abi.events, "eth-devnet", URLS, TOKEN, sig, 0, uol_abi.MAX_BLOCK_RANGE),
                         "UOL-ABI-006")
        self.assertEqual(code(uol_abi.events, "eth-devnet", URLS, TOKEN, sig, 10, 5), "UOL-ABI-002")
        self.logs = [Logs.log(Logs())] * (uol_abi.MAX_LOGS + 1)
        self.assertEqual(code(uol_abi.events, "eth-devnet", URLS, TOKEN, sig, 0, 10), "UOL-ABI-006")

    def test_only_evm_chains(self):
        self.assertEqual(code(uol_abi.read, "btc-regtest", URLS, TOKEN, "f() returns (bool)", []), "UOL-ABI-005")
        self.assertEqual(code(uol_abi.events, "sol-devnet", URLS, TOKEN, "event E()", 0, 1), "UOL-ABI-005")


if __name__ == "__main__":
    unittest.main()
