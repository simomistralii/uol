"""light_client in the language, against a beacon node that serves the consensus
specification's own light client vectors, and account_proof anchored on it.

The node here is a small HTTP server speaking the beacon REST API. What it
serves is checked by uol-signer, so a forged answer must be refused.
"""

from __future__ import annotations

import copy
import http.server
import json
import os
import subprocess
import sys
import tempfile
import threading
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "sidecar"))
BIN = os.path.join(ROOT, "target", "debug", "uol")
CASE = os.path.join(ROOT, "tests", "vectors", "light-client", "electra-light_client_sync_no_force_update.json")


def load_case():
    with open(CASE) as f:
        return json.load(f)


class Beacon(http.server.BaseHTTPRequestHandler):
    case = None
    tamper = None

    def log_message(self, *args):
        pass

    def answer(self, status, body):
        raw = json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self):
        case = Beacon.case
        updates = [s["update"] for s in case["steps"] if s["kind"] == "process_update"]
        if Beacon.tamper:
            updates = Beacon.tamper(copy.deepcopy(updates))
        if self.path == "/eth/v1/beacon/light_client/bootstrap/" + case["trusted_block_root"]:
            return self.answer(200, {"version": "electra", "data": case["bootstrap"]})
        if self.path.startswith("/eth/v1/beacon/light_client/updates?"):
            return self.answer(200, [{"version": "electra", "data": u} for u in updates])
        return self.answer(404, {"code": 404, "message": "not found"})


def program(port: int, root: str, case: dict) -> str:
    config = dict(case["config"], genesis_validators_root=case["genesis_validators_root"])
    return "\n".join([
        "mode read",
        'node beacon = rpc("http://127.0.0.1:%d") chain "beacon-devnet" network "devnet"' % port,
        'let lc = light_client(beacon, "%s", {"config": %s})' % (root, json.dumps(config)),
        'print("finalized " + lc["finalized"]["slot"] + " " + lc["finalized"]["block_root"])',
        'print("optimistic " + lc["optimistic"]["slot"] + " " + lc["optimistic"]["block_root"])',
        'print("updates " + lc["updates"])',
        "",
    ])


@unittest.skipUnless(os.path.exists(BIN), "build first: cargo build")
class LightClient(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        Beacon.case = load_case()
        cls.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Beacon)
        cls.port = cls.server.server_address[1]
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()

    def tearDown(self):
        Beacon.tamper = None

    def run_program(self, text):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "lc.uol")
            with open(path, "w") as f:
                f.write(text)
            return subprocess.run([BIN, "run", path], capture_output=True, text=True, cwd=ROOT, timeout=120)

    def test_a_light_client_follows_the_sync_committee_from_a_trusted_root(self):
        case = Beacon.case
        proc = self.run_program(program(self.port, case["trusted_block_root"], case))
        self.assertEqual(proc.returncode, 0, proc.stderr)
        want = [s for s in case["steps"] if s["kind"] == "process_update"][-1]["checks"]
        out = proc.stdout.strip().splitlines()
        self.assertEqual(out[0], "finalized %d %s" % (want["finalized_header"]["slot"], want["finalized_header"]["beacon_root"]))
        self.assertEqual(out[1], "optimistic %d %s" % (want["optimistic_header"]["slot"], want["optimistic_header"]["beacon_root"]))
        self.assertEqual(out[2], "updates 2")

    def refused(self, text, code):
        proc = self.run_program(text)
        self.assertNotEqual(proc.returncode, 0, proc.stdout)
        self.assertIn(code, proc.stderr + proc.stdout)

    def test_a_forged_update_or_another_root_is_refused(self):
        case = Beacon.case
        # a root the node has no bootstrap for
        other = "0x" + "11" * 32
        self.refused(program(self.port, other, case), "UOL-LC-009")

        def forge_signature(updates):
            # the same signers over another header: the attested header's proposer changed
            beacon = updates[0]["attested_header"]["beacon"]
            beacon["proposer_index"] = str(int(beacon["proposer_index"]) + 1)
            return updates
        Beacon.tamper = forge_signature
        self.refused(program(self.port, case["trusted_block_root"], case), "UOL-LC-006")

        def move_finality(updates):
            updates[0]["finalized_header"]["beacon"]["slot"] = str(int(updates[0]["finalized_header"]["beacon"]["slot"]) + 1)
            return updates
        Beacon.tamper = move_finality
        self.refused(program(self.port, case["trusted_block_root"], case), "UOL-LC-005")

    def test_light_client_is_for_beacon_nodes_and_mainnet_keeps_its_configuration(self):
        case = Beacon.case
        root = case["trusted_block_root"]
        self.refused("mode read\nnode eth = rpc(\"http://127.0.0.1:8545\") chain \"eth-devnet\" network \"devnet\"\n"
                     "let lc = light_client(eth, \"%s\")\n" % root, "UOL-LC-008")
        self.refused("mode read\nnode b = rpc(\"http://127.0.0.1:%d\") chain \"beacon-mainnet\" network \"mainnet\"\n"
                     "let lc = light_client(b, \"%s\", {\"config\": {}})\n" % (self.port, root), "UOL-LC-008")
        self.refused("mode read\nnode b = rpc(\"http://127.0.0.1:%d\") chain \"beacon-devnet\" network \"devnet\"\n"
                     "let lc = light_client(b, \"%s\")\n" % (self.port, root), "UOL-LC-008")
        self.refused("mode read\nnode b = rpc(\"http://127.0.0.1:%d\") chain \"beacon-devnet\" network \"devnet\"\n"
                     "let lc = light_client(b, \"0x1234\", {\"config\": {}})\n" % self.port, "UOL-LC-008")
        self.refused("mode audit\nnode b = rpc(\"http://127.0.0.1:%d\") chain \"beacon-devnet\" network \"devnet\"\n"
                     "let lc = light_client(b, \"%s\")\n" % (self.port, root), "UOL-MODE")


class Anchor(unittest.TestCase):
    """account_proof's side of the anchor: the node's block must be the verified one."""

    def test_an_anchored_proof_is_read_at_the_verified_block_and_refused_elsewhere(self):
        from unittest import mock
        import uol_mpt
        import uol_rpc

        calls = []
        block = {"number": "0x5", "hash": "0x" + "ab" * 32, "stateRoot": "0x" + "cd" * 32}

        def fake(chain, urls, method, params, timeout=5.0, network=None):
            calls.append((method, params))
            if method == "eth_getBlockByNumber":
                return {"result": block, "source": urls[0]}
            return {"result": {"accountProof": []}}

        anchor = {"block_number": "5", "block_hash": block["hash"], "state_root": "0x" + "ee" * 32}
        with mock.patch.object(uol_rpc, "call_with_fallback", fake), \
                mock.patch.object(uol_mpt, "header_hash", lambda blk: bytes.fromhex(blk["hash"][2:])):
            with self.assertRaises(ValueError) as ctx:
                uol_mpt.account_proof("eth-devnet", ["http://127.0.0.1:8545"], "0x" + "00" * 20, [], anchor=anchor)
            self.assertIn("UOL-PROOF-106", str(ctx.exception))
            self.assertEqual(calls[0], ("eth_getBlockByNumber", ["0x5", False]))
            block["number"] = None
            calls.clear()

            def none(chain, urls, method, params, timeout=5.0, network=None):
                return {"result": None, "source": urls[0]}
            with mock.patch.object(uol_rpc, "call_with_fallback", none):
                with self.assertRaises(ValueError) as ctx:
                    uol_mpt.account_proof("eth-devnet", ["http://127.0.0.1:8545"], "0x" + "00" * 20, [], anchor=anchor)
                self.assertIn("UOL-PROOF-106", str(ctx.exception))


if __name__ == "__main__":
    unittest.main()
