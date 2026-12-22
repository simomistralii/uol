"""The agents that ship with UOL, run as a user runs them: one process per run.

A fake Bitcoin node serves a chain the test rewrites between runs, so the reorg
guardian's memory is exercised across processes: the first run keeps the tip,
the next finds no reorganisation, a three-block reorganisation is an alert, and
a memory file that is not the agent's is refused rather than overwritten. The
same guardian against bitcoind's own reorganisation is in test_tx.
"""

from __future__ import annotations

import hashlib
import http.server
import json
import os
import socketserver
import subprocess
import tempfile
import threading
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BINARY = next((os.path.join(ROOT, "target", p, "uol") for p in ("release", "debug")
               if os.path.exists(os.path.join(ROOT, "target", p, "uol"))), None)


class Chain:
    """Block hashes by height; a fork replaces the top blocks with others."""

    def __init__(self, height):
        self.hashes = [self.make("main", h) for h in range(height + 1)]

    @staticmethod
    def make(branch, h):
        return hashlib.sha256(("%s:%d" % (branch, h)).encode()).hexdigest()

    def fork(self, depth, grow, branch):
        base = len(self.hashes) - depth
        self.hashes = self.hashes[:base] + [self.make(branch, h) for h in range(base, base + depth + grow)]

    def mine(self, n):
        top = len(self.hashes)
        self.hashes += [self.make("main", h) for h in range(top, top + n)]


class Node(http.server.BaseHTTPRequestHandler):
    chain = None

    def log_message(self, *args):
        pass

    def do_POST(self):
        req = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        method, params = req["method"], req.get("params") or []
        hashes = Node.chain.hashes
        result, error = None, None
        if method == "getblockcount":
            result = len(hashes) - 1
        elif method == "getblockhash":
            result = hashes[params[0]]
        elif method == "getbestblockhash":
            result = hashes[-1]
        elif method == "getblockchaininfo":
            result = {"chain": "regtest", "blocks": len(hashes) - 1, "headers": len(hashes) - 1,
                      "bestblockhash": hashes[-1], "initialblockdownload": False}
        else:
            error = {"code": -32601, "message": "Method not found"}
        raw = json.dumps({"jsonrpc": "2.0", "id": req.get("id"), "result": result, "error": error}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)


class Server(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True


@unittest.skipUnless(BINARY, "build first: cargo build --release")
class ReorgGuardian(unittest.TestCase):
    def setUp(self):
        Node.chain = Chain(150)
        self.server = Server(("127.0.0.1", 0), Node)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.state = tempfile.mkdtemp()
        with open(os.path.join(ROOT, "examples", "reorg_guardian.uol"), encoding="utf-8") as fh:
            src = fh.read()
        self.program = os.path.join(self.state, "guardian.uol")
        with open(self.program, "w", encoding="utf-8") as fh:
            fh.write(src.replace("127.0.0.1:18443", "127.0.0.1:%d" % self.server.server_address[1]))

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()

    def run_guardian(self, ok=True):
        env = dict(os.environ, UOL_STATE_DIR=self.state)
        proc = subprocess.run([BINARY, "run", self.program], capture_output=True, text=True, cwd=ROOT,
                              timeout=120, env=env)
        if ok:
            self.assertEqual(proc.returncode, 0, proc.stderr)
        return proc.stdout + proc.stderr

    def test_runs_keep_the_tip_and_a_three_block_reorg_is_an_alert(self):
        self.assertIn("first run: tip 150 kept for next time", self.run_guardian())
        Node.chain.mine(2)
        self.assertIn("no reorg of 3 blocks or more; tip 152", self.run_guardian())
        Node.chain.fork(2, 1, "a")  # two blocks replaced: below the threshold
        self.assertIn("no reorg of 3 blocks or more; tip 153", self.run_guardian())
        Node.chain.fork(3, 1, "b")
        self.assertIn("ALERT: reorg of 3 block(s) on btc-regtest", self.run_guardian())
        # the alert is not repeated: the tip it saw is the one kept
        self.assertIn("no reorg of 3 blocks or more", self.run_guardian())
        files = os.listdir(os.path.join(self.state, "agents"))
        self.assertEqual(len(files), 1)
        path = os.path.join(self.state, "agents", files[0])
        self.assertEqual(os.stat(path).st_mode & 0o777, 0o600)
        with open(path) as fh:
            kept = json.load(fh)
        self.assertEqual((kept["version"], kept["agent"]), (1, "reorg_guardian"))
        self.assertEqual(kept["memory"]["tip:btc-regtest"]["hash"], Node.chain.hashes[-1])

    def test_a_reorg_deeper_than_the_window_is_an_alert(self):
        self.run_guardian()
        Node.chain.fork(20, 1, "deep")
        self.assertIn("ALERT: reorg of", self.run_guardian())

    def test_a_memory_file_that_is_not_the_agents_is_refused(self):
        self.run_guardian()
        agents = os.path.join(self.state, "agents")
        path = os.path.join(agents, os.listdir(agents)[0])
        with open(path, "w") as fh:
            json.dump({"version": 1, "agent": "someone_else", "memory": {}}, fh)
        out = self.run_guardian()
        self.assertIn("the guardian did not finish", out)
        self.assertIn("UOL-AGENT-012", out)
        with open(path) as fh:
            self.assertEqual(json.load(fh)["agent"], "someone_else", "the file was overwritten")


class EvmNode(http.server.BaseHTTPRequestHandler):
    nonces = {}
    balances = {}
    txs = {}
    asked = []

    def log_message(self, *args):
        pass

    def do_POST(self):
        req = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        method, params = req["method"], req.get("params") or []
        EvmNode.asked.append(method)
        answers = {"eth_chainId": hex(31337), "net_version": "31337", "eth_blockNumber": hex(100),
                   "eth_getCode": "0x", "web3_clientVersion": "fake/0"}
        if method == "eth_getTransactionCount":
            result, error = hex(EvmNode.nonces.get(params[0].lower(), 0)), None
        elif method == "eth_getTransactionByHash":
            result, error = EvmNode.txs.get(params[0]), None
        elif method == "eth_getBalance":
            result, error = hex(EvmNode.balances.get(params[0].lower(), 0)), None
        elif method in answers:
            result, error = answers[method], None
        else:
            result, error = None, {"code": -32601, "message": "Method not found"}
        raw = json.dumps({"jsonrpc": "2.0", "id": req.get("id"), "result": result, "error": error}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)


@unittest.skipUnless(BINARY, "build first: cargo build --release")
class PqcMigrator(unittest.TestCase):
    A = "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266"
    B = "0x70997970C51812dc3A010C7d01b50e0d17dc79C8"

    def setUp(self):
        EvmNode.nonces = {self.A.lower(): 3}
        self.server = Server(("127.0.0.1", 0), EvmNode)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.state = tempfile.mkdtemp()
        with open(os.path.join(ROOT, "examples", "pqc_migrator.uol"), encoding="utf-8") as fh:
            src = fh.read()
        self.program = os.path.join(self.state, "pqc.uol")
        with open(self.program, "w", encoding="utf-8") as fh:
            fh.write(src.replace("127.0.0.1:8545", "127.0.0.1:%d" % self.server.server_address[1]))

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()

    def run_migrator(self):
        env = dict(os.environ, UOL_STATE_DIR=self.state)
        proc = subprocess.run([BINARY, "run", self.program], capture_output=True, text=True, cwd=ROOT,
                              timeout=120, env=env)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        return proc.stdout

    def test_an_address_that_starts_sending_is_reported_newly_exposed(self):
        out = self.run_migrator()
        self.assertIn("1 exposed, 1 not seen, 0 unknown", out)
        self.assertIn("exposed: %s (it has sent 3 transaction(s)" % self.A, out)
        self.assertIn("1. Move what the 1 exposed address(es) hold", out)
        self.assertNotIn("exposed since the last run", out)
        EvmNode.nonces[self.B.lower()] = 1
        out = self.run_migrator()
        self.assertIn("2 exposed, 0 not seen", out)
        self.assertIn("exposed since the last run: %s" % self.B, out)
        # once said, it is not said again
        self.assertNotIn("exposed since the last run", self.run_migrator())
        # nothing that writes was asked of the node
        self.assertFalse([m for m in EvmNode.asked if "send" in m.lower()], EvmNode.asked)


@unittest.skipUnless(BINARY, "build first: cargo build --release")
class Watch(unittest.TestCase):
    ADDRESS = "0x9858EfFD232B4033E47d90003D41EC34EcaEda94"

    def setUp(self):
        EvmNode.balances = {self.ADDRESS.lower(): 10 ** 18}
        EvmNode.asked = []
        self.server = Server(("127.0.0.1", 0), EvmNode)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.state = tempfile.mkdtemp()
        port = self.server.server_address[1]
        src = ('mode read\nnode eth = rpc("http://127.0.0.1:%d") chain "eth-devnet" network "devnet"\n'
               'let r = spawn surveiller("%s", [eth])\n'
               'print(str(r["value"]["first_run"]) + " " + str(r["value"]["changes"]) + " " + r["value"]["changed"])\n'
               % (port, self.ADDRESS))
        self.program = os.path.join(self.state, "watch.uol")
        with open(self.program, "w", encoding="utf-8") as fh:
            fh.write(src)

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()

    def run_watch(self):
        env = dict(os.environ, UOL_STATE_DIR=self.state)
        proc = subprocess.run([BINARY, "run", self.program], capture_output=True, text=True, cwd=ROOT,
                              timeout=120, env=env)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        return proc.stdout.strip()

    def test_one_wake_per_change(self):
        self.assertEqual(self.run_watch(), "true 0")
        self.assertEqual(self.run_watch(), "false 0")
        EvmNode.balances[self.ADDRESS.lower()] = 25 * 10 ** 17
        self.assertEqual(self.run_watch(), "false 1 eth-devnet: 1 -> 2.5 ETH;")
        self.assertEqual(self.run_watch(), "false 0")
        self.assertFalse([m for m in EvmNode.asked if "send" in m.lower()], EvmNode.asked)


@unittest.skipUnless(BINARY, "build first: cargo build --release")
class AuditCurve(unittest.TestCase):
    def run_audit(self, state, src=None):
        path = os.path.join(ROOT, "examples", "audit_curve.uol")
        if src is not None:
            path = os.path.join(state, "audit.uol")
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(src)
        proc = subprocess.run([BINARY, "run", path], capture_output=True, text=True, cwd=ROOT, timeout=120,
                              env=dict(os.environ, UOL_STATE_DIR=state))
        self.assertEqual(proc.returncode, 0, proc.stderr)
        return proc.stdout.strip()

    def test_a_report_that_differs_from_the_last_run_is_an_alert(self):
        state = tempfile.mkdtemp()
        self.assertEqual(self.run_audit(state), "3 curve(s) pass, as on the last run")
        self.assertEqual(self.run_audit(state), "3 curve(s) pass, as on the last run")
        # what a release that changed p256's parameters would leave behind
        agents = os.path.join(state, "agents")
        path = os.path.join(agents, os.listdir(agents)[0])
        with open(path) as fh:
            kept = json.load(fh)
        kept["memory"]["report:p256"] = kept["memory"]["report:p256"].replace("bits: 128", "bits: 112")
        with open(path, "w") as fh:
            json.dump(kept, fh)
        self.assertEqual(self.run_audit(state), "ALERT: p256: its report differs from the last run's;")
        self.assertEqual(self.run_audit(state), "3 curve(s) pass, as on the last run")

    def test_a_curve_it_has_no_parameters_for_is_a_failed_run_not_a_pass(self):
        state = tempfile.mkdtemp()
        out = self.run_audit(state, 'mode audit\nlet r = spawn audit_curve(["secp256k1", "brainpool"])\n'
                                    'print(r["status"] + " " + r["error"]["message"])\n')
        self.assertTrue(out.startswith("failed "), out)
        self.assertIn("brainpool", out)


@unittest.skipUnless(BINARY, "build first: cargo build --release")
class DetectAttack(unittest.TestCase):
    SENDER = "0x9858effd232b4033e47d90003d41ec34ecaeda94"

    def tx(self, h, r, s, v="0x1", t="0x2"):
        return {"hash": h, "from": self.SENDER, "r": hex(r), "s": hex(s), "v": v, "type": t}

    def setUp(self):
        EvmNode.asked = []
        EvmNode.txs = {"0x" + "01" * 32: self.tx("0x" + "01" * 32, 5, 7),
                       "0x" + "02" * 32: self.tx("0x" + "02" * 32, 5, 9),
                       "0x" + "03" * 32: self.tx("0x" + "03" * 32, 6, 9, v="0x1b", t="0x0")}
        self.server = Server(("127.0.0.1", 0), EvmNode)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.state = tempfile.mkdtemp()
        txs = ", ".join('"%s"' % h for h in sorted(EvmNode.txs))
        src = ('mode read\nnode eth = rpc("http://127.0.0.1:%d") chain "eth-devnet" network "devnet"\n'
               'let r = spawn détecter_attaque(eth, [%s])\n'
               'print(str(r["value"]["alert"]) + " " + str(r["value"]["new"]) + " " + r["value"]["report"])\n'
               % (self.server.server_address[1], txs))
        self.program = os.path.join(self.state, "detect.uol")
        with open(self.program, "w", encoding="utf-8") as fh:
            fh.write(src)

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()

    def run_detect(self):
        proc = subprocess.run([BINARY, "run", self.program], capture_output=True, text=True, cwd=ROOT,
                              timeout=120, env=dict(os.environ, UOL_STATE_DIR=self.state))
        self.assertEqual(proc.returncode, 0, proc.stderr)
        return proc.stdout.strip()

    def test_a_reused_nonce_is_an_alert_reported_once(self):
        out = self.run_detect()
        self.assertTrue(out.startswith("true 2 critical: %s signed" % self.SENDER), out)
        self.assertIn("with the same ECDSA nonce", out)
        self.assertIn("high: 0x" + "03" * 32 + " has no chain id", out)
        # still an alert, but nothing new to report
        self.assertEqual(self.run_detect(), "true 0")
        self.assertFalse([m for m in EvmNode.asked if "send" in m.lower()], EvmNode.asked)


@unittest.skipUnless(BINARY, "build first: cargo build --release")
class ProposePatch(unittest.TestCase):
    def test_the_example_proposes_a_mode_and_writes_nothing(self):
        target = os.path.join(ROOT, "examples", "patch", "unchecked.uol")
        with open(target, encoding="utf-8") as fh:
            before = fh.read()
        proc = subprocess.run([BINARY, "run", os.path.join(ROOT, "examples", "propose_patch.uol")],
                              capture_output=True, text=True, cwd=ROOT, timeout=120)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(proc.stdout.splitlines()[0], "patched, first refusal UOL-MODE-001")
        self.assertIn("the patched program passes uol check; applied: false", proc.stdout)
        with open(target, encoding="utf-8") as fh:
            self.assertEqual(fh.read(), before)


if __name__ == "__main__":
    unittest.main()
