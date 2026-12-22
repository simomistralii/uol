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


if __name__ == "__main__":
    unittest.main()
