"""`uol explorer`: an explorerlab configuration from the nodes a program declares."""

import hashlib
import json
import os
import subprocess
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BIN = os.path.join(ROOT, "target", "debug", "uol")
EXAMPLES = os.path.join(ROOT, "examples")


def explorer(*args):
    return subprocess.run([BIN, "explorer", *args], capture_output=True, text=True, cwd=ROOT, timeout=60)


class Explorer(unittest.TestCase):
    def test_the_wallet_demo_gives_its_five_nodes_and_nothing_else(self):
        path = os.path.join(EXAMPLES, "wallet.en.uol")
        proc = explorer(path)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        config = json.loads(proc.stdout)
        self.assertEqual(config["networks"], ["bitcoin", "ethereum", "bnb", "polygon", "solana"])
        # the fallback a node declares is the explorer's second endpoint
        self.assertEqual(config["chains"]["ethereum"]["endpoints"],
                         ["http://127.0.0.1:8545", "http://127.0.0.1:8546"])
        self.assertEqual(config["chains"]["bitcoin"]["uol_chain"], "btc-regtest")
        with open(path, "rb") as handle:
            digest = hashlib.sha256(handle.read()).hexdigest()
        self.assertEqual(config["generated_by"],
                         {"tool": "uol explorer", "program": "wallet.en.uol", "sha256": digest})

    def test_the_file_holds_no_credential_and_no_secret(self):
        for name in ("wallet.en.uol", "wallet.fr.uol", "wallet.ar.uol", "chains.uol"):
            text = explorer(os.path.join(EXAMPLES, name)).stdout
            for word in ("abandon", "phrase", "password", "cookie", "auth", "key"):
                self.assertNotIn(word, text.lower(), name)

    def test_the_three_languages_give_the_same_explorer(self):
        outs = [json.loads(explorer(os.path.join(EXAMPLES, "wallet.%s.uol" % lang)).stdout) for lang in ("en", "fr", "ar")]
        for out in outs:
            del out["generated_by"]
        self.assertEqual(outs[0], outs[1])
        self.assertEqual(outs[0], outs[2])

    def test_every_chain_of_the_chain_table_has_an_explorerlab_network(self):
        config = json.loads(explorer(os.path.join(EXAMPLES, "chains.uol")).stdout)
        self.assertGreaterEqual(len(config["networks"]), 5)
        for network in config["networks"]:
            self.assertTrue(config["chains"][network]["endpoints"], network)

    def write(self, text):
        handle = tempfile.NamedTemporaryFile("w", suffix=".uol", delete=False, encoding="utf-8")
        handle.write(text)
        handle.close()
        self.addCleanup(os.unlink, handle.name)
        return handle.name

    def test_a_program_with_no_node_is_refused(self):
        proc = explorer(self.write("mode audit\nprint(1)\n"))
        self.assertEqual(proc.returncode, 1)
        self.assertIn("UOL-EXPL-001", proc.stderr)

    def test_two_nodes_on_one_network_are_refused_by_line(self):
        proc = explorer(self.write(
            'mode read\n'
            'node a = rpc("http://127.0.0.1:8545") chain "eth-devnet" network "devnet"\n'
            'node b = rpc("http://127.0.0.1:8546") chain "eth-sepolia" network "sepolia"\n'))
        self.assertEqual(proc.returncode, 1)
        self.assertIn("3:1: UOL-EXPL-003", proc.stderr)

    def test_out_writes_the_file(self):
        out = os.path.join(tempfile.mkdtemp(), "explorerlab.json")
        proc = explorer(os.path.join(EXAMPLES, "wallet.en.uol"), "--out", out)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("explorerlab serve --config", proc.stderr)
        with open(out, encoding="utf-8") as handle:
            self.assertEqual(json.load(handle)["networks"][0], "bitcoin")


if __name__ == "__main__":
    unittest.main()
