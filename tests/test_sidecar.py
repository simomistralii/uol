"""Protocol and policy tests for the sidecar, plus the node fallback path.

The node tests run against scripts/mocknode.py, which answers the exact RPC
methods UOL calls. They prove the fallback and the provenance log; they do not
prove anything about a real chain, and the README says so.
"""

import json
import os
import subprocess
import sys
import time
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SIDECAR = os.path.join(ROOT, "sidecar", "uol_sidecar.py")
MOCKNODE = os.path.join(ROOT, "scripts", "mocknode.py")

sys.path.insert(0, os.path.join(ROOT, "sidecar"))
import uol_crypto  # noqa: E402

_ABANDON = "abandon " * 11 + "about"


def addr(chain: str) -> str:
    """A real, well-formed address for `chain`: every read validates its address
    before a node is asked, so a placeholder would be refused, not read."""
    return uol_crypto.derive_account(_ABANDON, chain)["address"]


class SidecarClient:
    def __init__(self):
        self.proc = subprocess.Popen(
            [sys.executable, SIDECAR], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, text=True, cwd=os.path.join(ROOT, "sidecar"),
        )
        self.next_id = 1

    def call(self, method, params=None):
        rid = self.next_id
        self.next_id += 1
        req = {"jsonrpc": "2.0", "id": rid, "method": method, "params": params or {}}
        self.proc.stdin.write(json.dumps(req) + "\n")
        self.proc.stdin.flush()
        line = self.proc.stdout.readline()
        if not line:
            raise RuntimeError("sidecar died: " + self.proc.stderr.read())
        return json.loads(line)

    def close(self):
        try:
            self.proc.stdin.close()
            self.proc.wait(timeout=5)
        finally:
            for stream in (self.proc.stdout, self.proc.stderr):
                try:
                    stream.close()
                except Exception:
                    pass


class SidecarProtocol(unittest.TestCase):
    def setUp(self):
        self.sc = SidecarClient()

    def tearDown(self):
        self.sc.close()

    def test_health(self):
        r = self.sc.call("health")
        self.assertTrue(r["result"]["ok"])
        self.assertIn("wallet.derive", r["result"]["methods"])
        self.assertEqual(
            sorted(r["result"]["chains"]),
            uol_crypto.all_chains(),
        )

    def test_mnemonic_and_validate(self):
        r = self.sc.call("crypto.mnemonic", {"words": 24, "source": {"kind": "hardware"}})
        phrase = r["result"]["mnemonic"]
        self.assertEqual(len(phrase.split()), 24)
        self.assertTrue(self.sc.call("crypto.validate", {"mnemonic": phrase})["result"]["valid"])
        self.assertFalse(self.sc.call("crypto.validate", {"mnemonic": "not a mnemonic at all"})["result"]["valid"])

    def test_mnemonic_without_a_source_is_refused(self):
        r = self.sc.call("crypto.mnemonic", {"words": 12})
        self.assertIn("error", r)
        self.assertIn("entropy", r["error"]["message"].lower())

    def test_derive_does_not_return_the_private_key(self):
        phrase = "test test test test test test test test test test test junk"
        r = self.sc.call("wallet.derive", {"mnemonic": phrase, "chain": "sol-devnet"})
        self.assertEqual(r["result"]["address"], "oeYf6KAJkLYhBuR8CiGc6L4D4Xtfepr85fuDgA9kq96")
        self.assertNotIn("private_key", r["result"])

    def test_unknown_method_is_an_error(self):
        r = self.sc.call("wallet.steal", {})
        self.assertEqual(r["error"]["code"], -32601)

    def test_bad_arguments_are_an_error_not_a_crash(self):
        r = self.sc.call("wallet.derive", {"mnemonic": "x", "chain": "eth-devnet"})
        self.assertIn("error", r)
        self.assertTrue(self.sc.call("health")["result"]["ok"], "sidecar must survive a bad call")

    def test_audit_curve(self):
        r = self.sc.call("audit.curve", {"curve": "secp256k1"})
        self.assertEqual(r["result"]["cofactor"], 1)
        self.assertEqual(r["result"]["security_bits_rho"], 128.0)


class EgressPolicy(unittest.TestCase):
    def setUp(self):
        self.sc = SidecarClient()

    def tearDown(self):
        self.sc.close()

    def test_refuses_hosted_provider(self):
        r = self.sc.call("node.call", {"urls": ["https://mainnet.infura.io/v3/x"], "method": "eth_blockNumber"})
        self.assertIn("error", r)
        self.assertIn("not loopback or private", r["error"]["message"])

    def test_refuses_public_ip(self):
        r = self.sc.call("node.balance", {"chain": "eth-devnet", "address": addr("eth-devnet"), "urls": ["http://8.8.8.8:8545"]})
        self.assertIn("error", r)

    def test_refuses_credentials_in_url(self):
        r = self.sc.call("node.balance", {"chain": "eth-devnet", "address": addr("eth-devnet"), "urls": ["http://u:p@127.0.0.1:8545"]})
        self.assertIn("error", r)
        self.assertIn("credentials", r["error"]["message"])

    def test_a_proxy_from_the_environment_is_never_used(self):
        # The node is asked directly even when the environment names a proxy
        # and no_proxy does not list the node: the proxy here is a closed port,
        # so a call that went through it would fail.
        import http.server
        import threading

        class Node(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                self.rfile.read(int(self.headers["Content-Length"]))
                body = b'{"jsonrpc": "2.0", "id": 1, "result": "0x2a"}'
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args):
                pass

        server = http.server.HTTPServer(("127.0.0.1", 0), Node)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            url = "http://127.0.0.1:%d" % server.server_address[1]
            env = dict(os.environ, HTTP_PROXY="http://127.0.0.1:9", http_proxy="http://127.0.0.1:9", NO_PROXY="", no_proxy="")
            code = "import sys; sys.path.insert(0, %r); import uol_rpc; print(uol_rpc.rpc_call(%r, 'eth_blockNumber', []))" % (
                os.path.join(ROOT, "sidecar"), url)
            out = subprocess.run([sys.executable, "-c", code], env=env, capture_output=True, text=True, timeout=30)
            self.assertEqual(out.returncode, 0, out.stderr)
            self.assertEqual(out.stdout.strip(), "0x2a")
        finally:
            server.shutdown()

    def test_check_url_directly(self):
        import uol_rpc
        for url in ("http://127.0.0.1:8545", "http://localhost:8332", "http://10.0.0.2:1", "http://192.168.0.5:1"):
            self.assertEqual(uol_rpc.check_url(url), url)
        for url in ("https://api.etherscan.io/api", "http://1.1.1.1:8545", "ftp://127.0.0.1:21"):
            with self.assertRaises(uol_rpc.EgressRefused):
                uol_rpc.check_url(url)


class NodeReads(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.mock = subprocess.Popen([sys.executable, MOCKNODE], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        for _ in range(50):
            import socket
            try:
                with socket.create_connection(("127.0.0.1", 8545), timeout=0.2):
                    break
            except OSError:
                time.sleep(0.1)
        cls.sc = SidecarClient()

    @classmethod
    def tearDownClass(cls):
        cls.sc.close()
        cls.mock.terminate()
        cls.mock.wait(timeout=5)

    def test_eth_balance_with_provenance(self):
        r = self.sc.call("node.balance", {"chain": "eth-devnet", "address": "0x70997970C51812dc3A010C7d01b50e0d17dc79C8", "urls": ["http://127.0.0.1:8545"]})
        res = r["result"]
        self.assertEqual(res["chain"], "eth-devnet")
        self.assertEqual(res["unit"], "ETH")
        self.assertEqual(res["source"], "http://127.0.0.1:8545")
        self.assertTrue(res["provenance"][0]["ok"])

    def test_fallback_records_the_failure_then_the_success(self):
        r = self.sc.call(
            "node.balance",
            {"chain": "eth-devnet", "address": "0x70997970C51812dc3A010C7d01b50e0d17dc79C8",
             "urls": ["http://127.0.0.1:8549", "http://127.0.0.1:8545"]},
        )
        res = r["result"]
        self.assertEqual(res["source"], "http://127.0.0.1:8545")
        self.assertEqual(len(res["provenance"]), 2)
        self.assertFalse(res["provenance"][0]["ok"])
        self.assertIsNotNone(res["provenance"][0]["error"])
        self.assertTrue(res["provenance"][1]["ok"])

    def test_all_endpoints_down_is_a_clear_error(self):
        r = self.sc.call("node.balance", {"chain": "eth-devnet", "address": "0x70997970C51812dc3A010C7d01b50e0d17dc79C8", "urls": ["http://127.0.0.1:8549"]})
        self.assertIn("error", r)
        self.assertIn("all endpoints failed", r["error"]["message"])

    def test_bitcoin_and_solana_reads(self):
        btc = self.sc.call("node.balance", {"chain": "btc-regtest", "address": addr("btc-regtest"), "urls": ["http://127.0.0.1:8332"]})
        self.assertEqual(btc["result"]["unit"], "BTC")
        sol = self.sc.call("node.balance", {"chain": "sol-devnet", "address": addr("sol-devnet"), "urls": ["http://127.0.0.1:8899"]})
        self.assertEqual(sol["result"]["unit"], "SOL")

    def test_watch_derives_per_chain_addresses(self):
        phrase = "test test test test test test test test test test test junk"
        r = self.sc.call(
            "node.watch",
            {"mnemonic": phrase,
             "targets": [
                 {"chain": "btc-regtest", "urls": ["http://127.0.0.1:8332"]},
                 {"chain": "sol-devnet", "urls": ["http://127.0.0.1:8899"]},
             ]},
        )
        rows = r["result"]["balances"]
        self.assertEqual([row["chain"] for row in rows], ["btc-regtest", "sol-devnet"])
        self.assertEqual(rows[0]["address"], uol_crypto.derive_account(phrase, "btc-regtest")["address"])
        self.assertEqual(rows[1]["address"], uol_crypto.derive_account(phrase, "sol-devnet")["address"])


if __name__ == "__main__":
    unittest.main()


class NetworkAndFinality(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.mock = subprocess.Popen([sys.executable, MOCKNODE], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        for _ in range(50):
            import socket
            try:
                with socket.create_connection(("127.0.0.1", 8545), timeout=0.2):
                    break
            except OSError:
                time.sleep(0.1)
        cls.sc = SidecarClient()

    @classmethod
    def tearDownClass(cls):
        cls.sc.close()
        cls.mock.terminate()
        cls.mock.wait(timeout=5)

    def test_balance_carries_network_and_finality(self):
        r = self.sc.call("node.balance", {"chain": "eth-devnet", "address": "0x70997970C51812dc3A010C7d01b50e0d17dc79C8",
                                          "urls": ["http://127.0.0.1:8545"], "network": "devnet"})
        res = r["result"]
        self.assertEqual(res["network"], "devnet")
        self.assertIn(res["finality"], ("unfinalized", "finalized", "rooted"))

    def test_network_mismatch_is_refused(self):
        r = self.sc.call("node.balance", {"chain": "eth-devnet", "address": "0x70997970C51812dc3A010C7d01b50e0d17dc79C8",
                                          "urls": ["http://127.0.0.1:8545"], "network": "testnet"})
        self.assertIn("error", r)
        self.assertIn("reports network", r["error"]["message"])

    def test_mainnet_is_refused_even_if_declared(self):
        r = self.sc.call("node.balance", {"chain": "eth-devnet", "address": "0x70997970C51812dc3A010C7d01b50e0d17dc79C8",
                                          "urls": ["http://127.0.0.1:8545"], "network": "mainnet"})
        self.assertIn("error", r)
        self.assertIn("mainnet", r["error"]["message"])


class DocsPages(unittest.TestCase):
    """The README is a front page; the reference material lives in docs/."""

    def setUp(self):
        import os
        self.root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

    def read(self, *parts):
        import os
        return open(os.path.join(self.root, *parts), encoding="utf-8").read()

    def test_the_readme_points_at_the_reference_pages(self):
        readme = self.read("README.md")
        for page in ("docs/guide.md", "docs/limits.md", "docs/refusals.md",
                     "docs/PROVENANCE.md", "docs/changes.md", "docs/fr/index.md",
                     "docs/ar/index.md", "SECURITY.md"):
            self.assertIn("(%s)" % page, readme, page)

    def test_the_readme_is_a_front_page_not_the_manual(self):
        self.assertLess(len(self.read("README.md").splitlines()), 120)

    def test_every_relative_link_in_docs_resolves(self):
        # the docs-site copies docs/ verbatim, so a relative link that only works
        # from the repository root becomes a 404 on the published page
        import glob
        import os
        import re
        broken = []
        for path in glob.glob(os.path.join(self.root, "docs", "**", "*.md"), recursive=True):
            text = open(path, encoding="utf-8").read()
            for target in re.findall(r"\]\(([^)#]+)(?:#[^)]*)?\)", text):
                if target.startswith(("http://", "https://", "mailto:", "#")):
                    continue
                resolved = os.path.normpath(os.path.join(os.path.dirname(path), target))
                if not os.path.exists(resolved):
                    broken.append((os.path.relpath(path, self.root), target))
        self.assertEqual(broken, [], "relative links that do not resolve: %s" % broken)

    def test_the_french_and_arabic_pages_exist_and_point_at_the_reference(self):
        for lang in ("fr", "ar"):
            page = self.read("docs", lang, "index.md")
            self.assertIn("../SPEC.md", page)
            self.assertIn("../refusals.md", page)
            refusals = self.read("docs", lang, "refusals.md")
            self.assertIn("../refusals.md", refusals)


class RefusalDoc(unittest.TestCase):
    """docs/refusals.md is generated, and a stale copy is a test failure."""

    def test_the_refusal_index_is_current(self):
        import subprocess
        import sys
        import os
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        proc = subprocess.run([sys.executable, os.path.join(root, "tools", "refusals.py"), "--check"],
                              capture_output=True, text=True, cwd=root)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)

    def test_every_code_the_compiler_can_print_is_in_the_index(self):
        import os
        import re
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        doc = open(os.path.join(root, "docs", "refusals.md"), encoding="utf-8").read()
        codes = set()
        for base in ("crates/uol-core/src", "sidecar"):
            for directory, _, names in os.walk(os.path.join(root, base)):
                for name in names:
                    if name.endswith((".rs", ".py")):
                        codes |= set(re.findall(r"UOL-[A-Z]+-\d{3}",
                                                open(os.path.join(directory, name), encoding="utf-8").read()))
        missing = sorted(code for code in codes if "`%s`" % code not in doc)
        self.assertEqual(missing, [], "codes missing from docs/refusals.md: %s" % missing)


class ProvenanceDoc(unittest.TestCase):
    """docs/PROVENANCE.md cannot drift from the code it describes."""

    def setUp(self):
        import os
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        self.doc = open(os.path.join(root, "docs", "PROVENANCE.md"), encoding="utf-8").read()
        self.vendor = open(os.path.join(root, "vendor", "VENDOR.md"), encoding="utf-8").read()

    def test_every_chain_key_is_in_the_table(self):
        import uol_mesh
        for (family, network), _key in uol_mesh._MAP.items():
            # an alias entry (no network) belongs to the row that names its family
            label = family if network is None else "%s-%s" % (family, network)
            self.assertIn("`%s`" % label, self.doc,
                          "%s is missing from docs/PROVENANCE.md" % label)

    def test_every_component_pin_matches_the_vendor_file(self):
        import re
        pins = set(re.findall(r"`([0-9a-f]{40}|[0-9a-f]{8})`", self.vendor))
        for name in ("rpc-mesh", "registry-lab", "indexer-lab", "curvecheck"):
            row = next((line for line in self.doc.splitlines() if "| `%s` |" % name in line), None)
            self.assertIsNotNone(row, "%s has no row in docs/PROVENANCE.md" % name)
            pin = re.search(r"`([0-9a-f]{8,40})`", row).group(1)
            self.assertIn(pin, pins, "%s is pinned at %s in PROVENANCE.md but not in VENDOR.md" % (name, pin))


class MainnetGuard(unittest.TestCase):
    def test_every_mainnet_chain_in_the_registry_is_refused(self):
        import uol_mesh
        mainnets = [c for c in uol_mesh.registry().chains(network="mainnet") if c.chain_id]
        self.assertGreaterEqual(len(mainnets), 7, "the registry should carry the EVM mainnets")
        for chain in mainnets:
            self.assertTrue(uol_mesh.is_mainnet(chain_id=chain.chain_id), chain.key)
            self.assertTrue(uol_mesh.is_mainnet(key=chain.key), chain.key)

    def test_no_testnet_or_devnet_is_refused(self):
        import uol_mesh
        for chain in uol_mesh.registry().chains():
            if chain.network != "mainnet":
                self.assertFalse(uol_mesh.is_mainnet(key=chain.key), chain.key)


class AllChainsRead(unittest.TestCase):
    """Every chain UOL accepts either answers with a proven identity or refuses
    with a code. Nothing guesses, and nothing answers under a name it is not."""

    #: chain key -> stub port. Each stub answers the identity of that network,
    #: and each key maps to a chain the vendored registry knows, so the mesh can
    #: check the identity instead of trusting the port number.
    PROVEN = {
        "btc-regtest": 8332,
        "eth-devnet": 8545,
        "eth-gethdev": 8550,
        "bnb-testnet": 8547,
        "polygon-amoy": 8548,
        "avalanche-fuji": 8555,
        "sol-devnet": 8899,
    }

    @classmethod
    def setUpClass(cls):
        cls.mock = subprocess.Popen([sys.executable, MOCKNODE], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        for _ in range(50):
            import socket
            try:
                with socket.create_connection(("127.0.0.1", 8899), timeout=0.2):
                    break
            except OSError:
                time.sleep(0.1)
        cls.sc = SidecarClient()

    @classmethod
    def tearDownClass(cls):
        cls.sc.close()
        cls.mock.terminate()
        cls.mock.wait(timeout=5)

    def test_every_proven_chain_answers_a_balance_with_network_and_finality(self):
        for chain, port in self.PROVEN.items():
            r = self.sc.call("node.balance", {"chain": chain, "address": addr(chain),
                                              "urls": ["http://127.0.0.1:%d" % port]})
            self.assertIn("result", r, "%s failed: %s" % (chain, r.get("error")))
            res = r["result"]
            self.assertEqual(res["chain"], chain)
            self.assertIn(res["network"], ("mainnet", "testnet", "regtest", "devnet"))
            self.assertIn(res["finality"], ("unfinalized", "finalized", "rooted"))
            self.assertNotEqual(res["network"], "mainnet", chain)
            self.assertEqual(res["source"], "http://127.0.0.1:%d" % port)

    def test_a_stub_is_never_accepted_under_a_name_it_does_not_answer(self):
        # a regtest stub asked to be bitcoin mainnet is refused by its genesis
        # hash, not trusted because the operator pointed at it
        for chain, port in [("btc-mainnet", 8332), ("ltc-mainnet", 9332), ("doge-mainnet", 22555),
                            ("eth-mainnet", 8545), ("bnb-mainnet", 8547), ("arbitrum-mainnet", 8552)]:
            r = self.sc.call("node.balance", {"chain": chain, "address": addr(chain),
                                              "urls": ["http://127.0.0.1:%d" % port]})
            self.assertIn("error", r, chain)
            message = r["error"]["message"]
            self.assertTrue("wrong chain" in message or "chain id" in message or "mainnet" in message,
                            "%s: %s" % (chain, message))

    def test_a_network_the_registry_does_not_know_is_refused_by_code(self):
        # the registry has no litecoin regtest, so UOL refuses rather than
        # guessing that a litecoin-shaped node is one
        r = self.sc.call("node.balance", {"chain": "bnb-devnet", "address": addr("bnb-devnet"),
                                          "urls": ["http://127.0.0.1:8547"]})
        self.assertIn("error", r)
        self.assertIn("UOL-CHAIN-004", r["error"]["message"])

    def test_every_mapped_chain_key_exists_in_the_registry(self):
        import uol_mesh
        registry = uol_mesh.registry()
        known = {chain.key for chain in registry}
        for (family, network), mesh_chain in uol_mesh._MAP.items():
            if network == "local":
                # a local validator's ledger is created on first start, so no
                # bundled registry carries it; that is the one documented skip
                self.assertNotIn(mesh_chain, known, "a *-local key should not need a registry entry")
                continue
            self.assertIn(mesh_chain, known,
                          "%s-%s maps to %r, which registry-lab does not carry" % (family, network, mesh_chain))

    def test_a_bare_family_name_is_refused(self):
        import uol_mesh
        for bare in ("btc", "eth", "sol", "polygon"):
            with self.assertRaises(uol_mesh.MeshRefused) as ctx:
                uol_mesh.mesh_key(bare)
            self.assertIn("UOL-CHAIN-005", str(ctx.exception))

    def test_writes_are_refused_by_name_where_unproven(self):
        phrase = "test test test test test test test test test test test junk"
        for chain, port in [("arbitrum-mainnet", 8552), ("optimism-mainnet", 8553), ("base-mainnet", 8554), ("avalanche-mainnet", 8555),
                            ("bnb-mainnet", 8547), ("polygon-mainnet", 8548), ("ltc-mainnet", 9332), ("doge-mainnet", 22555)]:
            r = self.sc.call("tx.build", {"chain": chain, "mnemonic": phrase,
                                          "tx": {"to": "0x70997970C51812dc3A010C7d01b50e0d17dc79C8", "value": 1},
                                          "urls": ["http://127.0.0.1:%d" % port]})
            self.assertIn("error", r, chain)
            self.assertIn("UOL-CHAIN-002", r["error"]["message"], chain)


class RefusalIsNotATraceback(unittest.TestCase):
    """A refusal prints its code and message, not a Python stack."""

    def test_a_failing_node_call_prints_no_traceback(self):
        import subprocess
        import sys
        import tempfile
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        binary = os.path.join(root, "target", "debug", "uol")
        if not os.path.exists(binary):
            self.skipTest("build first: cargo build")
        with tempfile.NamedTemporaryFile("w", suffix=".uol", delete=False) as handle:
            handle.write('mode read\nnode eth = rpc("http://127.0.0.1:1") chain "eth-devnet" '
                         'network "devnet"\n'
                         'print(balance(eth, "0x0000000000000000000000000000000000000000"))\n')
            source = handle.name
        try:
            ran = subprocess.run([binary, "run", source], capture_output=True, text=True,
                                 cwd=root, timeout=120)
        finally:
            os.unlink(source)
        self.assertEqual(ran.returncode, 1)
        self.assertIn("UOL-RPC-007", ran.stderr)
        self.assertNotIn("Traceback (most recent call last)", ran.stderr)
