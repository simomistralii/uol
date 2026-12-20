"""The rpc-mesh bridge: the chain map, the refusal, and one real read.

The integration tests talk to scripts/mocknode.py, which answers the exact RPC
methods UOL calls. They prove the bridge works; they do not prove anything about
a real chain, and the README says so.
"""

import os
import socket
import subprocess
import sys
import time
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "sidecar"))
import uol_mesh  # noqa: E402

MOCKNODE = os.path.join(ROOT, "scripts", "mocknode.py")


class ChainMapTests(unittest.TestCase):
    def test_the_map_is_exact_for_every_uol_chain(self):
        self.assertEqual(uol_mesh.mesh_key("eth-devnet"), "anvil")
        self.assertEqual(uol_mesh.mesh_key("btc-regtest"), "bitcoin-regtest")
        self.assertEqual(uol_mesh.mesh_key("sol-devnet"), "solana-devnet")
        self.assertEqual(uol_mesh.mesh_key("polygon-mainnet"), "polygon")
        self.assertEqual(uol_mesh.mesh_key("ltc-mainnet", None), "litecoin")
        self.assertEqual(uol_mesh.mesh_key("doge-mainnet", None), "dogecoin")

    def test_an_unknown_pair_is_refused_not_guessed(self):
        with self.assertRaises(uol_mesh.MeshRefused) as caught:
            uol_mesh.mesh_key("nope", "mainnet")
        self.assertEqual(caught.exception.code, "UOL-CHAIN-004")

    def test_a_mainnet_pair_still_maps_because_the_guard_is_elsewhere(self):
        # the mainnet refusal is UOL's, not the registry's: the map must not
        # silently hide a chain, or the guard would become unreachable
        self.assertEqual(uol_mesh.mesh_key("eth-mainnet"), "ethereum")
        self.assertEqual(uol_mesh.mesh_key("sol-mainnet"), "solana")

    def test_no_endpoints_is_a_refusal(self):
        with self.assertRaises(uol_mesh.MeshRefused) as caught:
            uol_mesh.mesh_for("eth-devnet", "devnet", [])
        self.assertEqual(caught.exception.code, "UOL-RPC-013")

    def test_provenance_uses_the_configured_url(self):
        class FakeMesh:
            def provenance(self):
                return {"chain": "anvil", "answered_by": "127.0.0.1:8545",
                        "attempts": [{"endpoint": "127.0.0.1:8545", "ok": True, "ms": 1.0}]}

        entries, answered = uol_mesh._provenance(FakeMesh(), ["http://127.0.0.1:8545"])
        self.assertEqual(entries[0]["url"], "http://127.0.0.1:8545")
        self.assertTrue(entries[0]["ok"])
        self.assertEqual(answered, "127.0.0.1:8545")


@unittest.skipUnless(uol_mesh.available(), "the vendored rpc-mesh is missing")
class MeshReadTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.mock = subprocess.Popen([sys.executable, MOCKNODE], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        for _ in range(60):
            try:
                with socket.create_connection(("127.0.0.1", 8545), timeout=0.2):
                    break
            except OSError:
                time.sleep(0.1)

    @classmethod
    def tearDownClass(cls):
        cls.mock.terminate()
        cls.mock.wait(timeout=5)

    def test_a_read_goes_through_the_mesh_with_provenance(self):
        out = uol_mesh.call("eth-devnet", "devnet", ["http://127.0.0.1:8545"], "eth_getBalance",
                            ["0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266", "latest"])
        self.assertTrue(str(out["result"]).startswith("0x"))
        self.assertTrue(out["provenance"])
        self.assertTrue(out["provenance"][0]["ok"])
        self.assertEqual(out["provenance"][0]["url"], "http://127.0.0.1:8545")


if __name__ == "__main__":
    unittest.main()
