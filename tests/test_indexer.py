"""Address history from an indexer-lab database.

The happy path builds a real index: it runs indexer-lab's own Indexer against
its fake EVM chain, then reads the resulting SQLite file the way UOL does. The
refusals are tested as carefully as the success, because "no transactions" and
"not indexed" must never look the same.
"""

import os
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "sidecar"))
sys.path.insert(0, os.path.join(ROOT, "vendor", "indexer-lab", "tools"))
import uol_indexer  # noqa: E402

HAVE = uol_indexer.AVAILABLE


@unittest.skipUnless(HAVE, "the vendored indexer-lab is missing")
class HistoryTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import fakechain
        from indexerlab.indexer import Indexer, Settings
        from indexerlab.store import Store
        from rpcmesh import Mesh

        cls.dir = tempfile.mkdtemp()
        cls.db = os.path.join(cls.dir, "index.sqlite")
        cls.chain = fakechain.cached_chain(40)
        node = fakechain.FakeEvmNode(cls.chain, "a")
        mesh = Mesh("anvil", [node], strategy="priority")
        store = Store(cls.db)
        Indexer(mesh, store, Settings()).sync()
        cls.address = fakechain.account("carol")
        cls.store = store

    def test_a_real_index_answers_with_coverage_and_a_local_source(self):
        out = uol_indexer.history("eth-devnet", self.address, self.db, limit=10)
        self.assertTrue(out["entries"], out)
        self.assertEqual(out["source"], "indexer:%s" % self.db)
        self.assertIn("coverage", out)
        self.assertTrue(out["coverage"])
        first = out["entries"][0]
        self.assertIn("cursor", first)
        self.assertIn(first["entry"], ("transaction", "transfer"))

    def test_entries_are_newest_first_and_page(self):
        everything = uol_indexer.history("eth-devnet", self.address, self.db, limit=1000)["entries"]
        keys = [tuple(map(int, e["cursor"].split(":"))) for e in everything]
        self.assertEqual(keys, sorted(keys, reverse=True))
        page = uol_indexer.history("eth-devnet", self.address, self.db, limit=5)
        self.assertLessEqual(len(page["entries"]), 5)

    def test_an_unknown_address_is_an_empty_list_not_an_error(self):
        out = uol_indexer.history("eth-devnet", "0x" + "00" * 19 + "01", self.db)
        self.assertEqual(out["entries"], [])

    def test_a_non_evm_family_is_refused_by_name(self):
        for chain in ("btc-regtest", "ltc-regtest", "doge-regtest", "sol-devnet"):
            with self.assertRaises(uol_indexer.HistoryRefused) as caught:
                uol_indexer.history(chain, self.address, self.db)
            self.assertEqual(caught.exception.code, "UOL-HIST-001", chain)

    def test_mainnet_is_refused(self):
        with self.assertRaises(uol_indexer.HistoryRefused) as caught:
            uol_indexer.history("eth-mainnet", self.address, self.db)
        self.assertEqual(caught.exception.code, "UOL-HIST-004")

    def test_a_missing_database_is_refused(self):
        with self.assertRaises(uol_indexer.HistoryRefused) as caught:
            uol_indexer.history("eth-devnet", self.address, os.path.join(self.dir, "nope.sqlite"))
        self.assertEqual(caught.exception.code, "UOL-HIST-002")

    def test_no_database_configured_is_refused(self):
        saved = os.environ.pop("UOL_INDEXER_DB", None)
        try:
            with self.assertRaises(uol_indexer.HistoryRefused) as caught:
                uol_indexer.history("eth-devnet", self.address)
            self.assertEqual(caught.exception.code, "UOL-HIST-002")
        finally:
            if saved is not None:
                os.environ["UOL_INDEXER_DB"] = saved

    def test_the_environment_variable_is_the_documented_place(self):
        saved = os.environ.get("UOL_INDEXER_DB")
        os.environ["UOL_INDEXER_DB"] = self.db
        try:
            out = uol_indexer.history("eth-devnet", self.address, limit=3)
            self.assertEqual(out["source"], "indexer:%s" % self.db)
        finally:
            if saved is None:
                os.environ.pop("UOL_INDEXER_DB", None)
            else:
                os.environ["UOL_INDEXER_DB"] = saved

    def test_an_unknown_kind_is_refused(self):
        with self.assertRaises(uol_indexer.HistoryRefused) as caught:
            uol_indexer.history("eth-devnet", self.address, self.db, kinds=["gift"])
        self.assertEqual(caught.exception.code, "UOL-HIST-006")

    def test_an_index_bound_to_another_chain_is_refused(self):
        # the store is asked what it holds, through its own API, and compared
        # with what the registries say the chain is
        from indexerlab.store import Store

        other = os.path.join(self.dir, "other-chain.sqlite")
        store = Store(other)
        store.bind_chain({"chain_id": "1"})
        store.close()
        with self.assertRaises(uol_indexer.HistoryRefused) as caught:
            uol_indexer.history("eth-devnet", self.address, other)
        self.assertEqual(caught.exception.code, "UOL-HIST-003")
        self.assertIn("chain_id", str(caught.exception))

    def test_an_unbound_index_is_refused_rather_than_guessed(self):
        from indexerlab.store import Store

        blank = os.path.join(self.dir, "unbound.sqlite")
        Store(blank).close()
        with self.assertRaises(uol_indexer.HistoryRefused) as caught:
            uol_indexer.history("eth-devnet", self.address, blank)
        self.assertEqual(caught.exception.code, "UOL-HIST-003")

    def test_a_bad_cursor_is_refused(self):
        with self.assertRaises(uol_indexer.HistoryRefused) as caught:
            uol_indexer.history("eth-devnet", self.address, self.db, before="nonsense")
        self.assertEqual(caught.exception.code, "UOL-HIST-007")


if __name__ == "__main__":
    unittest.main()
