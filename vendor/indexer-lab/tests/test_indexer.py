"""Sync against in-process fake nodes: honest, lying, forked, lagging, limited."""

from __future__ import annotations

from typing import Any

import fakechain
import pytest
from conftest import dump
from fakechain import FakeEvmNode

from indexerlab.indexer import ReorgTooDeep, Settings, SyncError
from indexerlab.store import StoreError


def expected_counts(chain: fakechain.FakeChain, upto: int) -> dict[str, int]:
    native = tokens = 0
    for n in range(upto + 1):
        for tx, receipt in zip(chain.blocks[n]["transactions"], chain.receipts[n]):
            native += int(tx["value"], 16) > 0 and receipt["status"] == "0x1"
            tokens += len(receipt["logs"])
    return {"native": native, "withdrawal": 2 * upto, "token_logs": tokens}


def test_one_honest_node_indexes_everything(make_indexer, chain) -> None:
    indexer, store, _ = make_indexer(FakeEvmNode(chain, "a"), batch_size=7)
    report = indexer.sync()
    assert (report.start, report.end, report.blocks) == (0, 40, 41)
    assert report.stopped == "at the target block 40"
    cov = store.coverage()
    want = expected_counts(chain, 40)
    assert cov["transfers"]["native"] == want["native"]
    assert cov["transfers"]["withdrawal"] == want["withdrawal"]
    # One TransferBatch log carries two items.
    assert (
        cov["transfers"]["erc20"] + cov["transfers"]["erc721"] + cov["transfers"]["erc1155"] == want["token_logs"] + 10
    )
    assert cov["transfers"]["internal"] == 30  # 3 per routed block; delegatecall and reverted calls left out
    assert cov["traces"] == [{"from": 0, "to": 40, "value": "callTracer"}]
    assert cov["anchored"] == [{"from": 0, "to": 40, "value": "one node"}]
    assert cov["checks"][0]["value"] == "header, receipts, senders, transactions, withdrawals"
    assert indexer.sync().blocks == 0  # nothing new


def test_sync_resumes_where_it_stopped(make_indexer, chain) -> None:
    whole, whole_store, _ = make_indexer(FakeEvmNode(chain, "a"), db="whole.sqlite")
    whole.sync()
    parts, parts_store, _ = make_indexer(FakeEvmNode(chain, "a"), db="parts.sqlite", batch_size=3)
    total = 0
    while done := parts.sync(max_blocks=4).blocks:
        total += done
    assert total == 41
    assert dump(parts_store) == dump(whole_store)


def test_a_crash_mid_write_leaves_the_index_consistent(make_indexer, chain, monkeypatch) -> None:
    indexer, store, _ = make_indexer(FakeEvmNode(chain, "a"), batch_size=5)
    indexer.sync(until=9)
    calls = {"n": 0}
    original = store.db.executemany

    class Boom(Exception):
        pass

    def flaky(sql: str, rows: Any) -> Any:
        calls["n"] += 1
        if calls["n"] == 3:
            raise Boom
        return original(sql, rows)

    monkeypatch.setattr(store, "db", _Wrap(store.db, flaky))
    with pytest.raises(Boom):
        indexer.sync(until=14)
    assert store.tip()[0] == 9
    assert store.db.execute("SELECT COUNT(*) FROM transactions WHERE block_number > 9").fetchone()[0] == 0
    monkeypatch.undo()
    indexer.sync()
    assert store.tip()[0] == 40


class _Wrap:
    def __init__(self, db: Any, executemany: Any) -> None:
        self._db, self.executemany = db, executemany

    def __getattr__(self, name: str) -> Any:
        return getattr(self._db, name)

    def __enter__(self) -> Any:
        return self._db.__enter__()

    def __exit__(self, *exc: Any) -> Any:
        return self._db.__exit__(*exc)


@pytest.fixture(scope="module")
def honest_dump(tmp_path_factory, chain) -> dict[str, Any]:
    from rpcmesh import Mesh

    from indexerlab.indexer import Indexer
    from indexerlab.store import Store

    store = Store(tmp_path_factory.mktemp("honest") / "i.sqlite")
    Indexer(Mesh("anvil", [FakeEvmNode(chain, "h")]), store, Settings()).sync()
    return dump(store)


@pytest.mark.parametrize(
    ("lie", "reason"),
    [
        ("tx-value", "do not hash"),
        ("sender", "another sender"),
        ("receipt-log", "receiptsRoot"),
        ("header", "header does not hash"),
    ],
)
def test_a_lying_node_is_caught_and_replaced(make_indexer, chain, honest_dump, lie: str, reason: str) -> None:
    indexer, store, _ = make_indexer(
        FakeEvmNode(chain, "liar", lie=lie), FakeEvmNode(chain, "b"), FakeEvmNode(chain, "c"), batch_size=10
    )
    report = indexer.sync()
    assert report.end == 40
    assert report.rejected and report.rejected[0]["node"] == "fake-liar"
    assert reason in report.rejected[0]["reason"]
    assert dump(store) == honest_dump
    assert "fake-liar" not in {r[0] for r in store.db.execute("SELECT DISTINCT source FROM blocks")}
    assert store.coverage()["anchored"] == [{"from": 0, "to": 40, "value": "quorum"}]


def test_a_forged_chain_with_valid_hashes_loses_the_anchor_vote(make_indexer, chain, honest_dump) -> None:
    forger = FakeEvmNode(chain.fork(15, "forged"), "forger")
    indexer, store, _ = make_indexer(forger, FakeEvmNode(chain, "b"), FakeEvmNode(chain, "c"), batch_size=10)
    report = indexer.sync()
    assert any(r["node"] == "fake-forger" and "majority" in r["reason"] for r in report.rejected)
    assert dump(store) == honest_dump


def test_a_lying_tracer_needs_trace_quorum(make_indexer, chain, honest_dump) -> None:
    # Nothing in a block commits to its traces. One node's inflated internal
    # call is taken as told...
    trusting, store, _ = make_indexer(FakeEvmNode(chain, "liar", lie="trace"), db="trusting.sqlite")
    trusting.sync()
    assert dump(store)["transfers"] != honest_dump["transfers"]
    assert store.block(1)["trace_agreement"] == 1
    # ...unless several nodes trace and a majority must agree.
    careful, store, _ = make_indexer(
        FakeEvmNode(chain, "liar", lie="trace"),
        FakeEvmNode(chain, "b"),
        FakeEvmNode(chain, "c"),
        db="careful.sqlite",
        trace_quorum=True,
    )
    careful.sync()
    assert dump(store) == honest_dump
    assert store.block(1)["trace_agreement"] == 2


def test_trace_quorum_stops_when_nodes_split(make_indexer, chain) -> None:
    indexer, _, _ = make_indexer(FakeEvmNode(chain, "liar", lie="trace"), FakeEvmNode(chain, "b"), trace_quorum=True)
    with pytest.raises(SyncError, match="disagree on the traces"):
        indexer.sync()


def test_a_reorg_is_rolled_back_and_recorded(make_indexer, chain) -> None:
    nodes = [FakeEvmNode(chain, name, head=30) for name in "abc"]
    indexer, store, _ = make_indexer(*nodes, batch_size=8)
    indexer.sync()
    old = {n: store.block_hash(n) for n in range(24, 31)}
    fork = chain.fork(25, "reorg")
    for node in nodes:
        node.switch(fork, head=35)
    report = indexer.sync()
    assert report.reorgs == [{"ancestor": 24, "removed": [25, 30], "depth": 6, "agreed_by": 3}]
    assert store.tip() == (35, fork.blocks[35]["hash"])
    assert store.block_hash(24) == old[24]
    assert all(store.block_hash(n) != old[n] for n in range(25, 31))
    reorgs = store.coverage()["reorgs"]
    assert reorgs[0]["removed_hashes"] == [old[n] for n in range(25, 31)]
    # The result is what indexing the new branch from scratch gives.
    fresh, fresh_store, _ = make_indexer(FakeEvmNode(fork, "f", head=35), db="fresh.sqlite")
    fresh.sync()
    assert dump(store)["transfers"] == dump(fresh_store)["transfers"]


def test_a_reorg_deeper_than_allowed_deletes_nothing(make_indexer, chain) -> None:
    node = FakeEvmNode(chain, "a", head=30)
    indexer, store, _ = make_indexer(node, max_reorg_depth=3)
    indexer.sync()
    node.switch(chain.fork(20, "deep"), head=35)
    with pytest.raises(ReorgTooDeep, match="nothing was deleted"):
        indexer.sync()
    assert store.tip() == (30, chain.blocks[30]["hash"])


def test_a_single_lying_node_cannot_force_a_reorg(make_indexer, chain) -> None:
    liar = FakeEvmNode(chain, "liar", head=30)
    nodes = [liar, FakeEvmNode(chain, "b", head=30), FakeEvmNode(chain, "c", head=30)]
    indexer, store, _ = make_indexer(*nodes)
    indexer.sync()
    for node in nodes:
        node.head = 33
    liar.switch(chain.fork(28, "fake"), head=33)  # only the liar "reorgs"
    report = indexer.sync()
    assert report.reorgs == []
    assert store.tip() == (33, chain.blocks[33]["hash"])


def test_nodes_without_traces_or_block_receipts(make_indexer, chain, honest_dump) -> None:
    indexer, store, _ = make_indexer(FakeEvmNode(chain, "a", traces="none", block_receipts=False))
    indexer.sync(until=12)
    cov = store.coverage()
    assert cov["traces"] == [{"from": 0, "to": 12, "value": "none"}]
    assert "internal" not in cov["transfers"]
    assert store.get_meta("receipts_method") == "eth_getTransactionReceipt"
    assert store.get_meta("trace_method") == "none"
    requiring, _, _ = make_indexer(FakeEvmNode(chain, "a", traces="none"), db="r.sqlite", internal="require")
    with pytest.raises(SyncError, match="internal=require"):
        requiring.sync()


def test_parity_traces_index_the_same_transfers(make_indexer, chain, honest_dump) -> None:
    indexer, store, _ = make_indexer(FakeEvmNode(chain, "a", traces="parity"))
    indexer.sync()
    assert dump(store)["transfers"] == honest_dump["transfers"]
    assert store.coverage()["traces"][0]["value"] == "parity"


def test_internal_off_skips_tracing(make_indexer, chain) -> None:
    node = FakeEvmNode(chain, "a")
    indexer, store, _ = make_indexer(node, internal="off")
    indexer.sync(until=5)
    assert not any(m.startswith("debug_") for m in node.calls)
    assert store.coverage()["traces"][0]["value"] == "off"


def test_confirmations_and_start_block(make_indexer, chain) -> None:
    indexer, store, _ = make_indexer(FakeEvmNode(chain, "a"), confirmations=5, start_block=10)
    indexer.sync()
    assert (store.first(), store.tip()[0]) == (10, 35)
    assert store.get_meta("start_block") == "10"


def test_wrong_chain_and_lagging_nodes_are_never_used(make_indexer, chain) -> None:
    wrong = FakeEvmNode(chain, "wrong", chain_id=1)
    behind = FakeEvmNode(chain, "behind", head=10)
    indexer, store, _ = make_indexer(wrong, behind, FakeEvmNode(chain, "ok"))
    indexer.sync()
    assert {r[0] for r in store.db.execute("SELECT DISTINCT source FROM blocks")} == {"fake-ok"}
    assert "eth_getBlockReceipts" not in wrong.calls


def test_all_nodes_lying_stops_sync(make_indexer, chain) -> None:
    indexer, store, _ = make_indexer(FakeEvmNode(chain, "x", lie="tx-value"), FakeEvmNode(chain, "y", lie="sender"))
    report = indexer.sync()
    assert store.tip() is None
    assert "nodes unavailable" in report.stopped
    assert {r["node"] for r in report.rejected} == {"fake-x", "fake-y"}


def test_verify_off_trusts_the_node(make_indexer, chain) -> None:
    indexer, store, _ = make_indexer(FakeEvmNode(chain, "liar", lie="tx-value"), verify="off", internal="off")
    indexer.sync(until=3)
    assert store.block(1)["checked"] == []
    assert store.block(1)["unchecked"] == ["verification off"]


def test_verify_best_keeps_what_it_cannot_check(make_indexer, chain) -> None:
    class Odd(FakeEvmNode):
        def _block(self, number: int, full: bool) -> dict[str, Any]:
            block = super()._block(number, full)
            if full and block["transactions"]:
                block["transactions"][0]["type"] = "0x7e"
            return block

        def _receipts(self, number: int) -> list[dict[str, Any]]:
            receipts = super()._receipts(number)
            if receipts:
                receipts[0]["type"] = "0x7e"
            return receipts

    strict, _, _ = make_indexer(Odd(chain, "odd"), db="strict.sqlite")
    with pytest.raises(SyncError, match="verify=best"):
        strict.sync(until=3)
    lenient, store, _ = make_indexer(Odd(chain, "odd"), db="best.sqlite", verify="best")
    lenient.sync(until=3)
    assert any("0x7e" in u for u in store.block(1)["unchecked"])
    assert store.coverage()["blocks_with_unchecked_parts"] == 3


def test_pre_byzantium_status_comes_from_traces(make_indexer, chain) -> None:
    class Old(FakeEvmNode):
        def _receipts(self, number: int) -> list[dict[str, Any]]:
            receipts = super()._receipts(number)
            for r in receipts:
                r.pop("status")
                r["root"] = "0x" + "ab" * 32
            return receipts

    indexer, store, _ = make_indexer(Old(chain, "old"), verify="off")
    indexer.sync(until=8)
    rows = store.db.execute("SELECT detail FROM transfers WHERE kind = 'native'").fetchall()
    assert rows and all(r[0] is None for r in rows)  # traces said which succeeded
    failed = store.db.execute("SELECT COUNT(*) FROM transactions WHERE status IS NULL").fetchone()[0]
    assert failed > 0
    blind, blind_store, _ = make_indexer(Old(chain, "old"), db="blind.sqlite", verify="off", internal="off")
    blind.sync(until=8)
    details = {r[0] for r in blind_store.db.execute("SELECT detail FROM transfers WHERE kind = 'native'")}
    assert details == {"status unknown (pre-Byzantium receipt)"}


def test_an_index_belongs_to_one_chain(make_indexer, chain, tmp_path) -> None:
    from rpcmesh import Mesh

    from indexerlab.indexer import Indexer
    from indexerlab.store import Store

    _, store, _ = make_indexer(FakeEvmNode(chain, "a"))
    store.bind_chain({"chain": "anvil", "chain_id": "31337"})
    with pytest.raises(StoreError, match="indexes chain_id=31337"):
        store.bind_chain({"chain_id": "1"})
    other = Indexer(Mesh("bitcoin-regtest", [FakeEvmNode(chain, "a")]), Store(tmp_path / "b.sqlite"))
    assert type(other).__name__ == "UtxoIndexer"
    with pytest.raises(StoreError, match="indexes chain"):
        Indexer(Mesh("bitcoin-regtest", [FakeEvmNode(chain, "a")]), store)


@pytest.mark.parametrize(
    "bad",
    [
        {"verify": "maybe"},
        {"internal": "x"},
        {"anchor": "x"},
        {"batch_size": 0},
        {"start_block": -1},
        {"max_reorg_depth": 0},
    ],
)
def test_settings_are_validated(bad: dict[str, Any]) -> None:
    with pytest.raises(ValueError):
        Settings(**bad)
