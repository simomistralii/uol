"""Syncing Bitcoin, Litecoin, Dogecoin and Solana from fake nodes: honest ones, lying ones, reorgs."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import fakesol
import fakeutxo
import pytest
from rpcmesh import Mesh

from indexerlab import utxo
from indexerlab.indexer import Indexer, Settings, SyncError
from indexerlab.server import ApiError, route
from indexerlab.store import Store, StoreError

UTXO_CHAINS = ("bitcoin-regtest", "litecoin", "dogecoin")


def utxo_index(tmp_path: Path, key: str, *nodes: fakeutxo.FakeCoreNode, **settings: Any) -> tuple[Indexer, Store]:
    store = Store(tmp_path / f"{key}.sqlite")
    return Indexer(Mesh(key, list(nodes), strategy="priority"), store, Settings(**settings)), store


def node(chain: fakeutxo.FakeUtxoChain, name: str, **kw: Any) -> fakeutxo.FakeCoreNode:
    return fakeutxo.FakeCoreNode(chain, name, dogecoin_style=chain.key == "dogecoin", **kw)


def expected(chain: fakeutxo.FakeUtxoChain, address: str, first: int, last: int) -> dict[str, int]:
    """Count what the chain itself says ``address`` received and spent, straight from the raw transactions."""
    params = utxo.AddressParams.of(chain.entry)
    owned: dict[tuple[str, int], int] = {}
    received = spent = 0
    for block in chain.blocks[first : last + 1]:
        for txid in block["tx"]:
            if txid not in chain.raw:
                continue
            tx = utxo.parse_tx(bytes.fromhex(chain.raw[txid]))
            for txin in tx.inputs:
                if (txin.prev_txid, txin.prev_n) in owned:
                    spent += 1
            for n, out in enumerate(tx.outputs):
                if utxo.classify(out.script, params)[1] == address:
                    owned[(txid, n)] = out.value
                    received += 1
    return {"received": received, "spent": spent}


@pytest.mark.parametrize("key", UTXO_CHAINS)
def test_a_bitcoin_family_chain_is_indexed_and_a_lying_node_outvoted(tmp_path: Path, key: str) -> None:
    chain = fakeutxo.cached_chain(key, 20)
    first = 0 if key == "bitcoin-regtest" else 1  # the fakes have only the real genesis header for these two
    nodes = (node(chain, "liar", lie="output-value"), node(chain, "b"), node(chain, "c"))
    indexer, store = utxo_index(tmp_path, key, *nodes, batch_size=7, start_block=first)
    report = indexer.sync()
    assert (report.start, report.end) == (first, 20)
    assert report.rejected[0]["node"] == "fake-liar"
    assert "do not hash" in report.rejected[0]["reason"]
    coverage = store.coverage()
    assert coverage["family"] == "bitcoin"
    assert {c["value"] for c in coverage["checks"]} == {"header, pow, transactions"}
    assert {c["value"] for c in coverage["anchored"]} == {"quorum"}
    assert coverage["spends_of_unindexed_outputs"] == 0
    assert store.get_meta("block_mode") == ("rawtx" if key == "dogecoin" else "verbose2")
    for name in ("bob", "dave", "erin") + (("alice", "carol") if key != "dogecoin" else ()):
        address = fakeutxo.wallet_address(name, key)
        assert address is not None
        history = store.history(address, limit=1000)
        counts = {k: sum(1 for e in history if e["kind"] == k) for k in ("received", "spent")}
        assert counts == expected(chain, address, first, 20), name
        summary = store.summary(address)
        assert summary["outputs_received"] == counts["received"]
        assert summary["complete"] is (first == 0)
        assert summary["unspent_value"] <= summary["received_value"]


@pytest.mark.parametrize("lie", ["drop-tx", "header", "pow"])
def test_every_kind_of_lie_is_caught(tmp_path: Path, lie: str) -> None:
    chain = fakeutxo.cached_chain("litecoin", 20)
    nodes = (node(chain, "liar", lie=lie), node(chain, "b"), node(chain, "c"))
    indexer, store = utxo_index(tmp_path, "litecoin", *nodes, start_block=1)
    report = indexer.sync(until=8)
    assert report.end == 8
    assert report.rejected[0]["node"] == "fake-liar"
    words = {"drop-tx": "merkle root", "header": "header", "pow": "target"}[lie]
    assert words in report.rejected[0]["reason"]


def test_one_lying_node_alone_stops_sync(tmp_path: Path) -> None:
    chain = fakeutxo.cached_chain("bitcoin-regtest", 20)
    indexer, store = utxo_index(tmp_path, "bitcoin-regtest", node(chain, "liar", lie="header"))
    report = indexer.sync()
    assert report.stopped.startswith("nodes unavailable")
    assert store.tip() is None


def test_a_bitcoin_reorg_is_rolled_back(tmp_path: Path) -> None:
    chain = fakeutxo.cached_chain("bitcoin-regtest", 20)
    nodes = [node(chain, n, head=15) for n in "abc"]
    indexer, store = utxo_index(tmp_path, "bitcoin-regtest", *nodes, batch_size=4)
    assert indexer.sync().end == 15
    fork = chain.fork(12, "t")
    for n in nodes:
        n.switch(fork, 18)
    report = indexer.sync()
    assert report.reorgs[0]["ancestor"] == 11
    assert report.end == 18
    assert store.block_hash(14) == fork.blocks[14]["hash"]
    bob = fakeutxo.wallet_address("bob", "bitcoin-regtest")
    assert len(store.history(bob, limit=1000, kinds=["received"])) == expected(fork, bob, 0, 18)["received"]
    assert store.coverage()["spends_of_unindexed_outputs"] == 0


def test_a_node_on_its_own_branch_is_set_aside(tmp_path: Path) -> None:
    chain = fakeutxo.cached_chain("bitcoin-regtest", 20)
    nodes = [node(chain, n, head=10) for n in "abc"]
    indexer, store = utxo_index(tmp_path, "bitcoin-regtest", *nodes, batch_size=5)
    indexer.sync()
    nodes[0].switch(chain.fork(8, "alone"), 14)
    for n in nodes[1:]:
        n.head = 14
    report = indexer.sync()
    assert report.end == 14 and not report.reorgs
    assert report.rejected[0]["node"] == "fake-a"
    assert store.block_hash(9) == chain.blocks[9]["hash"]


def test_verify_off_and_a_later_start(tmp_path: Path) -> None:
    chain = fakeutxo.cached_chain("bitcoin-regtest", 20)
    indexer, store = utxo_index(tmp_path, "bitcoin-regtest", node(chain, "a"), verify="off", start_block=10)
    report = indexer.sync()
    assert (report.start, report.end) == (10, 20)
    coverage = store.coverage()
    assert coverage["checks"] == [{"from": 10, "to": 20, "value": "nothing"}]
    assert coverage["spends_of_unindexed_outputs"] > 0  # spends of coins from before block 10
    summary = store.summary(fakeutxo.wallet_address("bob", "bitcoin-regtest"))
    assert summary["complete"] is False and "before block 10" in summary["note"]


def test_a_transaction_and_its_inputs(tmp_path: Path) -> None:
    chain = fakeutxo.cached_chain("bitcoin-regtest", 20)
    indexer, store = utxo_index(tmp_path, "bitcoin-regtest", node(chain, "a"))
    indexer.sync()
    txid = chain.blocks[6]["tx"][1]
    tx = store.transaction(txid)
    assert tx is not None and tx["coinbase"] is False
    assert tx["inputs"][0]["value"] is not None and tx["inputs"][0]["address"]
    assert sum(o["value"] for o in tx["outputs"]) == tx["inputs"][0]["value"] - 1000
    assert store.transaction(chain.blocks[6]["tx"][0])["coinbase"] is True
    assert store.transaction("00" * 32) is None
    with pytest.raises(StoreError, match="no tokens"):
        store.history(fakeutxo.wallet_address("bob", "bitcoin-regtest"), token="x")
    with pytest.raises(StoreError, match="unknown kind"):
        store.history(fakeutxo.wallet_address("bob", "bitcoin-regtest"), kinds=["erc20"])
    pages, cursor = [], None
    bob = fakeutxo.wallet_address("bob", "bitcoin-regtest")
    while True:
        page = store.history(bob, limit=4, before=cursor)
        pages += page
        if len(page) < 4:
            break
        cursor = (page[-1]["block_number"], page[-1]["seq"])
    assert pages == store.history(bob, limit=1000)


def test_an_unreadable_block_stops_sync_rather_than_leave_holes(tmp_path: Path) -> None:
    chain = fakeutxo.FakeUtxoChain("litecoin", 6)
    block = chain.blocks[3]
    txid = block["tx"][1]
    raw = bytes.fromhex(chain.raw[txid])
    chain.raw[txid] = (raw[:4] + b"\x00\x08\x00\x00" + raw[-4:]).hex()  # an MWEB-only transaction
    for mode in ("full", "best", "off"):
        (tmp_path / mode).mkdir()
        indexer, _ = utxo_index(tmp_path / mode, "litecoin", node(chain, "a"), verify=mode, start_block=1)
        with pytest.raises(SyncError, match="block 3 cannot be read in full"):
            indexer.sync()


# -- Solana ----------------------------------------------------------------------------------------
def sol_index(tmp_path: Path, *nodes: fakesol.FakeSolNode, **settings: Any) -> tuple[Indexer, Store]:
    tmp_path.mkdir(exist_ok=True)
    store = Store(tmp_path / "solana.sqlite")
    return Indexer(Mesh("solana-devnet", list(nodes), strategy="priority"), store, Settings(**settings)), store


@pytest.fixture(scope="module")
def sol() -> fakesol.FakeSolChain:
    return fakesol.cached_chain(40)


def test_solana_slots_with_gaps_are_indexed(tmp_path: Path, sol: fakesol.FakeSolChain) -> None:
    indexer, store = sol_index(tmp_path, fakesol.FakeSolNode(sol, "a"), fakesol.FakeSolNode(sol, "b"), batch_size=6)
    report = indexer.sync()
    assert (report.start, report.end, report.blocks) == (0, 40, len(sol.blocks))
    assert store.block(3) is None and store.block(4) is not None  # slot 3 was skipped
    coverage = store.coverage()
    assert coverage["family"] == "solana"
    assert {c["value"] for c in coverage["checks"]} == {"signatures"}
    bob = fakesol.key("bob")
    assert store.summary(bob)["lamports_change"] == sol.lamports[bob] - 100 * fakesol.SOL
    dave = fakesol.key("dave")
    tokens = store.summary(dave)["token_changes"]
    assert tokens == [{"mint": fakesol.MINT, "change": sol.tokens[fakesol.TOKEN_ACCOUNTS["dave"]]}]
    by_account = store.history(fakesol.TOKEN_ACCOUNTS["dave"], limit=1000)
    assert by_account and all(e["kind"] == "spl" for e in by_account)
    sent = store.history(fakesol.key("alice"), kinds=["transaction"], limit=1000)
    assert len(sent) == sum(1 for s in sol.blocks if s)  # one transfer per slot after 0
    tx = store.transaction(sent[0]["signature"])
    assert tx is not None and {c["kind"] for c in tx["changes"]} == {"fee", "sol"}
    assert store.history(dave, token=fakesol.MINT, limit=1000) == [
        e for e in store.history(dave, limit=1000) if e["kind"] == "spl"
    ]
    rewards = store.history(fakesol.VALIDATOR, limit=1000)
    assert len(rewards) == len(sol.blocks) and rewards[0]["signature"] is None


def test_a_forged_signature_is_refused(tmp_path: Path, sol: fakesol.FakeSolChain) -> None:
    indexer, _ = sol_index(
        tmp_path, fakesol.FakeSolNode(sol, "liar", lie="signature"), fakesol.FakeSolNode(sol, "b"), batch_size=8
    )
    report = indexer.sync()
    assert report.end == 40
    assert "signature" in report.rejected[0]["reason"]


def test_made_up_results_pass_alone_but_not_a_content_quorum(tmp_path: Path, sol: fakesol.FakeSolChain) -> None:
    nodes = [fakesol.FakeSolNode(sol, "liar", lie="meta"), fakesol.FakeSolNode(sol, "b"), fakesol.FakeSolNode(sol, "c")]
    dave = fakesol.key("dave")
    truth = sol.tokens[fakesol.TOKEN_ACCOUNTS["dave"]]
    indexer, store = sol_index(tmp_path / "trusting", *nodes)
    assert not indexer.sync().rejected  # no hash commits to meta: nothing to catch it with
    assert store.summary(dave)["token_changes"][0]["change"] != truth
    indexer, store = sol_index(tmp_path / "quorum", *nodes, content_quorum=True)
    report = indexer.sync()
    assert report.rejected[0]["node"] == "fake-liar"
    assert store.summary(dave)["token_changes"][0]["change"] == truth
    assert {b["value"] for b in store.coverage()["traces"]} <= {"meta"}


def test_a_solana_fork_is_rolled_back(tmp_path: Path, sol: fakesol.FakeSolChain) -> None:
    nodes = [fakesol.FakeSolNode(sol, n, head=20) for n in "abc"]
    indexer, store = sol_index(tmp_path, *nodes, batch_size=5)
    assert indexer.sync().end == 20
    fork = sol.fork(15)
    for n in nodes:
        n.switch(fork)
    report = indexer.sync()
    assert report.reorgs[0]["ancestor"] == 14
    assert store.block_hash(16) == fork.blocks[16]["blockhash"]
    bob = fakesol.key("bob")
    assert store.summary(bob)["lamports_change"] == fork.lamports[bob] - 100 * fakesol.SOL


def test_slots_that_do_not_link_are_refused(tmp_path: Path, sol: fakesol.FakeSolChain) -> None:
    broken = fakesol.FakeSolChain(12)
    broken.blocks[5]["previousBlockhash"] = broken.blocks[1]["blockhash"]
    indexer, _ = sol_index(tmp_path, fakesol.FakeSolNode(broken, "a"), fakesol.FakeSolNode(sol, "b", head=12))
    report = indexer.sync()
    assert report.rejected[0]["node"] == "fake-a"
    assert "does not link" in report.rejected[0]["reason"]


# -- the API, per family ---------------------------------------------------------------------------
def test_the_api_follows_the_chain_family(tmp_path: Path, sol: fakesol.FakeSolChain) -> None:
    chain = fakeutxo.cached_chain("bitcoin-regtest", 20)
    indexer, btc = utxo_index(tmp_path, "bitcoin-regtest", node(chain, "a"))
    indexer.sync()
    bob = fakeutxo.wallet_address("bob", "bitcoin-regtest")
    assert route(btc, "/v1/health", {})["family"] == "bitcoin"
    page = route(btc, f"/v1/address/{bob}/history", {"limit": ["3"], "kinds": ["spent"]})
    assert page["address"] == bob and all(e["kind"] == "spent" for e in page["entries"])
    assert route(btc, f"/v1/tx/{chain.blocks[4]['tx'][0]}", {})["coinbase"] is True
    for path, query, problem in [
        ("/v1/address/0x" + "11" * 20 + "/summary", {}, "base58 or bech32"),
        (f"/v1/address/{bob}/history", {"kinds": ["erc20"]}, "received, spent"),
        (f"/v1/address/{bob}/history", {"token": ["x"]}, "no tokens"),
        ("/v1/tx/0x" + "11" * 32, {}, "64 hex digits"),
    ]:
        with pytest.raises(ApiError, match=problem):
            route(btc, path, query)

    indexer, store = sol_index(tmp_path, fakesol.FakeSolNode(sol, "a", head=10))
    indexer.sync()
    dave = fakesol.key("dave")
    assert route(store, f"/v1/address/{dave}/summary", {})["changes"] == {"spl": 4}
    page = route(store, f"/v1/address/{dave}/history", {"token": [fakesol.MINT]})
    assert len(page["entries"]) == 4
    signature = page["entries"][0]["signature"]
    assert route(store, f"/v1/tx/{signature}", {})["signature"] == signature
    for path, query, problem in [
        ("/v1/address/0x" + "11" * 20 + "/summary", {}, "base58 public key"),
        (f"/v1/address/{dave}/history", {"token": ["0x00"]}, "mint"),
        (f"/v1/address/{dave}/history", {"kinds": ["received"]}, "transaction, sol"),
        ("/v1/tx/0x" + "11" * 32, {}, "base58 signature"),
    ]:
        with pytest.raises(ApiError, match=problem):
            route(store, path, query)
