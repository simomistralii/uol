from __future__ import annotations

import sqlite3

import fakechain
import pytest
from fakechain import FakeEvmNode

from indexerlab.store import SCHEMA_VERSION, Store, StoreError


@pytest.fixture
def indexed(make_indexer, chain) -> Store:
    indexer, store, _ = make_indexer(FakeEvmNode(chain, "a"))
    indexer.sync()
    return store


def test_history_pages_newest_first_without_gaps(indexed: Store) -> None:
    carol = fakechain.account("carol")
    everything = indexed.history(carol, limit=1000)
    keys = [tuple(map(int, e["cursor"].split(":"))) for e in everything]
    assert keys == sorted(keys, reverse=True) and len(set(keys)) == len(keys)
    paged, before = [], None
    while True:
        page = indexed.history(carol, limit=7, before=before)
        paged += page
        if len(page) < 7:
            break
        before = tuple(map(int, page[-1]["cursor"].split(":")))
    assert [e["cursor"] for e in paged] == [e["cursor"] for e in everything]
    assert all(carol in (e.get("sender"), e.get("recipient"), e.get("created")) for e in everything)


def test_history_filters(indexed: Store) -> None:
    dave = fakechain.account("dave")
    erc = indexed.history(dave, kinds=["erc20"], limit=1000)
    assert erc and {e["kind"] for e in erc} == {"erc20"}
    by_token = indexed.history(dave, token=fakechain.NFT, limit=1000)
    assert by_token and {e["token"] for e in by_token} == {fakechain.NFT}
    assert indexed.history(dave, kinds=["transaction"], limit=5)[0]["entry"] == "transaction"
    assert indexed.history("0x" + "00" * 19 + "01") == []
    with pytest.raises(StoreError, match="unknown kind"):
        indexed.history(dave, kinds=["gift"])
    with pytest.raises(StoreError, match="limit"):
        indexed.history(dave, limit=0)


def test_internal_and_withdrawal_rows_are_found_by_address(indexed: Store) -> None:
    alice = fakechain.account("alice")
    kinds = {e["kind"] for e in indexed.history(alice, limit=1000) if e["entry"] == "transfer"}
    assert {"internal", "withdrawal", "native", "erc1155"} <= kinds
    internal = indexed.history(alice, kinds=["internal"], limit=1)[0]
    assert internal["sender"] == fakechain.ROUTER and internal["detail"] == "call"


def test_transaction_lookup_carries_its_transfers_and_block(indexed: Store, chain) -> None:
    tx = chain.blocks[1]["transactions"][1]  # dave -> router
    found = indexed.transaction(tx["hash"].upper().replace("0X", "0x"))
    assert found is not None
    assert [t["kind"] for t in found["transfers"]] == [
        "native",
        "internal",
        "internal",
        "internal",
        "erc721",
        "erc1155",
        "erc1155",
        "erc1155",
    ]
    assert found["block"]["checked"]
    assert indexed.transaction("0x" + "00" * 32) is None


def test_summary(indexed: Store) -> None:
    summary = indexed.summary(fakechain.account("dave"))
    assert summary["transactions"] == summary["sent"] == 10
    assert {t["standard"] for t in summary["tokens"]} == {"erc20", "erc721", "erc1155"}
    assert indexed.summary("0x" + "00" * 19 + "02")["first_block"] is None


def test_values_beyond_64_bits_survive(make_indexer, chain, tmp_path) -> None:
    store = Store(tmp_path / "big.sqlite")
    store.db.execute("INSERT INTO blocks VALUES (0,'0xa','0xb',0,0,'[]','[]','off',0,0,'x',0)")
    store.db.execute(
        "INSERT INTO transfers VALUES (0,0,NULL,NULL,'withdrawal',NULL,NULL,NULL,NULL,'0x01',?)", (str(2**255),)
    )
    assert store.history("0x01")[0]["value"] == 2**255


def test_readonly_and_schema_checks(tmp_path) -> None:
    with pytest.raises(StoreError, match="does not exist"):
        Store(tmp_path / "missing.sqlite", readonly=True)
    Store(tmp_path / "s.sqlite").close()
    raw = sqlite3.connect(tmp_path / "s.sqlite")
    raw.execute("UPDATE meta SET value = '99' WHERE key = 'schema_version'")
    raw.commit()
    raw.close()
    with pytest.raises(StoreError, match="schema 99"):
        Store(tmp_path / "s.sqlite")
    assert SCHEMA_VERSION == 2


def test_a_version_1_index_is_upgraded_in_place(tmp_path) -> None:
    Store(tmp_path / "s.sqlite").close()
    raw = sqlite3.connect(tmp_path / "s.sqlite")
    raw.execute("UPDATE meta SET value = '1' WHERE key = 'schema_version'")
    raw.execute("DROP TABLE utxo_outputs")
    raw.commit()
    raw.close()
    store = Store(tmp_path / "s.sqlite")
    assert store.get_meta("schema_version") == "2"
    assert store.family == "evm"
    store.db.execute("SELECT COUNT(*) FROM utxo_outputs").fetchone()


def test_writes_must_extend_the_tip(indexed: Store, chain) -> None:
    from indexerlab.store import BlockData, BlockRow

    row = BlockRow(41, "0x" + "11" * 32, "0x" + "22" * 32, 0, 0, [], [], "off", 0, 0, "x")
    with pytest.raises(StoreError, match="does not link"):
        indexed.write_blocks([BlockData(row, [], [])])
    row.number = 50
    with pytest.raises(StoreError, match="does not follow"):
        indexed.write_blocks([BlockData(row, [], [])])
    assert indexed.rollback_to(100) == []
