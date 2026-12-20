"""The encoders and the verifier against answers recorded from a real geth node."""

from __future__ import annotations

from collections import Counter

from conftest import recorded

from indexerlab import evm, rlp, traces
from indexerlab.trie import ordered_root


def full_blocks() -> dict[str, dict]:
    out = {}
    for _, _request, result in recorded():
        if isinstance(result, dict) and "transactionsRoot" in result:
            out[result["hash"]] = result
    return out


def test_every_recorded_header_hashes_to_its_block_hash() -> None:
    blocks = full_blocks()
    assert len(blocks) >= 8
    fields = set()
    for block_hash, block in blocks.items():
        assert evm.hexstr(evm.header_hash(block)) == block_hash
        fields |= set(block)
    # Covers every optional header field up to Amsterdam's.
    for name, _ in evm.OPTIONAL_HEADER_FIELDS:
        assert name in fields


def test_raw_header_round_trips_through_our_field_order() -> None:
    ((_, _, raw),) = [x for x in recorded("debug_getRawHeader/get-block-n.io")]
    items = rlp.decode(bytes.fromhex(raw[2:]))
    names = [*evm.HEADER_FIELDS, *evm.OPTIONAL_HEADER_FIELDS][: len(items)]
    block = {
        name: ("0x" + value.hex()) if kind == "bytes" else hex(int.from_bytes(value, "big"))
        for (name, kind), value in zip(names, items)
    }
    assert evm.hexstr(evm.header_rlp(block)) == raw


def recorded_transactions() -> dict[str, dict]:
    txs = {}
    for _, _, result in recorded():
        if isinstance(result, dict) and "transactions" in result:
            for tx in result["transactions"]:
                if isinstance(tx, dict):
                    txs[tx["hash"]] = tx
        if isinstance(result, dict) and "hash" in result and "nonce" in result and "input" in result:
            txs[result["hash"]] = result
    return txs


def test_transaction_hashes_and_senders_for_every_type() -> None:
    txs = recorded_transactions()
    types = Counter(tx["type"] for tx in txs.values())
    assert {"0x0", "0x1", "0x2", "0x3", "0x4"} <= set(types)
    for tx_hash, tx in txs.items():
        assert evm.hexstr(evm.tx_hash(tx)) == tx_hash
        assert evm.sender(tx) == tx["from"].lower()


def test_raw_transaction_matches_geth_encoding() -> None:
    ((_, request, raw),) = list(recorded("debug_getRawTransaction/*.io"))
    tx = recorded_transactions()[request["params"][0]]
    assert evm.hexstr(evm.tx_envelope(tx)) == raw


def test_raw_receipts_match_geth_encoding() -> None:
    ((_, request, raw),) = list(recorded("debug_getRawReceipts/*.io"))
    raw_block = next(r for _, q, r in recorded("debug_getRawBlock/*.io"))
    decoded = rlp.decode(bytes.fromhex(raw_block[2:]))
    header = decoded[0]
    assert ordered_root([bytes.fromhex(r[2:]) for r in raw]) == header[5]  # receiptsRoot


def test_recorded_blocks_verify_with_their_receipts() -> None:
    blocks = full_blocks()
    checked = 0
    for _, _, result in recorded("eth_getBlockReceipts/*.io"):
        if not result:
            continue
        block = blocks.get(result[0]["blockHash"])
        if block is None or not block["transactions"] or isinstance(block["transactions"][0], str):
            continue
        report = evm.verify_block(block, result)
        assert report.ok, report.problems
        assert {"header", "transactions", "senders", "receipts"} <= set(report.checked)
        checked += 1
    assert checked >= 2


def test_pre_byzantium_receipts_hash_with_their_state_root() -> None:
    receipts = next(r for _, q, r in recorded("eth_getBlockReceipts/get-block-receipts-n.io"))
    assert all("root" in r and "status" not in r for r in receipts)
    block = full_blocks()[receipts[0]["blockHash"]]
    assert evm.hexstr(ordered_root([evm.receipt_envelope(r) for r in receipts])) == block["receiptsRoot"]


def test_recorded_call_traces_keep_only_value_that_moved() -> None:
    ((_, _, result),) = list(recorded("debug_traceBlockByNumber/calltracer-block-with-reverted-tx.io"))
    txs = [
        {
            "hash": r["txHash"],
            "from": r["result"]["from"],
            "to": r["result"].get("to"),
            "value": r["result"].get("value", "0x0"),
        }
        for r in result
    ]
    found = traces.from_call_tracer(result, txs, [None] * len(txs))
    # The reverted CALL and every STATICCALL are left out; one 1-wei CALL moved value.
    assert [(i.tx_index, i.kind, i.value) for i in found] == [(1, "call", 1)]
    assert traces.failed_transactions("callTracer", result) == {0}
