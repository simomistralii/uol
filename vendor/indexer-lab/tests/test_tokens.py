from __future__ import annotations

import pytest

from indexerlab import tokens
from indexerlab.tokens import Malformed, decode_log


def addr_topic(n: int) -> str:
    return "0x" + "00" * 12 + f"{n:040x}"


def word(n: int) -> str:
    return f"{n:064x}"


def test_topics_come_from_registry_lab_abis() -> None:
    # keccak("Transfer(address,address,uint256)") etc., the well-known values.
    assert tokens.TRANSFER == "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef"
    assert tokens.TRANSFER_SINGLE == "0xc3d58168c5ae7397731d063d5bbf3d657854427343f4c083240f7aacaa2d0f62"
    assert tokens.TRANSFER_BATCH == "0x4a39dc06d4c0dbc64b70af90fd698a233a518aa5d07e595d983b8c0526c8f7fb"


def test_erc20_and_erc721_are_told_apart_by_shape() -> None:
    erc20 = decode_log(
        {"address": "0xAA", "topics": [tokens.TRANSFER, addr_topic(1), addr_topic(2)], "data": "0x" + word(5)}, 0
    )
    assert [(t.standard, t.value, t.token_id) for t in erc20] == [("erc20", 5, None)]
    erc721 = decode_log(
        {"address": "0xbb", "topics": [tokens.TRANSFER, addr_topic(1), addr_topic(2), "0x" + word(9)], "data": "0x"}, 3
    )
    assert [(t.standard, t.value, t.token_id, t.log_index) for t in erc721] == [("erc721", 1, 9, 3)]
    assert erc20[0].token == "0xaa"


def test_erc1155_single_and_batch() -> None:
    single = decode_log(
        {
            "address": "0xcc",
            "topics": [tokens.TRANSFER_SINGLE, addr_topic(9), addr_topic(1), addr_topic(2)],
            "data": "0x" + word(7) + word(3),
        },
        0,
    )
    assert [(t.token_id, t.value) for t in single] == [(7, 3)]
    data = "0x" + word(64) + word(160) + word(2) + word(1) + word(2) + word(2) + word(10) + word(20)
    batch = decode_log(
        {
            "address": "0xcc",
            "topics": [tokens.TRANSFER_BATCH, addr_topic(9), addr_topic(1), addr_topic(2)],
            "data": data,
        },
        1,
    )
    assert [(t.token_id, t.value, t.batch_index) for t in batch] == [(1, 10, 0), (2, 20, 1)]


def test_other_logs_are_not_transfers() -> None:
    assert decode_log({"address": "0xaa", "topics": ["0x" + "12" * 32], "data": "0x"}, 0) == []
    assert decode_log({"address": "0xaa", "topics": [], "data": "0x"}, 0) == []


@pytest.mark.parametrize(
    "log",
    [
        {"topics": [tokens.TRANSFER, addr_topic(1), addr_topic(2)], "data": "0x"},  # no amount
        {"topics": [tokens.TRANSFER, addr_topic(1)], "data": "0x" + word(1)},
        {"topics": [tokens.TRANSFER, "0x" + "ff" * 32, addr_topic(2)], "data": "0x" + word(1)},  # not an address
        {"topics": [tokens.TRANSFER_SINGLE, addr_topic(1), addr_topic(1), addr_topic(2)], "data": "0x" + word(1)},
        {"topics": [tokens.TRANSFER_SINGLE, addr_topic(1), addr_topic(2)], "data": "0x" + word(1) + word(1)},
        {
            "topics": [tokens.TRANSFER_BATCH, addr_topic(1), addr_topic(1), addr_topic(2)],
            "data": "0x" + word(64) + word(128) + word(1) + word(1) + word(2) + word(1) + word(1),
        },  # lengths differ
        {
            "topics": [tokens.TRANSFER_BATCH, addr_topic(1), addr_topic(1), addr_topic(2)],
            "data": "0x" + word(64) + word(4096) + word(0),
        },  # offset out of range
        {
            "topics": [tokens.TRANSFER_BATCH, addr_topic(1), addr_topic(1), addr_topic(2)],
            "data": "0x" + word(64) + word(96) + word(2**200),
        },  # length runs past the data
        {"topics": [tokens.TRANSFER, addr_topic(1), addr_topic(2)], "data": "0xzz"},
    ],
)
def test_malformed_logs_are_refused(log: dict) -> None:
    with pytest.raises(Malformed):
        decode_log({"address": "0xaa", **log}, 0)


def test_decode_receipts_counts_malformed_and_keeps_positions() -> None:
    good = {"address": "0xaa", "topics": [tokens.TRANSFER, addr_topic(1), addr_topic(2)], "data": "0x" + word(5)}
    bad = {"address": "0xaa", "topics": [tokens.TRANSFER, addr_topic(1)], "data": "0x"}
    per_tx, malformed = tokens.decode_receipts([{"logs": [bad, good]}, {"logs": [good]}])
    assert malformed == 1
    assert [[t.log_index for t in tx] for tx in per_tx] == [[1], [2]]
