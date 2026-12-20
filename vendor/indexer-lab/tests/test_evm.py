"""Tampering with any committed value is caught."""

from __future__ import annotations

import copy
from typing import Any

import fakechain
import pytest

from indexerlab import evm


def block_and_receipts(chain: fakechain.FakeChain, number: int) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    return copy.deepcopy(chain.blocks[number]), copy.deepcopy(chain.receipts[number])


def test_honest_blocks_check_out(chain: fakechain.FakeChain) -> None:
    for number in (0, 1, 3, 5, 12):
        block, receipts = block_and_receipts(chain, number)
        report = evm.verify_block(block, receipts)
        assert report.ok and not report.unchecked, report.as_dict()
        assert set(report.checked) == {"header", "transactions", "senders", "withdrawals", "receipts"}


TAMPER = {
    "header field": (lambda b, r: b.update(timestamp=hex(evm.to_int(b["timestamp"]) + 1)), "header"),
    "tx value": (lambda b, r: b["transactions"][0].update(value="0x1"), "do not hash"),
    "tx from": (lambda b, r: b["transactions"][0].update(**{"from": fakechain.account("dave")}), "another sender"),
    "tx dropped": (lambda b, r: b["transactions"].pop(), "transactionsRoot"),
    "tx reordered": (lambda b, r: b["transactions"].reverse(), "transactionIndex"),
    "withdrawal": (lambda b, r: b["withdrawals"][0].update(amount="0x1"), "withdrawalsRoot"),
    "log data": (lambda b, r: r[2]["logs"][0].update(data="0x" + "00" * 31 + "01"), "receiptsRoot"),
    "log removed": (lambda b, r: r[2]["logs"].pop(), "receiptsRoot"),
    "status": (lambda b, r: r[0].update(status="0x0"), "receiptsRoot"),
    "receipt from": (lambda b, r: r[0].update(**{"from": fakechain.account("dave")}), "from differs"),
    "gas used": (lambda b, r: r[0].update(gasUsed="0x1"), "gasUsed"),
    "gas price": (lambda b, r: r[0].update(effectiveGasPrice="0x1"), "effectiveGasPrice"),
    "receipt missing": (lambda b, r: r.pop(), "receipts for"),
    "receipt for another tx": (
        lambda b, r: r[0].update(transactionHash=r[1]["transactionHash"]),
        "another transaction",
    ),
    "receipt block": (lambda b, r: r[0].update(blockHash="0x" + "11" * 32), "blockHash"),
}


@pytest.mark.parametrize("name", sorted(TAMPER))
def test_tampering_is_caught(chain: fakechain.FakeChain, name: str) -> None:
    block, receipts = block_and_receipts(chain, 6)  # 3 txs incl. a token transfer at index 2
    change, expected = TAMPER[name]
    change(block, receipts)
    report = evm.verify_block(block, receipts)
    assert not report.ok
    assert any(expected in p for p in report.problems), report.problems


def test_created_contract_address_is_checked(chain: fakechain.FakeChain) -> None:
    block, receipts = block_and_receipts(chain, 3)
    creation = next(i for i, t in enumerate(block["transactions"]) if t["to"] is None)
    assert receipts[creation]["contractAddress"]
    assert evm.verify_block(block, receipts).ok
    receipts[creation]["contractAddress"] = fakechain.account("bob")
    assert any("contractAddress" in p for p in evm.verify_block(block, receipts).problems)


def test_unknown_transaction_type_is_unchecked_not_wrong(chain: fakechain.FakeChain) -> None:
    block, _ = block_and_receipts(chain, 1)
    block["transactions"][0]["type"] = "0x7e"  # an OP-stack deposit, say
    report = evm.verify_block(block)
    assert any("0x7e" in u for u in report.unchecked)
    assert "transactions" not in report.checked


def test_header_with_a_gap_in_fork_fields_is_unchecked(chain: fakechain.FakeChain) -> None:
    block, _ = block_and_receipts(chain, 1)
    del block["blobGasUsed"]
    report = evm.verify_block(block)
    assert any("blobGasUsed" in u for u in report.unchecked)


def test_verify_needs_full_transactions(chain: fakechain.FakeChain) -> None:
    with pytest.raises(evm.EncodingError):
        evm.verify_block(chain.block(1, False))


@pytest.mark.parametrize("bad", [True, "12", "0xzz", None])
def test_quantities_are_strict(bad: object) -> None:
    with pytest.raises(evm.EncodingError):
        evm.to_int(bad)


@pytest.mark.parametrize("bad", ["abc", "0xabc", "0xzz", 5])
def test_data_is_strict(bad: object) -> None:
    with pytest.raises(evm.EncodingError):
        evm.to_bytes(bad)


def test_legacy_pre_eip155_signatures_recover() -> None:
    from indexerlab import secp256k1

    tx = {
        "type": "0x0",
        "nonce": "0x0",
        "gasPrice": "0x1",
        "gas": "0x5208",
        "to": fakechain.account("bob"),
        "value": "0x1",
        "input": "0x",
        "v": "0x1b",
    }
    digest, recid = evm.signing_hash(tx)
    assert recid == 0
    r_id, r, s = secp256k1.sign(digest, 7, 99)
    tx.update(v=hex(27 + r_id), r=hex(r), s=hex(s))
    assert evm.sender(tx) == evm.address_of(secp256k1.public_key(7))
    tx["v"] = "0x1"
    with pytest.raises(evm.EncodingError):
        evm.signing_hash(tx)
