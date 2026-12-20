from __future__ import annotations

import copy

import fakechain
import pytest

from indexerlab import traces


def statuses(chain: fakechain.FakeChain, n: int) -> list[int | None]:
    return [int(r["status"], 16) for r in chain.receipts[n]]


@pytest.mark.parametrize("n", [1, 5, 7, 9])
def test_both_trace_formats_give_the_same_transfers(chain: fakechain.FakeChain, n: int) -> None:
    txs = chain.blocks[n]["transactions"]
    a = traces.from_call_tracer(chain.call_traces(n), txs, statuses(chain, n))
    b, rewards = traces.from_parity(chain.parity_traces(n), chain.blocks[n]["hash"], txs, statuses(chain, n))
    assert traces.digest(a) == traces.digest(b)
    assert [i.path for i in a] == [i.path for i in b]
    assert rewards == []


def test_what_counts_as_moved(chain: fakechain.FakeChain) -> None:
    found = traces.from_call_tracer(chain.call_traces(1), chain.blocks[1]["transactions"], statuses(chain, 1))
    # CALL to alice, CREATE2 with 7, SELFDESTRUCT of 7; not the DELEGATECALL's value, not the reverted CALL
    # nor the CALL inside it.
    assert [(i.kind, i.recipient, i.value, i.path) for i in found] == [
        ("call", fakechain.account("alice"), 10**13, (0,)),
        ("create2", fakechain.contract("child-1-main"), 7, (3,)),
        ("selfdestruct", fakechain.account("carol"), 7, (3, 0)),
    ]


def test_a_failed_transaction_moves_nothing_inside(chain: fakechain.FakeChain) -> None:
    n = 7  # 7 % 5 == 2: alice's call to the router fails
    txs = chain.blocks[n]["transactions"]
    failing = next(i for i, r in enumerate(chain.receipts[n]) if r["status"] == "0x0")
    found = traces.from_call_tracer(chain.call_traces(n), txs, statuses(chain, n))
    assert all(i.tx_index != failing for i in found)
    assert traces.failed_transactions("callTracer", chain.call_traces(n)) == {failing}
    assert traces.failed_transactions("parity", chain.parity_traces(n)) == {failing}


@pytest.mark.parametrize(
    ("change", "message"),
    [
        (lambda t: t.pop(), "traces for"),
        (lambda t: t[0].update(txHash="0x" + "12" * 32), "is for transaction"),
        (lambda t: t[0]["result"].update(value="0x1"), "moves"),
        (lambda t: t[0]["result"].update(**{"from": fakechain.account("dave")}), "outer call is from"),
        (lambda t: t[0]["result"].update(to=fakechain.account("dave")), "goes to"),
        (lambda t: t[0]["result"].update(error="out of gas"), "receipt the opposite"),
        (lambda t: t.__setitem__(0, "nope"), "not an object"),
        (lambda t: t[0].update(result="nope"), "no call frame"),
        (lambda t: t[0].update(error="tracer crashed", result=None) or t[0].pop("result"), "could not trace"),
    ],
)
def test_traces_that_do_not_fit_the_block_are_refused(chain: fakechain.FakeChain, change, message: str) -> None:
    answer = copy.deepcopy(chain.call_traces(1))
    change(answer)
    with pytest.raises(traces.TraceError, match=message):
        traces.from_call_tracer(answer, chain.blocks[1]["transactions"], statuses(chain, 1))


@pytest.mark.parametrize(
    ("change", "message"),
    [
        (lambda t: t[0].update(blockHash="0x" + "12" * 32), "is for block"),
        (lambda t: t[0].update(transactionPosition=99), "position"),
        (lambda t: t[0].update(transactionHash="0x" + "12" * 32), "another transaction"),
        (lambda t: t.pop(0), "outer call|cover"),
        (lambda t: t.__setitem__(0, 5), "not an object"),
    ],
)
def test_parity_traces_that_do_not_fit_are_refused(chain: fakechain.FakeChain, change, message: str) -> None:
    answer = copy.deepcopy(chain.parity_traces(1))
    change(answer)
    with pytest.raises(traces.TraceError, match=message):
        traces.from_parity(answer, chain.blocks[1]["hash"], chain.blocks[1]["transactions"], statuses(chain, 1))


def test_parity_rewards_and_failed_ancestors(chain: fakechain.FakeChain) -> None:
    answer = copy.deepcopy(chain.parity_traces(1))
    answer.append(
        {
            "type": "reward",
            "blockHash": chain.blocks[1]["hash"],
            "action": {"author": fakechain.account("bob"), "value": "0x10", "rewardType": "block"},
        }
    )
    found, rewards = traces.from_parity(
        answer, chain.blocks[1]["hash"], chain.blocks[1]["transactions"], statuses(chain, 1)
    )
    assert rewards == [traces.Reward(fakechain.account("bob"), 16, "block")]
    # The CALL under the reverted frame carries no error of its own, and is still left out.
    assert all(i.recipient != fakechain.account("carol") or i.kind == "selfdestruct" for i in found)


def test_digest_ignores_paths_but_not_amounts() -> None:
    a = [traces.Internal(0, (0,), "call", "0x1", "0x2", 5)]
    b = [traces.Internal(0, (1,), "call", "0x1", "0x2", 5)]
    c = [traces.Internal(0, (0,), "call", "0x1", "0x2", 6)]
    assert traces.digest(a) == traces.digest(b) != traces.digest(c)
    assert traces.as_dicts(a)[0]["value"] == 5
