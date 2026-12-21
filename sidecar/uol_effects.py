"""What an EVM transaction will do, read from a simulation on the user's node.

Before a transaction with calldata is signed, the node runs it once with
`debug_traceCall` and the call tracer, logs included, against the latest
state. The token events it would emit say what it would move: every ERC-20,
ERC-721 and ERC-1155 transfer, every approval, and the native value passed
between contracts. The signed transaction carries that list under `effects`,
so a program (or the person reading its output) sees "this sends 1,000 of
this token to that address" before anything is broadcast.

It also closes a gap in the check on approvals: an approval the transaction
grants through another contract (a multicall, a router) is not in its
calldata, but it is in the simulation. The same rules apply to it, with the
same permissions.

A node without the debug API (most public endpoints) cannot do this; the
transaction is then signed as before and `effects` says it was not simulated.
"""

from __future__ import annotations

import uol_approvals
import uol_crypto
import uol_rpc

TRANSFER = uol_approvals.uol_tokens.TRANSFER
SINGLE = uol_approvals.uol_tokens.SINGLE
BATCH = uol_approvals.uol_tokens.BATCH
APPROVAL = uol_approvals.APPROVAL
APPROVAL_FOR_ALL = uol_approvals.APPROVAL_FOR_ALL
MAX_FRAMES = 2000


def _err(code: str, msg: str) -> ValueError:
    return ValueError("%s: %s" % (code, msg))


def _addr(word: str) -> str:
    return uol_crypto.eip55(str(word).lower()[-40:])


def _int(data: str, i: int) -> int:
    raw = str(data)[2:]
    return int(raw[64 * i:64 * (i + 1)] or "0", 16)


def _frames(root: dict):
    """Every call frame that did not revert, depth first, with its logs."""
    stack, seen = [root], 0
    while stack:
        frame = stack.pop()
        seen += 1
        if seen > MAX_FRAMES:
            raise _err("UOL-SIM-004", "the simulation has more than %d calls; it is not shown" % MAX_FRAMES)
        if not isinstance(frame, dict) or frame.get("error"):
            continue  # a reverted frame changes nothing, and neither do its children
        yield frame
        stack.extend(reversed(frame.get("calls") or []))


def read(trace: dict, sender: str) -> dict:
    me = sender.lower()
    transfers, approvals, native = [], [], []
    for frame in _frames(trace):
        value = int(str(frame.get("value") or "0x0"), 16)
        if value and frame is not trace:
            native.append({"from": _addr(frame.get("from", "0x0")), "to": _addr(frame.get("to", "0x0")),
                           "value": str(value)})
        for log in frame.get("logs") or []:
            topics = [str(t).lower() for t in log.get("topics") or []]
            if not topics:
                continue
            token = _addr(log.get("address", "0x0"))
            data = log.get("data") or "0x"
            if topics[0] == TRANSFER and len(topics) == 3:
                transfers.append({"standard": "erc20", "token": token, "from": _addr(topics[1]),
                                  "to": _addr(topics[2]), "amount": str(_int(data, 0))})
            elif topics[0] == TRANSFER and len(topics) == 4:
                transfers.append({"standard": "erc721", "token": token, "from": _addr(topics[1]),
                                  "to": _addr(topics[2]), "id": str(int(topics[3], 16))})
            elif topics[0] == SINGLE and len(topics) == 4:
                transfers.append({"standard": "erc1155", "token": token, "from": _addr(topics[2]),
                                  "to": _addr(topics[3]), "id": str(_int(data, 0)), "amount": str(_int(data, 1))})
            elif topics[0] == BATCH and len(topics) == 4:
                transfers.append({"standard": "erc1155", "token": token, "from": _addr(topics[2]),
                                  "to": _addr(topics[3]), "batch": True})
            elif topics[0] == APPROVAL and len(topics) == 3:
                amount = _int(data, 0)
                approvals.append({"standard": "erc20", "token": token, "owner": _addr(topics[1]),
                                  "spender": _addr(topics[2]), "amount": str(amount),
                                  "unlimited": amount >= uol_approvals.UNLIMITED, "grants": amount > 0})
            elif topics[0] == APPROVAL and len(topics) == 4:
                spender = _addr(topics[2])
                approvals.append({"standard": "erc721", "token": token, "owner": _addr(topics[1]),
                                  "spender": spender, "id": str(int(topics[3], 16)), "unlimited": False,
                                  "grants": int(spender, 16) != 0})
            elif topics[0] == APPROVAL_FOR_ALL and len(topics) == 3:
                on = _int(data, 0) != 0
                approvals.append({"standard": "all", "token": token, "owner": _addr(topics[1]),
                                  "spender": _addr(topics[2]), "unlimited": on, "grants": on})
    for t in transfers:
        t["yours"] = "out" if t["from"].lower() == me else "in" if t["to"].lower() == me else None
    leaving = [t for t in transfers if t["yours"] == "out"]
    return {"simulated": True, "by": "debug_traceCall on this node", "transfers": transfers,
            "approvals": [a for a in approvals if a["owner"].lower() == me], "native": native,
            "leaving_your_account": len(leaving)}


def simulate(chain: str, urls: list, call: dict, tx: dict) -> dict:
    """The effects of `call`, with every approval the sender would grant checked.

    The simulation is not a refusal by itself: a node without the debug API
    leaves the transaction as it was, and says so."""
    try:
        trace = uol_rpc.call_with_fallback(chain, urls, "debug_traceCall",
                                           [call, "latest", {"tracer": "callTracer", "tracerConfig": {"withLog": True}}],
                                           10.0)["result"]
    except Exception as exc:  # noqa: BLE001 - a node without the debug API is common
        return {"simulated": False, "reason": "the node did not trace the call (%s)" % str(exc)[:160]}
    if not isinstance(trace, dict):
        return {"simulated": False, "reason": "the node's trace is not a call frame"}
    if trace.get("error"):
        raise _err("UOL-SIM-003", "the call reverts in simulation (%s); nothing was signed" % trace.get("error"))
    out = read(trace, call["from"])
    kinds: dict = {}
    for a in out["approvals"]:
        if not a["grants"]:
            continue
        if a["standard"] == "all" and tx.get("approve_all") is not True:
            raise _err("UOL-APPROVE-002",
                       "in simulation, this transaction lets %s move every token of %s, now and later; if that is "
                       "meant, say \"approve_all\": true in the transaction" % (a["spender"], a["token"]))
        if a["standard"] != "all" and a["unlimited"] and tx.get("unlimited_approval") is not True:
            raise _err("UOL-APPROVE-001",
                       "in simulation, this transaction lets %s move an unlimited amount of %s, now and later; "
                       "approve the amount needed, or say \"unlimited_approval\": true in the transaction"
                       % (a["spender"], a["token"]))
        if a["spender"] not in kinds:
            code = uol_rpc.call_with_fallback(chain, urls, "eth_getCode", [a["spender"], "latest"], 10.0)["result"]
            kinds[a["spender"]] = uol_approvals._code_kind(code)
        a["spender_kind"] = kinds[a["spender"]]
        if a["spender_kind"] != "contract" and tx.get("spender_is_account") is not True:
            raise _err("UOL-APPROVE-003",
                       "in simulation, this transaction approves %s, which is not a contract; if it is meant, say "
                       "\"spender_is_account\": true in the transaction" % a["spender"])
    return out
