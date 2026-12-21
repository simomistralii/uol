"""Streams of new blocks and events, read from the user's own nodes.

The interpreter owns the loop and the cursors; this module answers one question
at a time, "what is new since this cursor?", for every node of a stream at
once. So nothing is fetched that the program has not asked for (the program
pulls, which is the backpressure), a `break` ends the stream with no call left
running, and the sidecar keeps no state between calls.

A cursor is the next height to read and the hash of the block before it, so a
block whose parent is not the block this stream gave before is marked
`reorg: true`. Events are EVM logs of one contract and one event, decoded with
the signature the program gives, as `events()` decodes them.
"""

from __future__ import annotations

import time

import uol_abi
import uol_crypto
import uol_rpc

KINDS = ("blocks", "events")
MAX_BATCH = 50          # items per node per call
MAX_WAIT = 30           # seconds one call may wait for something new
PAUSES = (1, 2, 4, 8)   # then every 15 seconds
EVM = ("eth", "bnb", "polygon", "arbitrum", "optimism", "base", "avalanche")


def _err(code: str, msg: str) -> ValueError:
    return ValueError("%s: %s" % (code, msg))


def _call(target: dict, method: str, params: list, timeout: float = 10.0):
    return uol_rpc.call_with_fallback(target["chain"], target["urls"], method, params, timeout,
                                      target.get("network"))["result"]


def _family(target: dict) -> str:
    try:
        fam = uol_crypto.family_of(uol_crypto.normalize_chain(target["chain"]))
    except ValueError as exc:
        raise _err("UOL-STREAM-001", str(exc)) from None
    if fam in EVM:
        return "evm"
    if fam in ("btc", "ltc", "doge"):
        return "btc"
    if fam == "sol":
        return "sol"
    raise _err("UOL-STREAM-001", "no stream is built for %s" % target["chain"])


def tip(target: dict) -> int:
    fam = _family(target)
    if fam == "evm":
        return int(_call(target, "eth_blockNumber", []), 16)
    if fam == "btc":
        return int(_call(target, "getblockcount", []))
    return int(_call(target, "getSlot", [{"commitment": "confirmed"}]))


def _block(target: dict, height: int) -> dict | None:
    """One block's header, or None when there is none at that height yet."""
    fam = _family(target)
    if fam == "evm":
        b = _call(target, "eth_getBlockByNumber", [hex(height), False])
        if not b:
            return None
        if int(b["number"], 16) != height:
            raise _err("UOL-STREAM-003", "asked for block %d, the node answered block %s" % (height, b["number"]))
        return {"height": height, "hash": b["hash"], "parent": b["parentHash"], "time": int(b["timestamp"], 16),
                "txs": len(b.get("transactions") or [])}
    if fam == "btc":
        h = _call(target, "getblockhash", [height])
        head = _call(target, "getblockheader", [h])
        if int(head["height"]) != height or head["hash"] != h:
            raise _err("UOL-STREAM-003", "asked for block %d, the node answered another header" % height)
        return {"height": height, "hash": h, "parent": head.get("previousblockhash"), "time": int(head["time"]),
                "txs": int(head.get("nTx", 0))}
    b = _call(target, "getBlock", [height, {"transactionDetails": "none", "rewards": False,
                                            "maxSupportedTransactionVersion": 0, "commitment": "confirmed"}])
    if not b:
        return None
    return {"height": height, "hash": b["blockhash"], "parent": b["previousBlockhash"],
            "time": b.get("blockTime"), "txs": None, "parent_slot": b.get("parentSlot")}


def _sol_slots(target: dict, start: int, end: int) -> list:
    """The slots between start and end that hold a block (Solana skips some)."""
    return [int(s) for s in _call(target, "getBlocks", [start, end, {"commitment": "confirmed"}])]


def _start(target: dict, opts: dict) -> dict:
    """The first cursor: from the height asked (one for every node, or a map
    from chain to height), or just after the tip."""
    start = opts.get("from")
    if isinstance(start, dict):
        start = start.get(target["chain"])
    if start is not None:
        if isinstance(start, bool) or not isinstance(start, int):
            raise _err("UOL-STREAM-002", "\"from\" is a height, or a map from chain to height")
        start = int(start)
        if start < 0:
            raise _err("UOL-STREAM-002", "\"from\" is a height, 0 or more")
        before = None
        if start > 0 and opts["kind"] == "blocks":
            prev = _block(target, start - 1) if _family(target) != "sol" else None
            before = prev["hash"] if prev else None
        return {"next": start, "last_hash": before}
    t = tip(target)
    head = _block(target, t) if opts["kind"] == "blocks" and _family(target) != "sol" else None
    return {"next": t + 1, "last_hash": head["hash"] if head else None}


def _new_blocks(target: dict, cursor: dict, most: int) -> tuple:
    top = tip(target)
    out, nxt, last = [], cursor["next"], cursor.get("last_hash")
    if _family(target) == "sol":
        if nxt > top:
            return out, cursor
        slots = _sol_slots(target, nxt, min(top, nxt + 10 * MAX_BATCH))[:most]
        for slot in slots:
            b = _block(target, slot)
            if b is None:
                continue
            b["reorg"] = last is not None and b["parent"] != last
            out.append(b)
            last = b["hash"]
        nxt = (slots[-1] + 1) if len(slots) == most and slots else min(top, nxt + 10 * MAX_BATCH) + 1
        return out, {"next": nxt, "last_hash": last}
    while nxt <= top and len(out) < most:
        b = _block(target, nxt)
        if b is None:
            break
        b["reorg"] = last is not None and b["parent"] != last
        out.append(b)
        last = b["hash"]
        nxt += 1
    return out, {"next": nxt, "last_hash": last}


def _new_events(target: dict, cursor: dict, opts: dict, most: int) -> tuple:
    if _family(target) != "evm":
        raise _err("UOL-STREAM-001", "events are EVM logs; %s is not an EVM chain" % target["chain"])
    top = tip(target)
    nxt = cursor["next"]
    if nxt > top:
        return [], cursor
    end = min(top, nxt + uol_abi.MAX_BLOCK_RANGE - 1)
    got = uol_abi.events(target["chain"], target["urls"], opts["address"], opts["event"], nxt, end,
                         network=target.get("network"))
    rows = got.get("events", [])
    if len(rows) > most:
        # stop at the last block that fits whole, so no event is given twice or lost
        cut = rows[most - 1]["block"]
        rows = [r for r in rows if r["block"] < cut] or [r for r in rows if r["block"] == cut]
        end = rows[-1]["block"]
    return rows, {"next": end + 1, "last_hash": None}


def check(opts: dict) -> dict:
    kind = opts.get("kind")
    if kind not in KINDS:
        raise _err("UOL-STREAM-002", "a stream is of \"blocks\" or \"events\", not %r" % (kind,))
    if kind == "events":
        if not isinstance(opts.get("address"), str) or not isinstance(opts.get("event"), str):
            raise _err("UOL-STREAM-002", "an events stream needs \"address\" (the contract) and \"event\" "
                                         "(its signature, as events() takes it)")
        uol_abi.parse_signature(opts["event"], "event")
    return opts


def next_items(targets: list, cursors: list, opts: dict, wait: float, most: int,
               clock=time.monotonic, sleep=time.sleep) -> dict:
    """What is new on every node since its cursor, waiting up to `wait` seconds
    for something. Returns the items (each names its chain) and the new cursors."""
    check(opts)
    if not targets or len(cursors) != len(targets):
        raise _err("UOL-STREAM-002", "a stream reads one or more nodes, with one cursor each")
    most = max(1, min(int(most), MAX_BATCH))
    wait = max(0.0, min(float(wait), MAX_WAIT))
    for t in targets:
        _family(t)
    cursors = [c if c else _start(t, opts) for t, c in zip(targets, cursors)]
    begun, polls = clock(), 0
    while True:
        per_node = []
        for i, t in enumerate(targets):
            if opts["kind"] == "blocks":
                got, cursors[i] = _new_blocks(t, cursors[i], most)
            else:
                got, cursors[i] = _new_events(t, cursors[i], opts, most)
            for g in got:
                g["chain"] = t["chain"]
            per_node.append(got)
        # one from each node in turn, so no node's backlog crowds out the others
        items = [row[k] for k in range(max(map(len, per_node), default=0)) for row in per_node if k < len(row)]
        polls += 1
        left = wait - (clock() - begun)
        if items or left <= 0:
            return {"items": items, "cursors": cursors, "polls": polls}
        pause = PAUSES[polls - 1] if polls <= len(PAUSES) else 15
        sleep(min(pause, left))
