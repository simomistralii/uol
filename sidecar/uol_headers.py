"""Bitcoin headers from a checkpoint: the chain with the most work among your nodes.

`inclusion` (uol_spv) checks a transaction's block and the headers above it, but
only that each header has its own proof of work and names the one before. A node
that controls what it shows could still serve an easier chain of its own, or one
that left the real chain before the block.

Here a program gives a checkpoint, a block it already trusts by height and hash.
Each endpoint of the node is asked for its own chain, from its tip back to the
checkpoint, and every header above the checkpoint is held to the consensus rules
Bitcoin Core applies to a header (validation of `CheckBlockHeader` and
`ContextualCheckBlockHeader`, the parts that need no block body):

- it names the header before it, and its hash is what the node says it is;
- its proof of work meets its own target, no easier than the network's limit;
- its `bits` are exactly what `GetNextWorkRequired` gives: the same as the block
  before inside a 2016-block period, and the retarget of `pow.cpp` at a period's
  start (the time span clamped to a quarter and four times two weeks), with
  testnet's 20-minute minimum-difficulty rule, testnet4's rule (BIP-94) of
  retargeting from the period's first block, and regtest's no retargeting;
- its time is after the median of the eleven before it, and not more than two
  hours ahead of this machine's clock.

The header at the checkpoint's height must be the checkpoint. Among the
endpoints whose chain passes, the one with the most work wins, which is the
rule that makes SPV safe with a single honest node among several. The answer
says what each endpoint served and why one was set aside.

Not checked: a block's contents, BIP-34/65/66 version floors, and signet's block
signature, which lives in the coinbase, not the header.
"""

from __future__ import annotations

import time
import urllib.parse

import uol_rpc
import uol_spv

INTERVAL = 2016
TIMESPAN = 14 * 24 * 60 * 60
SPACING = 10 * 60
MAX_FUTURE = 2 * 60 * 60
#: the most headers read from one endpoint: about ten weeks of mainnet blocks
MAX_HEADERS = 10_000

_MAIN_LIMIT = (1 << 224) - 1
#: powLimit (exact, not compact), and the rules of each network's chainparams
NETWORKS = {
    "mainnet": {"limit": _MAIN_LIMIT, "min_difficulty": False, "no_retarget": False, "bip94": False},
    "testnet3": {"limit": _MAIN_LIMIT, "min_difficulty": True, "no_retarget": False, "bip94": False},
    "testnet4": {"limit": _MAIN_LIMIT, "min_difficulty": True, "no_retarget": False, "bip94": True},
    "signet": {"limit": int("00000377ae" + "00" * 27, 16), "min_difficulty": False, "no_retarget": False,
               "bip94": False},
    "regtest": {"limit": int("7fffff" + "00" * 29, 16), "min_difficulty": True, "no_retarget": True,
                "bip94": False},
}
#: a testnet node is testnet3 or testnet4; its genesis says which
TESTNET_GENESIS = {
    "000000000933ea01ad0ee984209779baaec3ced90fa3f408719526f8d77f4943": "testnet3",
    "00000000da84f2bafbbc53dee25a72ae507ff4914b867c565be350b0da8bf043": "testnet4",
}


def _err(code: str, message: str) -> uol_spv.SPVError:
    return uol_spv._err(code, message)


def compact(target: int) -> int:
    """arith_uint256::GetCompact for a non-negative target."""
    size = (target.bit_length() + 7) // 8
    if size <= 3:
        mantissa = target << (8 * (3 - size))
    else:
        mantissa = target >> (8 * (size - 3))
    if mantissa & 0x00800000:
        mantissa >>= 8
        size += 1
    return mantissa | (size << 24)


def retarget(last_bits: int, last_time: int, first_time: int, rules: dict, first_bits: int | None = None) -> int:
    """CalculateNextWorkRequired: the bits of the first block of a new period."""
    if rules["no_retarget"]:
        return last_bits
    actual = last_time - first_time
    actual = min(max(actual, TIMESPAN // 4), TIMESPAN * 4)
    base = first_bits if rules["bip94"] else last_bits
    new = uol_spv.target_of(base) * actual // TIMESPAN
    return compact(min(new, rules["limit"]))


def permitted(height: int, old_bits: int, new_bits: int, rules: dict) -> bool:
    """PermittedDifficultyTransition, as Bitcoin Core checks a header chain before
    it has the whole period (a bound, not the exact value)."""
    if rules["min_difficulty"]:
        return True
    if height % INTERVAL:
        return old_bits == new_bits
    observed = uol_spv.target_of(new_bits)
    most = uol_spv.target_of(compact(min(uol_spv.target_of(old_bits) * (TIMESPAN * 4) // TIMESPAN, rules["limit"])))
    least = uol_spv.target_of(compact(min(uol_spv.target_of(old_bits) * (TIMESPAN // 4) // TIMESPAN, rules["limit"])))
    return least <= observed <= most


def next_bits(chain: dict, height: int, new_time: int, rules: dict) -> int:
    """GetNextWorkRequired for the block at `height`, from the headers in `chain`
    ({height: parsed header})."""
    last = chain[height - 1]
    limit_bits = compact(rules["limit"])
    if height % INTERVAL:
        if rules["min_difficulty"]:
            if new_time > last["time"] + SPACING * 2:
                return limit_bits
            at = height - 1
            while at > 0 and at % INTERVAL and chain[at]["bits"] == limit_bits:
                if at - 1 not in chain:
                    raise _err("UOL-SPV-008", "the minimum-difficulty rule needs the headers back to block %d"
                               % (at - at % INTERVAL))
                at -= 1
            return chain[at]["bits"]
        return last["bits"]
    first = chain[height - INTERVAL]
    return retarget(last["bits"], last["time"], first["time"], rules, first["bits"])


def work(bits: int) -> int:
    """GetBlockProof: the expected number of hashes for a target."""
    return (1 << 256) // (uol_spv.target_of(bits) + 1)


def check_work(header: bytes, rules: dict) -> dict:
    """CheckProofOfWork: a target above zero, no easier than the network's limit,
    and met by the header's hash."""
    hd = uol_spv.parse_header(header)
    target = uol_spv.target_of(hd["bits"])
    if target <= 0 or target > rules["limit"] or hd["bits"] & 0x00800000:
        raise _err("UOL-SPV-002", "block %s claims a target the network does not allow" % hd["hash"])
    if int.from_bytes(uol_spv.dsha(header), "little") > target:
        raise _err("UOL-SPV-002", "block %s does not meet its own proof of work" % hd["hash"])
    return hd


def _window(checkpoint: int) -> int:
    """The lowest height the rules above the checkpoint read: the eleven headers of
    the median time, and the period the first checked block belongs to."""
    first = checkpoint + 1
    period = first - first % INTERVAL
    if first % INTERVAL == 0:
        period -= INTERVAL  # a retarget reads the period before
    return max(0, min(first - 11, period))


def check_checkpoint(cp) -> tuple:
    if not isinstance(cp, dict) or set(cp) - {"height", "hash"}:
        raise _err("UOL-SPV-007", "a checkpoint is {\"height\": ..., \"hash\": ...}")
    height, block = cp.get("height"), cp.get("hash")
    if not isinstance(height, int) or isinstance(height, bool) or height < 0:
        raise _err("UOL-SPV-007", "a checkpoint's height is a whole number from 0")
    if not isinstance(block, str) or len(block) != 64 or any(c not in "0123456789abcdef" for c in block.lower()):
        raise _err("UOL-SPV-007", "a checkpoint's hash is a block hash, 64 hex characters")
    return height, block.lower()


def _where(url: str) -> str:
    """An endpoint as the answer names it: host and port, never credentials or a path."""
    parts = urllib.parse.urlsplit(url)
    host = parts.hostname or "?"
    return "%s:%s" % (host, parts.port) if parts.port else host


def rules_for(chain: str, urls: list, network: str, timeout: float) -> tuple:
    if network == "testnet":
        genesis = uol_rpc.call_with_fallback(chain, urls, "getblockhash", [0], timeout=timeout,
                                             network=network)["result"]
        name = TESTNET_GENESIS.get(genesis)
        if name is None:
            raise _err("UOL-SPV-007", "this testnet's genesis block is neither testnet3's nor testnet4's")
        return name, NETWORKS[name]
    if network not in NETWORKS:
        raise _err("UOL-SPV-007", "the header rules of %s are not built" % network)
    return network, NETWORKS[network]


def endpoint_chain(chain: str, url: str, network: str, cp_height: int, cp_hash: str, rules: dict,
                   timeout: float, now: int | None = None) -> dict:
    """One endpoint's chain from its tip down to the checkpoint's window, checked."""
    now = int(time.time()) if now is None else now

    def rpc(method, params):
        return uol_rpc.call_with_fallback(chain, [url], method, params, timeout=timeout, network=network)["result"]

    tip_hash = rpc("getbestblockhash", [])
    tip_height = int(rpc("getblockheader", [tip_hash, True])["height"])
    if tip_height < cp_height:
        raise _err("UOL-SPV-008", "this node's tip, block %d, is below the checkpoint" % tip_height)
    low = _window(cp_height)
    if tip_height - low + 1 > MAX_HEADERS:
        raise _err("UOL-SPV-008", "%d headers from the checkpoint to the tip; at most %d are read, so give a "
                                  "newer checkpoint" % (tip_height - low + 1, MAX_HEADERS))
    headers, want = {}, tip_hash
    for height in range(tip_height, low - 1, -1):
        raw = bytes.fromhex(rpc("getblockheader", [want, False]))
        hd = check_work(raw, rules)
        if hd["hash"] != want:
            raise _err("UOL-SPV-005", "the node's header for block %d does not hash to the hash it named" % height)
        headers[height] = hd
        want = hd["prev"]
    if headers[cp_height]["hash"] != cp_hash:
        raise _err("UOL-SPV-008", "this node's block %d is not the checkpoint: it is on another chain"
                   % cp_height)
    total = 0
    for height in range(cp_height + 1, tip_height + 1):
        hd = headers[height]
        expected = next_bits(headers, height, hd["time"], rules)
        if hd["bits"] != expected:
            raise _err("UOL-SPV-008", "block %d asks for bits %08x where the rules give %08x"
                       % (height, hd["bits"], expected))
        before = sorted(headers[h]["time"] for h in range(max(low, height - 11), height))
        if before and (height - 11 >= low or low == 0) and hd["time"] <= before[len(before) // 2]:
            raise _err("UOL-SPV-008", "block %d's time is not after the median of the eleven before it" % height)
        if hd["time"] > now + MAX_FUTURE:
            raise _err("UOL-SPV-008", "block %d's time is more than two hours ahead of this machine's clock"
                       % height)
        total += work(hd["bits"])
    return {"tip": tip_hash, "height": tip_height, "work": total,
            "hashes": {h: headers[h]["hash"] for h in range(cp_height, tip_height + 1)}}


def best_chain(chain: str, urls: list, checkpoint, timeout: float = 10.0, network: str | None = None,
               now: int | None = None) -> dict:
    """Every endpoint's chain from the checkpoint, checked; the one with the most work."""
    cp_height, cp_hash = check_checkpoint(checkpoint)
    net = network or chain.partition("-")[2] or "mainnet"
    name, rules = rules_for(chain, urls, net, timeout)
    seen, best = [], None
    for url in urls:
        try:
            got = endpoint_chain(chain, url, net, cp_height, cp_hash, rules, timeout, now)
        except (uol_spv.SPVError, RuntimeError, KeyError, ValueError, TypeError) as exc:
            seen.append({"endpoint": _where(url), "ok": False, "reason": str(exc)})
            continue
        seen.append({"endpoint": _where(url), "ok": True, "tip": got["tip"], "height": got["height"],
                     "work": "%x" % got["work"]})
        if best is None or got["work"] > best["work"]:
            best = got
    if best is None:
        raise _err("UOL-SPV-008", "no endpoint served a chain from the checkpoint that passes the rules: %s"
                   % "; ".join("%s: %s" % (s["endpoint"], s["reason"]) for s in seen))
    tips = {s["tip"] for s in seen if s["ok"]}
    return {"rules": name, "checkpoint": {"height": cp_height, "hash": cp_hash}, "tip": best["tip"],
            "height": best["height"], "work": "%x" % best["work"], "endpoints": seen,
            "agree": len(tips) == 1 and all(s["ok"] for s in seen), "hashes": best["hashes"]}
