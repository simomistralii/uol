"""Where a chain stands: its tip, whether it reorganised, and the health of
each node that serves it.

- `tip` reads the current height and hash, and the hashes of the blocks just
  below it, so a later `reorg` can find where two views of the chain part.
- `reorg` compares a tip read earlier with what the node says now: depth 0
  when the old tip is still on the chain, otherwise how many of the old blocks
  were replaced, and the last block both views share.
- `health` asks every endpoint of a node on its own and classifies each as
  healthy, lagging, forked or unreachable.

Bitcoin and EVM chains are covered. Solana confirms by root: a rooted slot does
not reorganise, so `reorg` refuses it by name, and `health` compares slots only.
"""

from __future__ import annotations

import uol_crypto
import uol_rpc

#: how many hashes below the tip a `tip` record keeps
WINDOW = 12
#: blocks behind the highest endpoint before an endpoint counts as lagging
LAG = {"btc": 2, "evm": 5, "sol": 150}


def family(chain: str) -> str:
    fam = uol_crypto.family_of(uol_crypto.normalize_chain(chain))
    if fam in ("btc", "ltc", "doge"):
        return "btc"
    if fam == "sol":
        return "sol"
    return "evm"


def _rpc(url: str, method: str, params: list, timeout: float):
    return uol_rpc.rpc_call(url, method, params, timeout=timeout)


def _height(fam: str, url: str, timeout: float) -> int:
    if fam == "btc":
        return int(_rpc(url, "getblockcount", [], timeout))
    if fam == "sol":
        return int(_rpc(url, "getSlot", [{"commitment": "confirmed"}], timeout))
    return int(_rpc(url, "eth_blockNumber", [], timeout), 16)


def _hash_at(fam: str, url: str, height: int, timeout: float) -> str | None:
    if fam == "btc":
        return str(_rpc(url, "getblockhash", [height], timeout)).lower()
    if fam == "evm":
        block = _rpc(url, "eth_getBlockByNumber", [hex(height), False], timeout)
        return str(block["hash"]).lower() if block else None
    return None


def _first(urls: list, fn, timeout: float):
    """Ask the endpoints in order and return the first answer, as the
    fallback rule does for every read."""
    errors = []
    for url in urls:
        try:
            return url, fn(url)
        except Exception as exc:  # noqa: BLE001 - the next endpoint may answer
            errors.append("%s: %s" % (url, exc))
    raise RuntimeError("UOL-RPC-002: no endpoint answered (%s)" % "; ".join(errors))


def tip(chain: str, urls: list, timeout: float = 5.0, window: int = WINDOW) -> dict:
    fam = family(chain)

    def read(url):
        height = _height(fam, url, timeout)
        hashes = {}
        if fam != "sol":
            for h in range(height, max(-1, height - window), -1):
                hashes[str(h)] = _hash_at(fam, url, h, timeout)
        return height, hashes

    source, (height, hashes) = _first(urls, read, timeout)
    return {"chain": chain, "height": height, "hash": hashes.get(str(height)), "hashes": hashes,
            "source": source}


def reorg(chain: str, urls: list, record: dict, timeout: float = 5.0) -> dict:
    fam = family(chain)
    if fam == "sol":
        raise ValueError("UOL-REORG-001: Solana confirms by root, and a rooted slot does not reorganise; "
                         "read with finalized commitment instead")
    try:
        old_height = int(record["height"])
        hashes = {int(h): str(v).lower() for h, v in dict(record["hashes"]).items() if v}
    except (KeyError, TypeError, ValueError):
        raise ValueError("UOL-REORG-002: reorg needs a record returned by tip(node)") from None
    if old_height not in hashes:
        raise ValueError("UOL-REORG-002: reorg needs a record returned by tip(node)")

    def read(url):
        now = _height(fam, url, timeout)
        common = None
        for h in sorted(hashes, reverse=True):
            if h <= now and _hash_at(fam, url, h, timeout) == hashes[h]:
                common = h
                break
        new_tip = _hash_at(fam, url, now, timeout)
        return now, common, new_tip

    source, (now, common, new_tip) = _first(urls, read, timeout)
    if common is None:
        return {"reorged": True, "depth": old_height - min(hashes) + 1, "beyond_window": True,
                "common_height": None, "old_tip": hashes[old_height], "new_tip": new_tip,
                "height": now, "source": source}
    return {"reorged": common < old_height, "depth": old_height - common, "beyond_window": False,
            "common_height": common, "old_tip": hashes[old_height], "new_tip": new_tip,
            "height": now, "source": source}


def health(chain: str, urls: list, timeout: float = 5.0) -> dict:
    fam = family(chain)
    rows = []
    for url in urls:
        row = {"url": url, "state": "unreachable", "height": None, "syncing": False}
        try:
            row["height"] = _height(fam, url, timeout)
            if fam == "btc":
                info = _rpc(url, "getblockchaininfo", [], timeout)
                row["syncing"] = bool(info.get("initialblockdownload", False))
            elif fam == "evm":
                try:
                    row["syncing"] = _rpc(url, "eth_syncing", [], timeout) not in (False, None)
                except Exception:  # noqa: BLE001 - a node without eth_syncing is not syncing for us
                    row["syncing"] = False
            row["state"] = "healthy"
        except Exception as exc:  # noqa: BLE001 - unreachable is the answer, not an error
            row["error"] = str(exc)[:200]
        rows.append(row)
    live = [r for r in rows if r["height"] is not None]
    if live:
        top = max(r["height"] for r in live)
        # forks: compare every live endpoint at the lowest height they all have
        if fam != "sol" and len(live) > 1:
            common = min(r["height"] for r in live)
            for r in live:
                try:
                    r["hash_at_common"] = _hash_at(fam, r["url"], common, timeout)
                except Exception as exc:  # noqa: BLE001
                    r["state"], r["error"] = "unreachable", str(exc)[:200]
            votes = {}
            for r in live:
                if r["state"] != "unreachable":
                    votes[r["hash_at_common"]] = votes.get(r["hash_at_common"], 0) + 1
            if votes:
                best = max(votes.values())
                majority = [h for h, n in votes.items() if n == best]
                for r in live:
                    if r["state"] == "unreachable":
                        continue
                    if len(majority) == 1 and r["hash_at_common"] != majority[0]:
                        r["state"] = "forked"
                    elif len(majority) > 1:
                        # a tie: no side can be called the fork
                        r["state"] = "forked"
            for r in live:
                r["common_height"] = common
        for r in live:
            if r["state"] == "healthy" and (r["syncing"] or r["height"] < top - LAG[fam]):
                r["state"] = "lagging"
    return {"chain": chain, "nodes": rows, "healthy": sum(1 for r in rows if r["state"] == "healthy"),
            "asked": len(rows)}
