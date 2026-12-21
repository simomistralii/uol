"""wait(node, tx_hash, confirmations, seconds): wait for a transaction, with a bound.

A program that broadcasts usually wants to know when its transaction is deep
enough to act on. `wait` asks the user's own node again and again, more slowly
each time, until the transaction has `confirmations` blocks on top of it
(counting its own block), it failed, or `seconds` have passed. It never waits
longer than asked and never longer than an hour, and a timeout is an answer
(`confirmed: false`), not a refusal, so the program decides what to do next.

What the node is asked:

- EVM: the receipt (`eth_getTransactionReceipt`), and the height
  (`eth_blockNumber`). A receipt with status 0 is a failed transaction.
- Bitcoin, Litecoin, Dogecoin: `getrawtransaction <hash> true`, which reports
  the confirmations. A node without `-txindex` cannot find a transaction that
  is neither in its mempool nor in its wallet, and says so; that is reported as
  `unknown`, since it might also not be broadcast yet.
- Solana: `getSignatureStatuses`, whose confirmations end at the cluster's
  "finalized" (reported as the requested depth reached).
"""

from __future__ import annotations

import re
import time

import uol_crypto
import uol_mesh
import uol_rpc

MAX_SECONDS = 3600
MAX_CONFIRMATIONS = 1000
FIRST_PAUSE, LAST_PAUSE = 1.0, 15.0
_B58 = re.compile(r"^[1-9A-HJ-NP-Za-km-z]{64,90}$")


def _err(code: str, message: str) -> ValueError:
    return ValueError("%s: %s" % (code, message))


def _check(family: str, tx_hash: str) -> str:
    if not isinstance(tx_hash, str):
        raise _err("UOL-WAIT-001", "a transaction hash is text")
    if family in uol_rpc.EVM_CHAIN_IDS or family in ("eth", "bnb", "polygon", "arbitrum", "optimism", "base",
                                                     "avalanche"):
        if not re.fullmatch(r"0x[0-9a-fA-F]{64}", tx_hash):
            raise _err("UOL-WAIT-001", "an EVM transaction hash is 0x and 64 hex digits")
        return tx_hash.lower()
    if family in ("btc", "ltc", "doge"):
        if not re.fullmatch(r"[0-9a-fA-F]{64}", tx_hash):
            raise _err("UOL-WAIT-001", "a %s transaction id is 64 hex digits" % family)
        return tx_hash.lower()
    if family == "sol":
        if not _B58.match(tx_hash):
            raise _err("UOL-WAIT-001", "a Solana signature is 64 to 90 base58 characters")
        return tx_hash
    raise _err("UOL-WAIT-001", "wait does not know the %s family" % family)


def _call(chain, urls, method, params, timeout, network):
    for url in urls:
        uol_rpc.check_url(url)
    return uol_mesh.call(chain, network, urls, method, params, timeout, True)["result"]


def status(chain: str, urls: list, tx_hash: str, timeout: float = 5.0, network: str | None = None) -> dict:
    """Where one transaction stands now: unknown, pending, mined or failed."""
    family = uol_crypto.family_of(chain)
    h = _check(family, tx_hash)
    try:
        if family in ("btc", "ltc", "doge"):
            try:
                raw = _call(chain, urls, "getrawtransaction", [h, True], timeout, network)
            except Exception as exc:  # noqa: BLE001
                if type(exc).__name__ == "RpcError" and getattr(exc, "code", None) == -5:
                    return {"state": "unknown", "confirmations": 0, "block": None}
                raise
            conf = int(raw.get("confirmations") or 0)
            if not conf:
                return {"state": "pending", "confirmations": 0, "block": None}
            block = None
            if raw.get("blockhash"):
                block = _call(chain, urls, "getblockheader", [raw["blockhash"]], timeout, network).get("height")
            return {"state": "mined", "confirmations": conf, "block": block}
        if family == "sol":
            value = (_call(chain, urls, "getSignatureStatuses", [[h], {"searchTransactionHistory": True}], timeout,
                           network).get("value") or [None])[0]
            if not value:
                return {"state": "unknown", "confirmations": 0, "block": None}
            if value.get("err"):
                return {"state": "failed", "confirmations": 0, "block": value.get("slot"), "error": str(value["err"])}
            conf = value.get("confirmations")
            if value.get("confirmationStatus") == "finalized" or conf is None:
                conf = MAX_CONFIRMATIONS if value.get("confirmationStatus") == "finalized" else 0
            return {"state": "mined" if value.get("confirmationStatus") in ("confirmed", "finalized") else "pending",
                    "confirmations": int(conf) if value.get("confirmationStatus") != "processed" else 0,
                    "block": value.get("slot"), "commitment": value.get("confirmationStatus")}
        receipt = _call(chain, urls, "eth_getTransactionReceipt", [h], timeout, network)
        if not receipt:
            known = _call(chain, urls, "eth_getTransactionByHash", [h], timeout, network)
            return {"state": "pending" if known else "unknown", "confirmations": 0, "block": None}
        block = int(receipt["blockNumber"], 16)
        tip = int(_call(chain, urls, "eth_blockNumber", [], timeout, network), 16)
        state = "failed" if int(receipt.get("status", "0x1"), 16) == 0 else "mined"
        return {"state": state, "confirmations": max(0, tip - block + 1), "block": block}
    except uol_mesh.MeshRefused as exc:
        raise RuntimeError(str(exc)) from None
    except (KeyError, TypeError, ValueError, AttributeError) as exc:
        if str(exc).startswith("UOL-"):
            raise
        raise _err("UOL-WAIT-002", "the node answered about %s in a form UOL cannot read" % h) from None
    except RuntimeError:
        raise
    except Exception as exc:  # noqa: BLE001 - every other failure is reported, never hidden
        raise RuntimeError(uol_rpc._fallback_message("wait", urls, exc)) from None


def wait(chain: str, urls: list, tx_hash: str, confirmations=1, seconds=60, network: str | None = None,
         sleep=time.sleep, clock=time.monotonic) -> dict:
    if isinstance(confirmations, bool) or not isinstance(confirmations, int) or \
            not 1 <= confirmations <= MAX_CONFIRMATIONS:
        raise _err("UOL-WAIT-001", "wait's confirmations is a whole number from 1 to %d" % MAX_CONFIRMATIONS)
    if isinstance(seconds, bool) or not isinstance(seconds, (int, float)) or not 0 <= seconds <= MAX_SECONDS:
        raise _err("UOL-WAIT-001", "wait's seconds is a number from 0 to %d" % MAX_SECONDS)
    uol_crypto.family_of(chain)
    start = clock()
    pause, polls = FIRST_PAUSE, 0
    while True:
        now = status(chain, urls, tx_hash, network=network)
        polls += 1
        waited = clock() - start
        done = now["state"] == "failed" or (now["state"] == "mined" and now["confirmations"] >= confirmations)
        left = seconds - waited
        if done or left <= 0:
            out = dict(now, tx_hash=tx_hash, confirmed=now["state"] == "mined" and now["confirmations"] >= confirmations,
                       wanted=confirmations, waited=round(waited, 1), polls=polls, timed_out=not done)
            return out
        sleep(min(pause, left))
        pause = min(pause * 2, LAST_PAUSE)
