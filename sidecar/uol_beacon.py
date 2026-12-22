"""What a beacon node says about its light client, fetched and nothing more.

`light_client` in the language checks Ethereum's consensus in `uol-signer`: the
bootstrap must be the block root the program trusts, and each update is taken
only with the sync committee's BLS signature and its Merkle branches. This
module only asks a beacon node (its REST API, on the operator's own machine or
network, like every UOL endpoint) for those objects; it believes none of them.
"""

from __future__ import annotations

import json
import re
import urllib.error
import urllib.request

import uol_rpc

#: the beacon API serves at most this many periods (of about 27 hours) per request
MAX_PERIODS = 128
ROOT = re.compile(r"^0x[0-9a-fA-F]{64}$")


class BeaconError(ValueError):
    pass


def _err(code: str, message: str) -> BeaconError:
    return BeaconError("%s: %s" % (code, message))


def rest_get(url: str, path: str, timeout: float = 10.0):
    """GET a beacon API path: no redirect, the endpoint's own credentials, JSON back.
    None for a 404, which the API answers when it has no such object yet."""
    uol_rpc.check_url(url)
    headers = {"Accept": "application/json"}
    auth = uol_rpc._auth_for(url)
    if auth:
        headers["Authorization"] = auth
    req = urllib.request.Request(url.rstrip("/") + path, headers=headers)
    try:
        with uol_rpc._OPENER.open(req, timeout=timeout) as resp:
            return json.loads(resp.read().decode())
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            return None
        raise RuntimeError("beacon node answered HTTP %s for %s" % (exc.code, path.split("?")[0])) from None


def _data(answer):
    if isinstance(answer, dict) and "data" in answer:
        return answer["data"]
    return answer


def light_client(urls: list, checkpoint: str, slots_per_period: int, timeout: float = 10.0,
                 start_period: int | None = None) -> dict:
    """The bootstrap for `checkpoint`, the updates from its period on, and the
    latest finality update, from the first endpoint that has the bootstrap.
    With `start_period` (a run carrying on from a saved state), no bootstrap
    is asked for, and the updates start at that period."""
    if not isinstance(checkpoint, str) or not ROOT.match(checkpoint):
        raise _err("UOL-LC-008", "a checkpoint is a beacon block root: 0x and 64 hex digits")
    if int(slots_per_period) <= 0:
        raise _err("UOL-LC-008", "a period has at least one slot")
    if start_period is not None:
        last = None
        for url in urls:
            try:
                answer = rest_get(url, "/eth/v1/beacon/light_client/updates?start_period=%d&count=%d"
                                  % (int(start_period), MAX_PERIODS), timeout) or []
                finality = _data(rest_get(url, "/eth/v1/beacon/light_client/finality_update", timeout))
            except (OSError, RuntimeError, ValueError) as exc:
                last = exc
                continue
            if not isinstance(answer, list):
                raise _err("UOL-LC-001", "light client updates come as a list")
            return {"bootstrap": None, "updates": [_data(u) for u in answer], "finality_update": finality,
                    "source": url}
        raise _err("UOL-LC-009", "no endpoint answered with light client updates: %s" % last)
    last = None
    for url in urls:
        try:
            boot = _data(rest_get(url, "/eth/v1/beacon/light_client/bootstrap/" + checkpoint.lower(), timeout))
        except (OSError, RuntimeError, ValueError) as exc:
            last = exc
            continue
        if boot is None:
            last = _err("UOL-LC-009", "the beacon node has no light client bootstrap for %s "
                                      "(is it a finalized epoch's first block, and is the node serving light clients?)"
                        % checkpoint)
            continue
        try:
            start = int(boot["header"]["beacon"]["slot"]) // int(slots_per_period)
        except (KeyError, TypeError, ValueError):
            raise _err("UOL-LC-001", "the bootstrap has no header slot") from None
        answer = rest_get(url, "/eth/v1/beacon/light_client/updates?start_period=%d&count=%d" % (start, MAX_PERIODS),
                          timeout) or []
        if not isinstance(answer, list):
            raise _err("UOL-LC-001", "light client updates come as a list")
        updates = [_data(u) for u in answer]
        finality = _data(rest_get(url, "/eth/v1/beacon/light_client/finality_update", timeout))
        return {"bootstrap": boot, "updates": updates, "finality_update": finality, "source": url}
    if isinstance(last, BeaconError):
        raise last
    raise _err("UOL-LC-009", "no endpoint answered with a bootstrap: %s" % last)
