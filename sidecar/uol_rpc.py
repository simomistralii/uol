"""Direct-to-node RPC client with an egress allowlist and sequential fallback.

Rule enforced here and again in the compiler: a UOL program may only talk to
nodes the operator configured explicitly, and those must be loopback or private
addresses. Hosted providers are refused before a socket opens.
"""

from __future__ import annotations

import base64
import ipaddress
import json
import os
import socket
import time
import urllib.error
import urllib.request

import uol_crypto
from urllib.parse import urlsplit

ALLOWED_HOSTS = {"localhost", "localhost.localdomain", "ip6-localhost"}


class EgressRefused(Exception):
    pass


def check_url(url: str) -> str:
    """Return the URL if it is an operator-local endpoint, else raise."""
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https"):
        raise EgressRefused("endpoint %r: only http/https are allowed" % url)
    if parts.username or parts.password:
        raise EgressRefused("endpoint %r: credentials in the URL are refused (use the node's own config)" % url)
    host = (parts.hostname or "").strip().lower()
    if not host:
        raise EgressRefused("endpoint %r: no host" % url)
    if host in ALLOWED_HOSTS or host.endswith(".local"):
        return url
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        raise EgressRefused(
            "endpoint %r: host %r is not loopback or private - UOL refuses third-party RPC providers" % (url, host)
        )
    if ip.is_loopback or ip.is_private or ip.is_link_local:
        return url
    raise EgressRefused(
        "endpoint %r: %s is a public address - UOL refuses third-party RPC providers" % (url, host)
    )


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise EgressRefused("endpoint redirected to %r; redirects are refused" % newurl)


_OPENER = urllib.request.build_opener(_NoRedirect)


def _auth_for(url: str):
    """Optional per-endpoint credentials, from UOL_RPC_AUTH.

    A Bitcoin Core node needs a user and password. Keeping them in an
    environment variable instead of the program or nodes.toml means a .uol file
    never carries a credential and stays safe to share.
    """
    raw = os.environ.get("UOL_RPC_AUTH")
    if not raw:
        return None
    try:
        table = json.loads(raw)
    except json.JSONDecodeError:
        return None
    value = table.get(url)
    if not value or ":" not in value:
        return None
    user, password = value.split(":", 1)
    token = base64.b64encode(("%s:%s" % (user, password)).encode()).decode()
    return "Basic " + token


def rpc_call(url: str, method: str, params: list, timeout: float = 5.0, rpc_id: int = 1) -> object:
    check_url(url)
    body = json.dumps({"jsonrpc": "2.0", "id": rpc_id, "method": method, "params": params}).encode()
    headers = {"Content-Type": "application/json"}
    auth = _auth_for(url)
    if auth:
        headers["Authorization"] = auth
    req = urllib.request.Request(url, data=body, headers=headers)
    try:
        with _OPENER.open(req, timeout=timeout) as resp:
            body = resp.read().decode()
    except urllib.error.HTTPError as exc:
        # Bitcoin Core answers a rejected RPC with HTTP 500 and the reason in the
        # body. Losing that body would turn "non-mandatory-script-verify-flag"
        # into "HTTP 500", which tells nobody anything.
        raw = exc.read().decode(errors="replace")
        try:
            parsed = json.loads(raw)
            message = parsed.get("error", {}).get("message") if isinstance(parsed.get("error"), dict) else parsed.get("error")
            raise RuntimeError("node rejected %s: %s" % (method, message or raw[:300])) from None
        except json.JSONDecodeError:
            raise RuntimeError("node rejected %s: HTTP %s %s" % (method, exc.code, raw[:300])) from None
    payload = json.loads(body)
    if isinstance(payload, dict) and payload.get("error"):
        raise RuntimeError("node error: %s" % json.dumps(payload["error"])[:300])
    return payload.get("result") if isinstance(payload, dict) else payload


def call_with_fallback(urls: list, method: str, params: list, timeout: float = 5.0) -> dict:
    """Try each endpoint in order; return the first result plus full provenance."""
    provenance = []
    for i, url in enumerate(urls):
        started = time.time()
        entry = {"url": url, "ok": False, "ms": 0.0, "error": None}
        try:
            result = rpc_call(url, method, params, timeout=timeout, rpc_id=i + 1)
            entry["ok"] = True
            entry["ms"] = round((time.time() - started) * 1000, 2)
            provenance.append(entry)
            return {"result": result, "source": url, "provenance": provenance}
        except Exception as exc:  # noqa: BLE001 - every failure must be reported, not hidden
            entry["ms"] = round((time.time() - started) * 1000, 2)
            entry["error"] = "%s: %s" % (type(exc).__name__, exc)
            provenance.append(entry)
    raise RuntimeError(
        "all endpoints failed for %s: %s" % (method, "; ".join("%s -> %s" % (p["url"], p["error"]) for p in provenance))
    )


def _fmt_units(amount: int, decimals: int) -> str:
    sign = "-" if amount < 0 else ""
    amount = abs(amount)
    base = 10 ** decimals
    whole, frac = divmod(amount, base)
    frac_s = str(frac).rjust(decimals, "0").rstrip("0")
    return sign + str(whole) + ("." + frac_s if frac_s else "")


CHAIN_UNITS = {
    "btc": ("BTC", 8), "ltc": ("LTC", 8), "doge": ("DOGE", 8),
    "eth": ("ETH", 18), "bnb": ("BNB", 18), "polygon": ("POL", 18),
    "arbitrum": ("ETH", 18), "optimism": ("ETH", 18), "base": ("ETH", 18), "avalanche": ("AVAX", 18),
    "sol": ("SOL", 9),
}
EVM_NETWORK_BY_ID = {
    1: "mainnet", 56: "mainnet", 137: "mainnet", 42161: "mainnet", 10: "mainnet", 8453: "mainnet", 43114: "mainnet",
    11155111: "testnet", 17000: "testnet", 97: "testnet", 80001: "testnet", 80002: "testnet",
    421614: "testnet", 11155420: "testnet", 84532: "testnet", 43113: "testnet",
    31337: "devnet", 1337: "devnet",
}
NETWORKS = ("mainnet", "testnet", "regtest", "devnet")
FINALITY = ("unfinalized", "finalized", "rooted")


class NetworkRefused(Exception):
    pass


def node_network(chain: str, urls: list, timeout: float = 5.0) -> str:
    """What network the node itself says it is on."""
    if uol_crypto.family_of(chain) in EVM_CHAIN_IDS:
        chain_id = int(call_with_fallback(urls, "eth_chainId", [], timeout=timeout)["result"], 16)
        return EVM_NETWORK_BY_ID.get(chain_id, "devnet")
    if uol_crypto.family_of(chain) in BITCOIN_FAMILY:
        info = call_with_fallback(urls, "getblockchaininfo", [], timeout=timeout)["result"]
        return {"main": "mainnet", "test": "testnet", "regtest": "regtest", "signet": "testnet"}.get(
            info.get("chain"), "devnet"
        )
    return "devnet"  # solana: the node does not name its cluster over RPC


def check_network(chain: str, declared: str | None, urls: list, timeout: float = 5.0) -> str:
    """Refuse mainnet, and refuse a node that is not the network the program named."""
    declared = (declared or "").lower()
    actual = node_network(chain, urls, timeout)
    if declared and declared not in NETWORKS:
        raise NetworkRefused("unknown network %r (mainnet, testnet, regtest, devnet)" % declared)
    if actual == "mainnet" or declared == "mainnet":
        raise NetworkRefused(
            "refusing a mainnet node: UOL is testnet, regtest and devnet only (chain %s, network %s)"
            % (chain, actual)
        )
    if declared and declared != actual:
        raise NetworkRefused("node reports network %r but the program declared %r" % (actual, declared))
    return actual


def finality_of(chain: str, urls: list, timeout: float = 5.0) -> str:
    """Finality of the state a read answered from.

    Mapping (documented in docs/SPEC.md): an EVM read is finalized when the
    latest block is at or below the node's own `finalized` tag, otherwise
    unfinalized. A Bitcoin balance is read from the tip, so it is unfinalized
    unless the scanned height is six blocks behind the tip. A Solana read asks
    for finalized commitment, so it is finalized.
    """
    try:
        if uol_crypto.family_of(chain) in EVM_CHAIN_IDS:
            latest = int(call_with_fallback(urls, "eth_blockNumber", [], timeout=timeout)["result"], 16)
            fin = call_with_fallback(urls, "eth_getBlockByNumber", ["finalized", False], timeout=timeout)["result"]
            if not fin:
                return "unfinalized"
            return "finalized" if latest <= int(fin["number"], 16) else "unfinalized"
        if uol_crypto.family_of(chain) in BITCOIN_FAMILY:
            tip = call_with_fallback(urls, "getblockcount", [], timeout=timeout)["result"]
            return "rooted" if tip >= 6 else "unfinalized"
        return "finalized"
    except Exception:  # noqa: BLE001 - an unanswerable finality is not a success
        return "unfinalized"
EVM_CHAIN_IDS = {"eth": 1, "bnb": 56, "polygon": 137, "arbitrum": 42161, "optimism": 10, "base": 8453,
                 "avalanche": 43114}
#: mainnet chain ids: a node reporting one of these is refused for writes
MAINNET_IDS = {1, 56, 137, 42161, 10, 8453, 43114}
BITCOIN_FAMILY = ("btc", "ltc", "doge")


def balance(chain: str, address: str, urls: list, timeout: float = 5.0, network: str | None = None) -> dict:
    chain = chain.lower()
    net = check_network(chain, network, urls, timeout)
    finality = finality_of(chain, urls, timeout)
    if uol_crypto.family_of(chain) in EVM_CHAIN_IDS:
        out = call_with_fallback(urls, "eth_getBalance", [address, "latest"], timeout=timeout)
        wei = int(out["result"], 16)
        unit, decimals = CHAIN_UNITS[uol_crypto.family_of(chain)]
        return {"chain": chain, "address": address, "amount": _fmt_units(wei, decimals), "raw": str(wei),
                "unit": unit, "network": net, "finality": finality,
                "source": out["source"], "provenance": out["provenance"]}
    if uol_crypto.family_of(chain) in BITCOIN_FAMILY:
        out = call_with_fallback(urls, "scantxoutset", ["start", ["addr(%s)" % address]], timeout=timeout)
        res = out["result"]
        total = res.get("total_amount", 0)
        sats = int(round(float(total) * 10 ** 8))
        unit, _ = CHAIN_UNITS[uol_crypto.family_of(chain)]
        return {"chain": chain, "address": address, "amount": _fmt_units(sats, 8), "raw": str(sats),
                "unit": unit, "network": net, "finality": finality,
                "source": out["source"], "provenance": out["provenance"]}
    if uol_crypto.family_of(chain) == "sol":
        out = call_with_fallback(urls, "getBalance", [address, {"commitment": "finalized"}], timeout=timeout)
        lamports = int(out["result"]["value"])
        unit, _ = CHAIN_UNITS[uol_crypto.family_of(chain)]
        return {"chain": chain, "address": address, "amount": _fmt_units(lamports, 9), "raw": str(lamports),
                "unit": unit, "network": net, "finality": finality,
                "source": out["source"], "provenance": out["provenance"]}
    raise ValueError("unknown chain %r" % chain)


def probe(urls: list, timeout: float = 3.0) -> dict:
    """What a node answers about itself, with provenance. Used by `uol doctor`."""
    report = []
    for url in urls:
        entry = {"url": url}
        try:
            check_url(url)
            try:
                entry["chain_id"] = int(rpc_call(url, "eth_chainId", [], timeout, 1), 16)
                entry["height"] = int(rpc_call(url, "eth_blockNumber", [], timeout, 2), 16)
                entry["kind"] = "evm"
            except Exception:
                entry["height"] = rpc_call(url, "getblockcount", [], timeout, 3)
                entry["kind"] = "bitcoin"
        except Exception as exc:
            entry["error"] = "%s: %s" % (type(exc).__name__, exc)
        report.append(entry)
    return {"endpoints": report}


def tcp_reachable(url: str, timeout: float = 1.0) -> bool:
    parts = urlsplit(url)
    try:
        with socket.create_connection((parts.hostname, parts.port or 80), timeout=timeout):
            return True
    except OSError:
        return False
