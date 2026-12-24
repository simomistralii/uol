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

import uol_address
import uol_crypto
import uol_mesh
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


# No proxy, whatever HTTP_PROXY or HTTPS_PROXY say: the egress rule checks the
# node's own address, and a proxy from the environment would carry the call (and
# the node's credentials from UOL_RPC_AUTH) to a third party instead. urllib's
# no_proxy does not understand address ranges, so a node at 10.1.2.3 would go
# through it. rpc-mesh's transport does the same.
_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect)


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


def call_with_fallback(chain: str, urls: list, method: str, params: list, timeout: float = 5.0,
                       network: str | None = None, verify_identity: bool = True) -> dict:
    """A node call, through rpc-mesh: it owns fallback, rotation, health checks
    and the breaker, and UOL owns the egress rule and the wording.

    There is no second fallback implementation here. If rpc-mesh cannot serve
    the chain, this refuses with a code instead of quietly doing something else.
    """
    # the egress rule, in UOL's own words, before anything else: a hosted
    # provider is refused even when the call is malformed in other ways
    for url in urls:
        check_url(url)
    if not chain:
        raise RuntimeError("UOL-RPC-011: a node call must name its chain, or its identity cannot be checked")
    try:
        out = uol_mesh.call(chain, network, urls, method, params, timeout, verify_identity)
    except uol_mesh.MeshRefused as exc:
        raise RuntimeError(str(exc)) from None
    except Exception as exc:  # noqa: BLE001 - every failure is reported, never hidden
        raise RuntimeError(_fallback_message(method, urls, exc)) from None
    return out


def send_with_mesh(chain: str, urls: list, method: str, params: list, timeout: float = 10.0,
                   network: str | None = None) -> dict:
    """A broadcast, through rpc-mesh's safe send: one node, no re-send."""
    for url in urls:
        check_url(url)
    try:
        return uol_mesh.send(chain, network, urls, method, params, timeout)
    except uol_mesh.MeshRefused as exc:
        raise RuntimeError(str(exc)) from None
    except Exception as exc:  # noqa: BLE001
        raise RuntimeError(_fallback_message(method, urls, exc)) from None


def _fallback_message(method: str, urls: list, exc: Exception) -> str:
    """UOL's wording for a call no node could answer, from rpc-mesh's attempts."""
    text = str(exc)
    if "all endpoints failed" in text or "no endpoint for" in text:
        return "all endpoints failed for %s: %s" % (method, text)
    return "%s: %s" % (type(exc).__name__, text)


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
#: the language names some testnets by their own name (polygon-amoy,
#: avalanche-fuji); they are testnets, and the node says "testnet"
NETWORK_ALIASES = {"amoy": "testnet", "fuji": "testnet", "sepolia": "testnet", "holesky": "testnet",
                   "gethdev": "devnet", "local": "devnet"}
#: the only genesis hash that means mainnet, read from registry-lab; any other
#: Solana genesis is a cluster UOL may touch (a local validator has one)
SOLANA_MAINNET_GENESIS = uol_mesh.mainnet_genesis("solana") or "5eykt4UsFv8P8NJdTREpY1vzqKqZKvdpKuc147dw2N9d"
FINALITY = ("unfinalized", "finalized", "rooted")


class NetworkRefused(Exception):
    pass


def node_network(chain: str, urls: list, timeout: float = 5.0) -> str:
    """What network the node itself says it is on."""
    if uol_crypto.family_of(chain) in EVM_CHAIN_IDS:
        chain_id = int(call_with_fallback(chain, urls, "eth_chainId", [], timeout=timeout, verify_identity=False)["result"], 16)
        return EVM_NETWORK_BY_ID.get(chain_id, "devnet")
    if uol_crypto.family_of(chain) in BITCOIN_FAMILY:
        info = call_with_fallback(chain, urls, "getblockchaininfo", [], timeout=timeout, verify_identity=False)["result"]
        return {"main": "mainnet", "test": "testnet", "regtest": "regtest", "signet": "testnet"}.get(
            info.get("chain"), "devnet"
        )
    if uol_crypto.family_of(chain) == "sol":
        # the node does not name its cluster, but its genesis hash identifies it
        genesis = call_with_fallback(chain, urls, "getGenesisHash", [], timeout=timeout, verify_identity=False)["result"]
        return "mainnet" if genesis == SOLANA_MAINNET_GENESIS else "devnet"
    return "devnet"


def check_network(chain: str, declared: str | None, urls: list, timeout: float = 5.0) -> str:
    """Refuse mainnet, and refuse a node that is not the network the program named."""
    # a chain the registry cannot identify is refused before a node is asked
    # anything: there is no point reading a node for a chain we cannot name
    try:
        uol_mesh.mesh_key(chain)
    except uol_mesh.MeshRefused as exc:
        raise RuntimeError(str(exc)) from None
    declared = (declared or "").lower()
    declared = NETWORK_ALIASES.get(declared, declared)
    actual = node_network(chain, urls, timeout)
    if declared and declared not in NETWORKS:
        raise NetworkRefused("unknown network %r (mainnet, testnet, regtest, devnet)" % declared)
    named = NETWORK_ALIASES.get(uol_mesh.network_of(chain) or "", uol_mesh.network_of(chain))
    if named and named != actual:
        raise NetworkRefused(
            "UOL-NET-004: the chain key %r names %r but the node is on %r" % (chain, named, actual)
        )
    if actual == "mainnet" or declared == "mainnet":
        raise NetworkRefused(
            "refusing a mainnet node: UOL is testnet, regtest and devnet only (chain %s, network %s)"
            % (chain, actual)
        )
    if declared and declared != actual:
        raise NetworkRefused("node reports network %r but the program declared %r" % (actual, declared))
    return actual


def finality_of(chain: str, urls: list, timeout: float = 5.0, network: str | None = None) -> str:
    """Finality of the state a read answered from.

    Mapping (documented in docs/SPEC.md): an EVM read is finalized when the
    latest block is at or below the node's own `finalized` tag, otherwise
    unfinalized. A Bitcoin balance is judged by the outputs it read, not by the
    height of the chain: see `bitcoin_finality`. A Solana read asks for
    finalized commitment, so it is finalized.
    """
    try:
        if uol_crypto.family_of(chain) in EVM_CHAIN_IDS:
            latest = int(call_with_fallback(chain, urls, "eth_blockNumber", [], timeout=timeout, network=network)["result"], 16)
            fin = call_with_fallback(chain, urls, "eth_getBlockByNumber", ["finalized", False], timeout=timeout, network=network)["result"]
            if not fin:
                return "unfinalized"
            return "finalized" if latest <= int(fin["number"], 16) else "unfinalized"
        if uol_crypto.family_of(chain) in BITCOIN_FAMILY:
            # decided by the outputs a read returns (bitcoin_finality), never by
            # the chain's height: a tall chain says nothing about a fresh output
            return "unfinalized"
        return "finalized"
    except Exception:  # noqa: BLE001 - an unanswerable finality is not a success
        return "unfinalized"
EVM_CHAIN_IDS = {"eth": 1, "bnb": 56, "polygon": 137, "arbitrum": 42161, "optimism": 10, "base": 8453,
                 "avalanche": 43114}
#: mainnet chain ids: a node reporting one of these is refused for writes
MAINNET_IDS = {1, 56, 137, 42161, 10, 8453, 43114}
BITCOIN_FAMILY = ("btc", "ltc", "doge")


#: confirmations after which a Bitcoin-family output counts as finalized
BITCOIN_FINAL_CONFIRMATIONS = 6


def bitcoin_finality(scan: dict) -> str:
    """Finality of a `scantxoutset` answer: finalized when every output it
    counted has at least six confirmations. An output's confirmations are
    `scan height - output height + 1`; an output without a height is treated
    as unconfirmed. No outputs at all is a statement about the whole UTXO set
    at that height, and is finalized."""
    tip = scan.get("height")
    unspents = scan.get("unspents") or []
    if not unspents:
        return "finalized"
    if not isinstance(tip, int):
        return "unfinalized"
    for u in unspents:
        h = u.get("height")
        if not isinstance(h, int) or tip - h + 1 < BITCOIN_FINAL_CONFIRMATIONS:
            return "unfinalized"
    return "finalized"


def bitcoin_confirmations(scan: dict):
    """The fewest confirmations among the outputs a scan counted, or None when
    it counted none or one has no height."""
    tip = scan.get("height")
    unspents = scan.get("unspents") or []
    if not unspents or not isinstance(tip, int):
        return None
    heights = [u.get("height") for u in unspents]
    if not all(isinstance(h, int) for h in heights):
        return None
    return min(tip - h + 1 for h in heights)


def bitcoin_finality_detail(scan: dict) -> str:
    """Specification v1.1's finality for a Bitcoin read:
    pending | confirmed(n) | finalized (six confirmations or more)."""
    if not (scan.get("unspents") or []):
        return "finalized"
    n = bitcoin_confirmations(scan)
    if n is None or n < 1:
        return "pending"
    return "finalized" if n >= BITCOIN_FINAL_CONFIRMATIONS else "confirmed(%d)" % n


def evm_finality_detail(chain: str, urls: list, timeout: float = 5.0, network: str | None = None) -> str:
    """Specification v1.1's finality for an EVM read at the latest block:
    finalized when it is at or below the node's `finalized` tag, safe when at or
    below its `safe` tag, confirmed(1) otherwise (one block holds it)."""
    try:
        latest = int(call_with_fallback(chain, urls, "eth_blockNumber", [], timeout=timeout, network=network)["result"], 16)
        for tag in ("finalized", "safe"):
            try:
                block = call_with_fallback(chain, urls, "eth_getBlockByNumber", [tag, False], timeout=timeout,
                                           network=network)["result"]
            except Exception:  # noqa: BLE001 - a node without the tag says nothing about it
                block = None
            if block and latest <= int(block["number"], 16):
                return tag
        return "confirmed(1)"
    except Exception:  # noqa: BLE001 - an unanswerable finality is not a success
        return "pending"


def balance(chain: str, address: str, urls: list, timeout: float = 5.0, network: str | None = None) -> dict:
    chain = chain.lower()
    # a malformed address or one for another network is refused before any
    # node is asked: "no funds" and "wrong address" must never look the same
    uol_address.validate(chain, address, strict=False)
    net = check_network(chain, network, urls, timeout)
    finality = finality_of(chain, urls, timeout, network)
    if uol_crypto.family_of(chain) in EVM_CHAIN_IDS:
        out = call_with_fallback(chain, urls, "eth_getBalance", [address, "latest"], timeout=timeout, network=network)
        wei = int(out["result"], 16)
        unit, decimals = CHAIN_UNITS[uol_crypto.family_of(chain)]
        return {"chain": chain, "address": address, "amount": _fmt_units(wei, decimals), "raw": str(wei),
                "unit": unit, "network": net, "finality": finality,
                "finality_detail": evm_finality_detail(chain, urls, timeout, network),
                "source": out["source"], "provenance": out["provenance"]}
    if uol_crypto.family_of(chain) in BITCOIN_FAMILY:
        out = call_with_fallback(chain, urls, "scantxoutset", ["start", ["addr(%s)" % address]], timeout=timeout, network=network)
        res = out["result"]
        finality = bitcoin_finality(res)
        total = res.get("total_amount", 0)
        sats = int(round(float(total) * 10 ** 8))
        unit, _ = CHAIN_UNITS[uol_crypto.family_of(chain)]
        return {"chain": chain, "address": address, "amount": _fmt_units(sats, 8), "raw": str(sats),
                "unit": unit, "network": net, "finality": finality,
                "finality_detail": bitcoin_finality_detail(res), "confirmations": bitcoin_confirmations(res),
                "source": out["source"], "provenance": out["provenance"]}
    if uol_crypto.family_of(chain) == "sol":
        out = call_with_fallback(chain, urls, "getBalance", [address, {"commitment": "finalized"}], timeout=timeout, network=network)
        lamports = int(out["result"]["value"])
        unit, _ = CHAIN_UNITS[uol_crypto.family_of(chain)]
        return {"chain": chain, "address": address, "amount": _fmt_units(lamports, 9), "raw": str(lamports),
                "unit": unit, "network": net, "finality": finality, "finality_detail": "finalized",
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
