"""Every rule a data file has to pass, bundled or yours.

Two kinds of rule live here. Shape rules say what a file may contain (types,
known families, no unknown keys). Consistency rules re-derive what can be
re-derived and refuse a file whose stated value disagrees:

* a Bitcoin-family genesis hash must be the double SHA-256 of the genesis
  header the same file records;
* a CAIP-2 id must be what CAIP-2 builds from the chain ID or genesis hash;
* an EVM token address must carry a valid EIP-55 checksum, a Solana mint must
  be Base58 for 32 bytes;
* every citation must name a source in ``sources.json``.

``strict`` adds the rule the bundled data lives by: every fact is either cited
or listed as unverified. Overlays are not held to it, since a devnet you just
started has nothing to cite.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping
from typing import Any

from registrylab.encoding import bitcoin_header_hash, is_eip55, is_hash32_hex, is_solana_hash
from registrylab.model import BITCOIN, EVM, FAMILIES, NETWORKS, RPC_KINDS, SOLANA

KEY = re.compile(r"[a-z0-9][a-z0-9-]{0,47}")
HEX4 = re.compile(r"[0-9a-f]{8}")
BTC_HASH = re.compile(r"[0-9a-f]{64}")

CHAIN_KEYS = {
    "key",
    "name",
    "family",
    "network",
    "parent",
    "aliases",
    "caip2",
    "chain_id",
    "genesis",
    "native",
    "slip44",
    "rpc",
    "bitcoin",
    "notes",
    "unverified",
    "provenance",
}
REQUIRED_CHAIN_KEYS = {"key", "name", "family", "network", "caip2", "native", "rpc"}
BITCOIN_KEYS = {
    "chain_name",
    "p2pkh",
    "p2sh",
    "p2sh2",
    "wif",
    "xpub",
    "xprv",
    "bech32_hrp",
    "rpc_port",
    "genesis_header",
}
HEADER_KEYS = {"version", "prev_hash", "merkle_root", "time", "bits", "nonce"}
TOKEN_KEYS = {"symbol", "name", "standard", "address", "decimals", "issuer", "provenance", "unverified"}
STANDARDS = {EVM: ("erc20", "erc721", "erc1155"), SOLANA: ("spl",), BITCOIN: ()}

# The facts that must be cited (or listed as unverified) in strict mode, per family.
CITED_FACTS = {
    EVM: ("chain_id", "genesis.hash", "native.symbol", "native.decimals", "slip44", "rpc"),
    BITCOIN: (
        "genesis.hash",
        "native.symbol",
        "native.decimals",
        "bitcoin.genesis_header",
        "bitcoin.prefixes",
        "bitcoin.rpc_port",
        "bitcoin.chain_name",
        "slip44",
    ),
    SOLANA: ("genesis.hash", "caip2", "native.symbol", "native.decimals", "rpc", "slip44"),
}


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _url_ok(url: Any, kind: Any) -> bool:
    if not isinstance(url, str) or any(ch.isspace() for ch in url):
        return False
    if kind == "public":
        return url.startswith("https://")
    return url.startswith(("http://127.0.0.1", "http://localhost", "http://[::1]"))


def expected_caip2(data: Mapping[str, Any]) -> str | None:
    """CAIP-2 as the namespace documents define it, or None if there is not enough to build it."""
    family = data.get("family")
    genesis = data.get("genesis") or {}
    if family == EVM and _is_int(data.get("chain_id")):
        return f"eip155:{data['chain_id']}"
    if family in (BITCOIN, SOLANA) and isinstance(genesis.get("hash"), str) and genesis.get("number") == 0:
        prefix = "bip122" if family == BITCOIN else "solana"
        return f"{prefix}:{genesis['hash'][:32]}"
    return None


def _citations(where: str, value: Any, sources: Mapping[str, Any] | None) -> list[str]:
    problems = []
    if not isinstance(value, Mapping):
        return [f"{where}: provenance must be an object"]
    for fact, cites in value.items():
        if not isinstance(cites, list) or not cites:
            problems.append(f"{where}: provenance[{fact!r}] must be a non-empty list")
            continue
        for cite in cites:
            if not isinstance(cite, Mapping) or set(cite) != {"source", "quote"}:
                problems.append(f"{where}: provenance[{fact!r}] entries need exactly source and quote")
                continue
            if not isinstance(cite["quote"], str) or not cite["quote"].strip():
                problems.append(f"{where}: provenance[{fact!r}] has an empty quote")
            if sources is not None and cite["source"] not in sources:
                problems.append(f"{where}: provenance[{fact!r}] cites unknown source {cite['source']!r}")
    return problems


def _unverified(where: str, value: Any) -> list[str]:
    if not isinstance(value, list):
        return [f"{where}: unverified must be a list"]
    bad = [item for item in value if not isinstance(item, Mapping) or set(item) != {"field", "why"}]
    return [f"{where}: unverified entries need exactly field and why"] if bad else []


def check_chain(data: Any, *, sources: Mapping[str, Any] | None = None, strict: bool = False) -> list[str]:
    """Problems with one chain entry; an empty list means it passes."""
    if not isinstance(data, Mapping):
        return ["chain entry must be an object"]
    where = f"chain {data.get('key', '?')!r}"
    problems: list[str] = []
    missing = REQUIRED_CHAIN_KEYS - set(data)
    if missing:
        return [f"{where}: missing {', '.join(sorted(missing))}"]
    unknown = set(data) - CHAIN_KEYS
    if unknown:
        problems.append(f"{where}: unknown keys {', '.join(sorted(unknown))}")
    if not isinstance(data["key"], str) or not KEY.fullmatch(data["key"]):
        problems.append(f"{where}: key must be lowercase letters, digits and dashes")
    family, network = data["family"], data["network"]
    if family not in FAMILIES:
        problems.append(f"{where}: family must be one of {', '.join(FAMILIES)}")
        return problems
    if network not in NETWORKS:
        problems.append(f"{where}: network must be one of {', '.join(NETWORKS)}")
    aliases = data.get("aliases", [])
    if not isinstance(aliases, list) or not all(isinstance(a, str) and KEY.fullmatch(a) for a in aliases):
        problems.append(f"{where}: aliases must be a list of lowercase keys")
    parent = data.get("parent")
    if parent is not None and (not isinstance(parent, str) or parent == data["key"]):
        problems.append(f"{where}: parent must be another chain's key or null")

    native = data["native"]
    if not isinstance(native, Mapping) or set(native) != {"symbol", "name", "decimals", "base_unit"}:
        problems.append(f"{where}: native needs exactly symbol, name, decimals, base_unit")
    elif not _is_int(native["decimals"]) or not 0 <= native["decimals"] <= 36:
        problems.append(f"{where}: native.decimals must be an integer from 0 to 36")

    chain_id = data.get("chain_id")
    if family == EVM:
        if not (isinstance(chain_id, int) and not isinstance(chain_id, bool) and chain_id > 0):
            problems.append(f"{where}: an EVM chain needs a positive integer chain_id")
    elif chain_id is not None:
        problems.append(f"{where}: only EVM chains have a chain_id")

    genesis = data.get("genesis")
    if genesis is not None:
        if not isinstance(genesis, Mapping) or set(genesis) != {"number", "hash"}:
            problems.append(f"{where}: genesis needs exactly number and hash")
        elif not _is_int(genesis["number"]) or genesis["number"] < 0:
            problems.append(f"{where}: genesis.number must be a non-negative integer")
        else:
            ghash = genesis["hash"]
            ok = {
                EVM: isinstance(ghash, str) and is_hash32_hex(ghash),
                BITCOIN: isinstance(ghash, str) and bool(BTC_HASH.fullmatch(ghash)),
                SOLANA: isinstance(ghash, str) and is_solana_hash(ghash),
            }[family]
            if not ok:
                shape = {
                    EVM: "0x and 64 lowercase hex digits",
                    BITCOIN: "64 lowercase hex digits",
                    SOLANA: "Base58 for 32 bytes",
                }[family]
                problems.append(f"{where}: genesis.hash must be {shape}")
    elif family != EVM:
        problems.append(f"{where}: a {family} chain is identified by its genesis hash, so it needs one")

    expected = expected_caip2(data)
    if not isinstance(data["caip2"], str):
        problems.append(f"{where}: caip2 must be a string")
    elif expected is not None and data["caip2"] != expected:
        problems.append(f"{where}: caip2 is {data['caip2']!r} but CAIP-2 gives {expected!r}")

    slip44 = data.get("slip44")
    if slip44 is not None and (not _is_int(slip44) or not 0 <= slip44 < 2**31):
        problems.append(f"{where}: slip44 must be an integer below 2^31")

    rpc = data["rpc"]
    if not isinstance(rpc, list):
        problems.append(f"{where}: rpc must be a list")
    else:
        seen: set[str] = set()
        for endpoint in rpc:
            if not isinstance(endpoint, Mapping) or not {"url", "kind"} <= set(endpoint) <= {"url", "kind", "label"}:
                problems.append(f"{where}: rpc entries need url and kind (and optionally label)")
                continue
            if endpoint["kind"] not in RPC_KINDS:
                problems.append(f"{where}: rpc kind must be one of {', '.join(RPC_KINDS)}")
            elif not _url_ok(endpoint["url"], endpoint["kind"]):
                rule = "https://" if endpoint["kind"] == "public" else "http on 127.0.0.1, localhost or [::1]"
                problems.append(f"{where}: {endpoint['kind']} endpoint {endpoint['url']!r} must use {rule}")
            if endpoint.get("url") in seen:
                problems.append(f"{where}: endpoint {endpoint['url']!r} is listed twice")
            seen.add(str(endpoint.get("url")))

    problems += _bitcoin(where, family, data.get("bitcoin"), genesis)
    problems += _unverified(where, data.get("unverified", []))
    problems += _citations(where, data.get("provenance", {}), sources)
    notes = data.get("notes", [])
    if not isinstance(notes, list) or not all(isinstance(n, str) for n in notes):
        problems.append(f"{where}: notes must be a list of strings")

    if strict and not problems:
        provenance = data.get("provenance", {})
        unverified = {item["field"] for item in data.get("unverified", [])}
        for fact in CITED_FACTS[family]:
            if fact == "genesis.hash" and genesis is None:
                if fact not in unverified:
                    problems.append(f"{where}: no genesis, and genesis.hash is not listed as unverified")
                continue
            if fact == "rpc" and not any(e.get("kind") == "public" for e in rpc):
                continue
            if fact not in provenance and fact not in unverified:
                problems.append(f"{where}: {fact} is neither cited nor listed as unverified")
    return problems


def _bitcoin(where: str, family: str, params: Any, genesis: Any) -> list[str]:
    if family != BITCOIN:
        return [] if params is None else [f"{where}: only bitcoin-family chains have bitcoin parameters"]
    if not isinstance(params, Mapping) or set(params) != BITCOIN_KEYS:
        return [f"{where}: bitcoin needs exactly {', '.join(sorted(BITCOIN_KEYS))}"]
    problems = []
    for name in ("p2pkh", "p2sh", "wif"):
        if not _is_int(params[name]) or not 0 <= params[name] <= 255:
            problems.append(f"{where}: bitcoin.{name} must be a version byte (0-255)")
    if params["p2sh2"] is not None and (not _is_int(params["p2sh2"]) or not 0 <= params["p2sh2"] <= 255):
        problems.append(f"{where}: bitcoin.p2sh2 must be a version byte or null")
    for name in ("xpub", "xprv"):
        if not isinstance(params[name], str) or not HEX4.fullmatch(params[name]):
            problems.append(f"{where}: bitcoin.{name} must be 4 bytes of lowercase hex")
    hrp = params["bech32_hrp"]
    if hrp is not None and (not isinstance(hrp, str) or not re.fullmatch(r"[a-z]{1,10}", hrp)):
        problems.append(f"{where}: bitcoin.bech32_hrp must be lowercase letters or null")
    if not _is_int(params["rpc_port"]) or not 0 < params["rpc_port"] < 65536:
        problems.append(f"{where}: bitcoin.rpc_port must be a TCP port")
    header = params["genesis_header"]
    if not isinstance(header, Mapping) or set(header) != HEADER_KEYS:
        return [*problems, f"{where}: bitcoin.genesis_header needs exactly {', '.join(sorted(HEADER_KEYS))}"]
    ints_ok = all(_is_int(header[k]) for k in ("version", "time", "bits", "nonce"))
    hashes_ok = all(isinstance(header[k], str) and BTC_HASH.fullmatch(header[k]) for k in ("prev_hash", "merkle_root"))
    if not (ints_ok and hashes_ok):
        return [*problems, f"{where}: bitcoin.genesis_header has a field of the wrong type"]
    if isinstance(genesis, Mapping) and isinstance(genesis.get("hash"), str):
        computed = bitcoin_header_hash(**header)
        if computed != genesis["hash"]:
            problems.append(
                f"{where}: the genesis header hashes to {computed}, not to the recorded genesis {genesis['hash']}"
            )
    return problems


def check_tokens(
    chain_key: str, family: str, tokens: Any, *, sources: Mapping[str, Any] | None = None, strict: bool = False
) -> list[str]:
    where = f"tokens on {chain_key!r}"
    if not isinstance(tokens, list):
        return [f"{where}: tokens must be a list"]
    problems = []
    seen_symbols: set[str] = set()
    seen_addresses: set[str] = set()
    for token in tokens:
        if not isinstance(token, Mapping) or not {"symbol", "name", "standard", "address", "decimals"} <= set(token):
            problems.append(f"{where}: each token needs symbol, name, standard, address, decimals")
            continue
        label = f"{where}: {token['symbol']}"
        if set(token) - TOKEN_KEYS:
            problems.append(f"{label}: unknown keys {', '.join(sorted(set(token) - TOKEN_KEYS))}")
        if token["standard"] not in STANDARDS.get(family, ()):
            problems.append(f"{label}: standard {token['standard']!r} does not exist on a {family} chain")
        address = token["address"]
        if family == EVM and not (isinstance(address, str) and is_eip55(address)):
            problems.append(f"{label}: address {address!r} is not a valid EIP-55 checksummed address")
        if family == SOLANA and not (isinstance(address, str) and is_solana_hash(address)):
            problems.append(f"{label}: mint {address!r} is not Base58 for 32 bytes")
        if not _is_int(token["decimals"]) or not 0 <= token["decimals"] <= 36:
            problems.append(f"{label}: decimals must be an integer from 0 to 36")
        if token["symbol"] in seen_symbols:
            problems.append(f"{label}: symbol listed twice on this chain")
        if str(address).lower() in seen_addresses:
            problems.append(f"{label}: address listed twice on this chain")
        seen_symbols.add(token["symbol"])
        seen_addresses.add(str(address).lower())
        problems += _unverified(label, token.get("unverified", []))
        problems += _citations(label, token.get("provenance", {}), sources)
        if strict and "address" not in token.get("provenance", {}):
            problems.append(f"{label}: the address is not cited")
    return problems


def check_registry(chains: Iterable[Mapping[str, Any]]) -> list[str]:
    """Rules across chains: unique keys, aliases, CAIP-2 ids, chain IDs; parents exist."""
    problems = []
    names: dict[str, str] = {}
    caip: dict[str, str] = {}
    entries = list(chains)
    keys = {entry["key"] for entry in entries}
    for entry in entries:
        for name in (entry["key"], *entry.get("aliases", [])):
            if name in names and names[name] != entry["key"]:
                problems.append(f"name {name!r} is used by both {names[name]!r} and {entry['key']!r}")
            names[name] = entry["key"]
        if entry["caip2"] in caip:
            problems.append(f"{entry['caip2']} is claimed by both {caip[entry['caip2']]!r} and {entry['key']!r}")
        caip[entry["caip2"]] = entry["key"]
        if entry.get("parent") and entry["parent"] not in keys:
            problems.append(f"chain {entry['key']!r}: parent {entry['parent']!r} is not in the registry")
    return problems
