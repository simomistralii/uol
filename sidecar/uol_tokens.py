"""The tokens an address holds, found from the user's own node.

On EVM chains, tokens are discovered the way the specification asks: by local
logs, never by an explorer or a token list. The node's own `eth_getLogs` gives
every ERC-20 and ERC-721 `Transfer` and every ERC-1155 `TransferSingle` and
`TransferBatch` to or from the address over a bounded range of blocks; each
contract found is then asked `balanceOf` (and `decimals`, `symbol`, `name`
where it answers) with `eth_call`. Contracts the program already knows can be
named too, and are read even with no transfer in the range.

A token's name and symbol are what its contract says about itself: anyone can
deploy a contract that calls itself "USDT". So each row says whether the
address ever sent that token (`unsolicited: true` when it only ever received
it, which is how airdropped scam tokens look) and whether the program named the
contract as known.

On Solana, the node's `getTokenAccountsByOwner` lists the SPL token accounts
(Token and Token-2022 programs) with their mint, amount and decimals.
"""

from __future__ import annotations

import uol_abi
import uol_address
import uol_crypto
import uol_rpc

EVM = ("eth", "bnb", "polygon", "arbitrum", "optimism", "base", "avalanche")
DEFAULT_RANGE = 10_000
MAX_RANGE = uol_abi.MAX_BLOCK_RANGE
MAX_LOGS = uol_abi.MAX_LOGS
MAX_CONTRACTS = 100
MAX_IDS = 50
SPL_PROGRAMS = {"TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA": "spl-token",
                "TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb": "spl-token-2022"}


def _err(code: str, msg: str) -> ValueError:
    return ValueError("%s: %s" % (code, msg))


def _topic(sig: str) -> str:
    return "0x" + uol_crypto.keccak256(sig.encode()).hex()


TRANSFER = _topic("Transfer(address,address,uint256)")
SINGLE = _topic("TransferSingle(address,address,address,uint256,uint256)")
BATCH = _topic("TransferBatch(address,address,address,uint256[],uint256[])")


def _call(chain, urls, method, params, network, timeout=10.0):
    return uol_rpc.call_with_fallback(chain, urls, method, params, timeout, network)["result"]


def logs(chain, urls, network, topics, start, end, too_many="UOL-TOKEN-002", unreadable="UOL-TOKEN-003") -> list:
    """The logs matching `topics` over start..end, each checked to be in that range."""
    logs = _call(chain, urls, "eth_getLogs", [{"fromBlock": hex(start), "toBlock": hex(end), "topics": topics}],
                 network)
    if not isinstance(logs, list):
        raise _err(unreadable, "the node's answer to eth_getLogs is not a list")
    if len(logs) > MAX_LOGS:
        raise _err(too_many, "%d logs in this range, at most %d: narrow it with \"from\" and \"to\""
                   % (len(logs), MAX_LOGS))
    out = []
    for log in logs:
        if not isinstance(log, dict) or log.get("removed"):
            continue
        try:
            block = int(log["blockNumber"], 16)
            topics = [str(t).lower() for t in log["topics"]]
            contract = uol_crypto.eip55(str(log["address"]).lower()[2:])
        except (KeyError, TypeError, ValueError):
            raise _err(unreadable, "a log has no block number, topics or address") from None
        if not start <= block <= end:
            raise _err(unreadable, "the node returned a log from block %d, outside %d..%d" % (block, start, end))
        out.append({"block": block, "topics": topics, "contract": contract, "data": str(log.get("data") or "0x")})
    return out


def _optional(chain, urls, contract, sig, args, network):
    """A read a token may not answer (decimals, symbol, name): None when it does not."""
    try:
        return uol_abi.read(chain, urls, contract, sig, args, network=network)["value"]
    except (ValueError, RuntimeError):
        return None


def _text(chain, urls, contract, name, network):
    v = _optional(chain, urls, contract, "%s() returns (string)" % name, [], network)
    if v is None:
        # older tokens (MKR among them) return bytes32
        raw = _optional(chain, urls, contract, "%s() returns (bytes32)" % name, [], network)
        if isinstance(raw, str) and raw.startswith("0x"):
            try:
                v = bytes.fromhex(raw[2:]).rstrip(b"\0").decode("utf-8")
            except (UnicodeDecodeError, ValueError):
                v = None
    if isinstance(v, str):
        # what a contract says about itself is shown, bounded and printable
        v = "".join(c for c in v if c.isprintable())[:64]
    return v


def window(chain, urls, opts, network, code="UOL-TOKEN-002") -> tuple:
    """The blocks to read: "from" and "to", or the last DEFAULT_RANGE, at most MAX_RANGE."""
    tip = int(_call(chain, urls, "eth_blockNumber", [], network), 16)

    def block(name, default):
        v = opts.get(name, default)
        if isinstance(v, bool) or not isinstance(v, int) or v < 0:
            raise _err(code, "\"from\" and \"to\" are block numbers, from no later than to")
        return v
    end = block("to", tip)
    start = block("from", max(0, end - DEFAULT_RANGE + 1))
    if start > end:
        raise _err(code, "\"from\" and \"to\" are block numbers, from no later than to")
    end = min(end, tip)
    if end - start + 1 > MAX_RANGE:
        raise _err(code, "%d blocks asked, at most %d per call: narrow \"from\" and \"to\""
                   % (end - start + 1, MAX_RANGE))
    return start, end


def evm(chain: str, urls: list, address: str, opts: dict, network: str | None = None) -> dict:
    owner = uol_address.validate(chain, address, strict=False)["address"]
    uol_rpc.check_network(chain, network, urls)
    start, end = window(chain, urls, opts, network)
    me = "0x" + owner.lower()[2:].rjust(64, "0")
    known = []
    for c in opts.get("contracts") or []:
        known.append(uol_address.validate(chain, c, strict=False)["address"])
    seen: dict = {}

    def note(contract, standard, direction, block, token_id=None):
        row = seen.setdefault(contract, {"contract": contract, "standard": standard, "received": 0, "sent": 0,
                                         "first_block": block, "last_block": block, "ids": []})
        row[direction] += 1
        row["first_block"], row["last_block"] = min(row["first_block"], block), max(row["last_block"], block)
        if token_id is not None and token_id not in row["ids"] and len(row["ids"]) < MAX_IDS:
            row["ids"].append(token_id)

    for direction, topics in (("received", [TRANSFER, None, me]), ("sent", [TRANSFER, me])):
        for log in logs(chain, urls, network, topics, start, end):
            if len(log["topics"]) == 4:
                note(log["contract"], "erc721", direction, log["block"], str(int(log["topics"][3], 16)))
            elif len(log["topics"]) == 3:
                note(log["contract"], "erc20", direction, log["block"])
    for direction, topics in (("received", [[SINGLE, BATCH], None, None, me]), ("sent", [[SINGLE, BATCH], None, me])):
        for log in logs(chain, urls, network, topics, start, end):
            ids = []
            if log["topics"][0] == SINGLE:
                data = log["data"][2:]
                if len(data) >= 64:
                    ids = [str(int(data[:64], 16))]
            note(log["contract"], "erc1155", direction, log["block"], ids[0] if ids else None)
    for c in known:
        seen.setdefault(c, {"contract": c, "standard": None, "received": 0, "sent": 0, "first_block": None,
                            "last_block": None, "ids": []})
    if len(seen) > MAX_CONTRACTS:
        raise _err("UOL-TOKEN-002", "%d token contracts in this range, at most %d: narrow it" % (len(seen), MAX_CONTRACTS))

    rows = []
    for contract, row in sorted(seen.items(), key=lambda kv: (kv[1]["last_block"] is None, -(kv[1]["last_block"] or 0))):
        std = row["standard"]
        if std == "erc1155":
            balances = {}
            for token_id in row["ids"]:
                v = _optional(chain, urls, contract, "balanceOf(address,uint256) returns (uint256)",
                              [owner, int(token_id)], network)
                balances[token_id] = v
            row["balances"] = balances
            row["balance"] = None
        else:
            row["balance"] = _optional(chain, urls, contract, "balanceOf(address) returns (uint256)", [owner], network)
            if std != "erc721":
                d = _optional(chain, urls, contract, "decimals() returns (uint8)", [], network)
                row["decimals"] = int(d) if d is not None else None
            row["symbol"] = _text(chain, urls, contract, "symbol", network)
            row["name"] = _text(chain, urls, contract, "name", network)
            if std is None and row["balance"] is not None:
                row["standard"] = "erc20" if row.get("decimals") is not None else "unknown"
        if not row["ids"]:
            del row["ids"]
        row["known"] = contract in known
        row["unsolicited"] = row["sent"] == 0 and row["received"] > 0 and not row["known"]
        rows.append(row)
    return {"address": owner, "chain": chain, "from": start, "to": end, "tokens": rows,
            "found_by": "eth_getLogs on this node", "names": "as each contract says about itself"}


def solana(chain: str, urls: list, address: str, opts: dict, network: str | None = None) -> dict:
    uol_address.validate(chain, address, strict=False)
    rows = []
    for program, standard in SPL_PROGRAMS.items():
        out = _call(chain, urls, "getTokenAccountsByOwner",
                    [address, {"programId": program}, {"encoding": "jsonParsed", "commitment": "confirmed"}], network)
        accounts = (out or {}).get("value") if isinstance(out, dict) else None
        if not isinstance(accounts, list):
            raise _err("UOL-TOKEN-003", "the node's answer to getTokenAccountsByOwner has no list of accounts")
        for acc in accounts:
            try:
                info = acc["account"]["data"]["parsed"]["info"]
                amount = info["tokenAmount"]
                if info.get("owner") != address:
                    raise _err("UOL-TOKEN-003", "the node listed a token account of another owner")
                rows.append({"mint": info["mint"], "account": acc["pubkey"], "standard": standard,
                             "balance": amount["amount"], "decimals": int(amount["decimals"]),
                             "state": info.get("state")})
            except (KeyError, TypeError, ValueError) as exc:
                if str(exc).startswith("UOL-"):
                    raise
                raise _err("UOL-TOKEN-003", "a token account the node listed cannot be read") from None
    return {"address": address, "chain": chain, "tokens": rows, "found_by": "getTokenAccountsByOwner on this node"}


def tokens(chain: str, urls: list, address: str, opts: dict | None = None, network: str | None = None) -> dict:
    opts = opts or {}
    c = uol_crypto.normalize_chain(chain)
    fam = uol_crypto.family_of(c)
    if fam in EVM:
        return evm(c, urls, address, opts, network)
    if fam == "sol":
        return solana(c, urls, address, opts, network)
    raise _err("UOL-TOKEN-001", "%s has no token standard UOL reads (EVM and Solana do)" % c)
