"""Who may move an address's tokens, read from the user's own node, and a check
on the transactions that grant it.

An approval lets another address (a "spender") move tokens out of the owner's
account later, with no further signature. That is how exchanges and other
contracts work, and how most token thefts happen: one signed approval to a
drainer, often for an unlimited amount or for every token of a collection, and
the tokens can be taken at any time afterwards.

`approvals` finds the approvals an address has given. On EVM chains the node's
own `eth_getLogs` gives every ERC-20 and ERC-721 `Approval` and every
`ApprovalForAll` the address emitted over a bounded range of blocks; each is
then checked against the contract's current state (`allowance`,
`getApproved`, `isApprovedForAll`), so only approvals still in force are
listed. Each row says whether the amount is unlimited, whether the spender is
a plain account (no code) or one that delegated its code (EIP-7702), and gives
the transaction that revokes it. On Solana, a token account's delegate is the
same thing, read from `getTokenAccountsByOwner`.

`check_calldata` is the check on the way out: before an EVM transaction is
signed, calldata that grants an unlimited allowance, approves every token of a
collection, or approves a spender with no code is refused unless the program
says that is what it means.
"""

from __future__ import annotations

import uol_abi
import uol_address
import uol_crypto
import uol_rpc
import uol_tokens

EVM = uol_tokens.EVM
MAX_ROWS = 200

APPROVAL = uol_tokens._topic("Approval(address,address,uint256)")
APPROVAL_FOR_ALL = uol_tokens._topic("ApprovalForAll(address,address,bool)")

# selectors of the calls that grant an approval
APPROVE = bytes.fromhex("095ea7b3")            # approve(address,uint256): ERC-20 and ERC-721
SET_APPROVAL_FOR_ALL = bytes.fromhex("a22cb465")  # setApprovalForAll(address,bool): ERC-721, ERC-1155
INCREASE_ALLOWANCE = bytes.fromhex("39509351")    # increaseAllowance(address,uint256): OpenZeppelin ERC-20
PERMIT2_APPROVE = bytes.fromhex("87517c45")       # approve(address,address,uint160,uint48): Uniswap Permit2

#: an amount from here up is "unlimited": max uint256 and the values next to it
UNLIMITED = 2 ** 255
UNLIMITED_160 = 2 ** 159


def _err(code: str, msg: str) -> ValueError:
    return ValueError("%s: %s" % (code, msg))


def _word(data: bytes, i: int) -> int:
    return int.from_bytes(data[4 + 32 * i:4 + 32 * (i + 1)], "big")


def _address_word(data: bytes, i: int) -> str:
    return uol_crypto.eip55(data[4 + 32 * i + 12:4 + 32 * (i + 1)].hex())


def grant_in(data: bytes) -> dict | None:
    """What approval, if any, this calldata grants: a description, or None."""
    sel = data[:4]
    if sel in (APPROVE, INCREASE_ALLOWANCE) and len(data) >= 4 + 64:
        spender, amount = _address_word(data, 0), _word(data, 1)
        # approve(0x0, id) is how ERC-721 clears the approval of one token
        grants = amount > 0 and int(spender, 16) != 0
        return {"kind": "approve" if sel == APPROVE else "increase_allowance", "spender": spender,
                "amount": str(amount), "unlimited": grants and amount >= UNLIMITED, "grants": grants}
    if sel == SET_APPROVAL_FOR_ALL and len(data) >= 4 + 64:
        on = _word(data, 1) != 0
        return {"kind": "approve_all", "spender": _address_word(data, 0), "approved": on, "unlimited": on,
                "grants": on}
    if sel == PERMIT2_APPROVE and len(data) >= 4 + 128:
        amount = _word(data, 2)
        return {"kind": "permit2_approve", "token": _address_word(data, 0), "spender": _address_word(data, 1),
                "amount": str(amount), "unlimited": amount >= UNLIMITED_160, "grants": amount > 0}
    return None


def _code_kind(code) -> str:
    if code in (None, "", "0x", "0x0"):
        return "account"
    raw = str(code).lower()
    if raw.startswith("0xef0100") and len(raw) == 2 + 46:
        return "delegated"
    return "contract"


def check_calldata(chain: str, urls: list, data: bytes, tx: dict, network: str | None = None) -> dict | None:
    """Refuse calldata that grants a dangerous approval the program did not say it means.

    Returns the description of the approval it grants, or None. Revoking (an
    amount of zero, or approve-all set to false) is never refused.
    """
    grant = grant_in(data)
    if grant is None or not grant["grants"]:
        return grant
    if grant["kind"] == "approve_all" and tx.get("approve_all") is not True:
        raise _err("UOL-APPROVE-002",
                   "this transaction lets %s move every token of this collection, now and later; if that is "
                   "meant, say \"approve_all\": true in the transaction" % grant["spender"])
    if grant["kind"] != "approve_all" and grant["unlimited"] and tx.get("unlimited_approval") is not True:
        raise _err("UOL-APPROVE-001",
                   "this transaction lets %s move an unlimited amount of this token, now and later; approve "
                   "the amount needed, or say \"unlimited_approval\": true in the transaction" % grant["spender"])
    code = uol_rpc.call_with_fallback(chain, urls, "eth_getCode", [grant["spender"], "latest"], 10.0,
                                      network)["result"]
    grant["spender_kind"] = _code_kind(code)
    if grant["spender_kind"] != "contract" and tx.get("spender_is_account") is not True:
        raise _err("UOL-APPROVE-003",
                   "the spender %s is %s, not a contract: an approval to a plain address is how most token "
                   "thefts are signed; if it is meant, say \"spender_is_account\": true in the transaction"
                   % (grant["spender"], "an account that delegated its code (EIP-7702)"
                      if grant["spender_kind"] == "delegated" else "an account with no code"))
    return grant


def _call(chain, urls, method, params, network):
    return uol_rpc.call_with_fallback(chain, urls, method, params, 10.0, network)["result"]


def _revoke(contract: str, kind: str, spender: str, token_id: str | None = None) -> dict:
    if kind == "erc20":
        data = APPROVE + bytes(12) + bytes.fromhex(spender[2:]) + bytes(32)
    elif kind == "erc721":
        data = APPROVE + bytes(32) + int(token_id).to_bytes(32, "big")
    else:
        data = SET_APPROVAL_FOR_ALL + bytes(12) + bytes.fromhex(spender[2:]) + bytes(32)
    return {"to": contract, "value": 0, "data": "0x" + data.hex()}


def evm(chain: str, urls: list, address: str, opts: dict, network: str | None = None) -> dict:
    owner = uol_address.validate(chain, address, strict=False)["address"]
    uol_rpc.check_network(chain, network, urls)
    start, end = uol_tokens.window(chain, urls, opts, network, "UOL-APPROVE-004")
    me = "0x" + owner.lower()[2:].rjust(64, "0")
    logs = uol_tokens.logs(chain, urls, network, [[APPROVAL, APPROVAL_FOR_ALL], me], start, end,
                           "UOL-APPROVE-004", "UOL-APPROVE-005")
    # the latest log for each (contract, spender, token) decides what was last granted
    latest: dict = {}
    for log in logs:
        t = log["topics"]
        if len(t) < 3:
            continue
        spender = uol_crypto.eip55(t[2][-40:])
        if t[0] == APPROVAL_FOR_ALL:
            key = (log["contract"], "all", spender, None)
        elif len(t) == 4:
            key = (log["contract"], "erc721", spender, str(int(t[3], 16)))
        else:
            key = (log["contract"], "erc20", spender, None)
        prev = latest.get(key)
        if prev is None or log["block"] >= prev["block"]:
            latest[key] = log
    if len(latest) > MAX_ROWS:
        raise _err("UOL-APPROVE-004", "%d approvals in this range, at most %d: narrow it" % (len(latest), MAX_ROWS))

    rows, kinds = [], {}
    for (contract, kind, spender, token_id), log in sorted(latest.items(), key=lambda kv: -kv[1]["block"]):
        row = {"contract": contract, "spender": spender, "block": log["block"]}
        if kind == "erc20":
            v = uol_tokens._optional(chain, urls, contract, "allowance(address,address) returns (uint256)",
                                     [owner, spender], network)
            amount = int(v) if v is not None else 0
            if amount == 0:
                continue
            row.update({"standard": "erc20", "amount": str(amount), "unlimited": amount >= UNLIMITED})
        elif kind == "erc721":
            holder = uol_tokens._optional(chain, urls, contract, "ownerOf(uint256) returns (address)",
                                          [int(token_id)], network)
            approved = uol_tokens._optional(chain, urls, contract, "getApproved(uint256) returns (address)",
                                            [int(token_id)], network)
            if not (isinstance(holder, str) and isinstance(approved, str)
                    and holder.lower() == owner.lower() and approved.lower() == spender.lower()):
                continue
            row.update({"standard": "erc721", "token_id": token_id, "unlimited": False})
        else:
            on = uol_tokens._optional(chain, urls, contract, "isApprovedForAll(address,address) returns (bool)",
                                      [owner, spender], network)
            if on is not True:
                continue
            row.update({"standard": "all", "unlimited": True})
        if spender not in kinds:
            kinds[spender] = _code_kind(_call(chain, urls, "eth_getCode", [spender, "latest"], network))
        row["spender_kind"] = kinds[spender]
        row["symbol"] = uol_tokens._text(chain, urls, contract, "symbol", network)
        row["revoke"] = _revoke(contract, kind, spender, token_id)
        rows.append(row)
    return {"address": owner, "chain": chain, "from": start, "to": end, "approvals": rows,
            "found_by": "eth_getLogs on this node, then the contracts' current state"}


def solana(chain: str, urls: list, address: str, opts: dict, network: str | None = None) -> dict:
    uol_address.validate(chain, address, strict=False)
    rows = []
    for program, standard in uol_tokens.SPL_PROGRAMS.items():
        out = _call(chain, urls, "getTokenAccountsByOwner",
                    [address, {"programId": program}, {"encoding": "jsonParsed", "commitment": "confirmed"}], network)
        accounts = out.get("value") if isinstance(out, dict) else None
        if not isinstance(accounts, list):
            raise _err("UOL-APPROVE-005", "the node's answer to getTokenAccountsByOwner has no list of accounts")
        for acc in accounts:
            try:
                info = acc["account"]["data"]["parsed"]["info"]
                if info.get("owner") != address:
                    raise _err("UOL-APPROVE-005", "the node listed a token account of another owner")
                delegate = info.get("delegate")
                if not delegate:
                    continue
                amount = (info.get("delegatedAmount") or {}).get("amount", "0")
                rows.append({"mint": info["mint"], "account": acc["pubkey"], "standard": standard,
                             "spender": delegate, "amount": str(amount),
                             "unlimited": int(amount) >= 2 ** 63})
            except (KeyError, TypeError, ValueError) as exc:
                if str(exc).startswith("UOL-"):
                    raise
                raise _err("UOL-APPROVE-005", "a token account the node listed cannot be read") from None
    return {"address": address, "chain": chain, "approvals": rows,
            "found_by": "getTokenAccountsByOwner on this node (a token account's delegate)"}


def approvals(chain: str, urls: list, address: str, opts: dict | None = None, network: str | None = None) -> dict:
    opts = opts or {}
    c = uol_crypto.normalize_chain(chain)
    fam = uol_crypto.family_of(c)
    if fam in EVM:
        return evm(c, urls, address, opts, network)
    if fam == "sol":
        return solana(c, urls, address, opts, network)
    raise _err("UOL-APPROVE-006", "%s has no token approvals (EVM and Solana do)" % c)
