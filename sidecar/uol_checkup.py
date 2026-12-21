"""A security checkup of one address, from the user's own node.

This is the scam detector's work done in one call, with no external list:
what the address itself runs (an account whose code was delegated under
EIP-7702 can be emptied by whoever controls that code), who may still move its
tokens (unlimited approvals, approvals of a whole collection, approvals to an
address with no code, to a delegated account, or to a contract that can
destroy itself or be replaced), and which tokens were sent to it unasked,
above all those named like a token it really holds, which is how fake tokens
lure people to a "claim" site.

Each finding has a severity (high, medium, low), what was found, why it
matters, and, for an approval, the transaction that revokes it, ready to sign.
Nothing is signed or sent here.
"""

from __future__ import annotations

import uol_approvals
import uol_bytecode
import uol_tokens

RISKY_CODE = {"selfdestruct", "upgradeable", "delegatecall"}


def _err(code: str, msg: str) -> ValueError:
    return ValueError("%s: %s" % (code, msg))


def _spender_risk(chain, urls, network, spender, kinds, cache):
    """How dangerous a spender is, from its code."""
    kind = kinds.get(spender)
    if kind == "account":
        return "high", "%s is an address with no code: whoever holds its key can take the tokens" % spender
    if kind == "delegated":
        return "high", "%s is an account that delegated its code (EIP-7702)" % spender
    if spender not in cache:
        cache[spender] = set(uol_bytecode.inspect(chain, spender, urls, network=network).get("flags") or [])
    risky = sorted(cache[spender] & RISKY_CODE)
    if risky:
        return "medium", "%s is a contract whose code has %s" % (spender, ", ".join(risky))
    return None, None


def evm(chain: str, urls: list, address: str, opts: dict, network: str | None = None) -> dict:
    findings = []
    me = uol_bytecode.inspect(chain, address, urls, network=network)
    if me.get("kind") == "delegated":
        findings.append({"severity": "high", "kind": "delegated_account",
                         "what": "this account delegated its code to %s (EIP-7702)" % me.get("delegate"),
                         "why": "whatever that code allows, anyone may do with this account's funds; if this was "
                                "not your own choice, move the funds to a new key"})
    elif me.get("kind") == "contract":
        findings.append({"severity": "low", "kind": "contract", "what": "this address is a contract",
                         "why": "its own code decides who may move what it holds"})

    window = {k: opts[k] for k in ("from", "to") if k in opts}
    approved = uol_approvals.evm(chain, urls, address, window, network)
    kinds = {a["spender"]: a.get("spender_kind") for a in approved["approvals"]}
    cache: dict = {}
    for a in approved["approvals"]:
        what = ("%s may move every token of %s" % (a["spender"], a["contract"]) if a["standard"] == "all" else
                "%s may move token %s of %s" % (a["spender"], a.get("token_id"), a["contract"])
                if a["standard"] == "erc721" else
                "%s may move %s of %s (%s)" % (a["spender"], "an unlimited amount" if a["unlimited"] else a["amount"],
                                               a.get("symbol") or "a token", a["contract"]))
        severity, why = _spender_risk(chain, urls, network, a["spender"], kinds, cache)
        if severity is None:
            if not a["unlimited"]:
                continue  # a bounded approval to a plain contract is how exchanges work
            severity, why = "medium", "an unlimited approval stays usable until it is revoked"
        findings.append({"severity": severity, "kind": "approval", "what": what, "why": why,
                         "revoke": a["revoke"]})

    held = uol_tokens.evm(chain, urls, address, {**window, "contracts": opts.get("contracts") or []}, network)
    real = {}
    for t in held["tokens"]:
        if not t["unsolicited"] and t.get("symbol"):
            real.setdefault(t["symbol"].strip().lower(), t["contract"])
    for t in held["tokens"]:
        if not t["unsolicited"]:
            continue
        name = (t.get("symbol") or "").strip()
        twin = real.get(name.lower())
        if twin and twin.lower() != t["contract"].lower():
            findings.append({"severity": "high", "kind": "imitation_token",
                             "what": "%s at %s was sent to this address unasked, under the symbol of the %s it "
                                     "really holds (%s)" % (name, t["contract"], name, twin),
                             "why": "a token named like a real one is how people are led to a site that asks "
                                    "them to sign; do not interact with it"})
        else:
            findings.append({"severity": "low", "kind": "unsolicited_token",
                             "what": "%s at %s was sent to this address unasked" % (name or "a token", t["contract"]),
                             "why": "airdropped tokens often lead to a site that asks for a signature; leave it "
                                    "alone unless you expected it"})
    order = {"high": 0, "medium": 1, "low": 2}
    findings.sort(key=lambda f: order[f["severity"]])
    counts = {s: sum(1 for f in findings if f["severity"] == s) for s in order}
    return {"address": approved["address"], "chain": chain, "from": approved["from"], "to": approved["to"],
            "findings": findings, "counts": counts, "clean": not findings,
            "checked": ["the account's own code", "approvals still in force", "tokens received unasked"],
            "by": "this node only, with no external list"}


def checkup(chain: str, urls: list, address: str, opts: dict | None = None, network: str | None = None) -> dict:
    import uol_crypto
    import uol_rpc
    opts = opts or {}
    c = uol_crypto.normalize_chain(chain)
    if uol_crypto.family_of(c) not in uol_tokens.EVM:
        raise _err("UOL-CHECKUP-001", "%s: the checkup reads EVM accounts (code, approvals, tokens)" % c)
    uol_rpc.check_network(c, network, urls)
    return evm(c, urls, address, opts, network)
