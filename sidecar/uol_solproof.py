"""A Solana transaction: what can be proven, and what stays the node's word.

`inclusion(node, signature)` on a Solana cluster asks every configured endpoint
for the finalized transaction and checks here:

- the bytes parse as a Solana transaction (legacy or version 0), with nothing
  left over;
- every signature the message requires is a valid Ed25519 signature, by the
  key it names, over the message bytes;
- the first signature is the one asked for, so the transaction is the one the
  signature identifies and no other;
- when there is more than one endpoint, every endpoint that knows the
  transaction gives the same bytes, the same slot and the same outcome.

So the signers, the fee payer, the recent blockhash, the accounts and the
instructions (a system transfer's sender, recipient and lamports included) are
proven: no node can change them without breaking a signature.

What is not proven, and is labelled as the node's word in the answer: that the
transaction is in a finalized block at that slot, and whether it succeeded.
Solana has no light client that UOL could run the way it runs Ethereum's: there
is no sync committee whose signature covers a root of the transactions, and a
block's hash is a proof-of-history hash over entries that the RPC interface does
not serve. Several endpoints agreeing narrows the trust to "all of them would
have to lie together"; it does not remove it.
"""

from __future__ import annotations

import base64

import uol_crypto
import uol_rpc


class SolProofError(ValueError):
    pass


def _err(code: str, message: str) -> SolProofError:
    return SolProofError("%s: %s" % (code, message))


SYSTEM_PROGRAM = bytes(32)


# ------------------------------------------------------------------ parsing

class _Reader:
    def __init__(self, data: bytes):
        self.data, self.pos = data, 0

    def take(self, n: int) -> bytes:
        if n < 0 or self.pos + n > len(self.data):
            raise _err("UOL-SPV-010", "the transaction ends early")
        out = self.data[self.pos:self.pos + n]
        self.pos += n
        return out

    def byte(self) -> int:
        return self.take(1)[0]

    def shortvec(self) -> int:
        # compact-u16: at most three bytes, and the shortest encoding only
        value = 0
        for i in range(3):
            b = self.byte()
            value |= (b & 0x7F) << (7 * i)
            if not b & 0x80:
                if b == 0 and i > 0:
                    raise _err("UOL-SPV-010", "a length is not in its shortest encoding")
                if value > 0xFFFF:
                    raise _err("UOL-SPV-010", "a length is out of range")
                return value
        raise _err("UOL-SPV-010", "a length is out of range")


def parse(raw: bytes) -> dict:
    """Split a wire transaction into its signatures and its message."""
    r = _Reader(raw)
    sigs = [r.take(64) for _ in range(r.shortvec())]
    start = r.pos
    first = r.byte()
    if first & 0x80:
        version = first & 0x7F
        if version != 0:
            raise _err("UOL-SPV-010", "message version %d is not one UOL reads (legacy and 0 are)" % version)
        header = r.take(3)
    else:
        version = "legacy"
        header = bytes([first]) + r.take(2)
    required, ro_signed, ro_unsigned = header
    keys = [r.take(32) for _ in range(r.shortvec())]
    blockhash = r.take(32)
    instructions = []
    for _ in range(r.shortvec()):
        program = r.byte()
        accounts = list(r.take(r.shortvec()))
        data = r.take(r.shortvec())
        instructions.append({"program": program, "accounts": accounts, "data": data})
    lookups = []
    if version == 0:
        for _ in range(r.shortvec()):
            table = r.take(32)
            writable = list(r.take(r.shortvec()))
            readonly = list(r.take(r.shortvec()))
            lookups.append({"table": table, "writable": writable, "readonly": readonly})
    if r.pos != len(raw):
        raise _err("UOL-SPV-010", "%d bytes follow the message" % (len(raw) - r.pos))
    if required == 0 or required > len(keys) or ro_signed >= required or required + ro_unsigned > len(keys):
        raise _err("UOL-SPV-010", "the message header does not fit its %d account keys" % len(keys))
    if len(sigs) != required:
        raise _err("UOL-SPV-010", "the message needs %d signatures and the transaction carries %d"
                   % (required, len(sigs)))
    loaded = sum(len(t["writable"]) + len(t["readonly"]) for t in lookups)
    for ins in instructions:
        if ins["program"] >= len(keys):
            # a program is never loaded from a lookup table
            raise _err("UOL-SPV-010", "an instruction names a program outside the account keys")
        if any(a >= len(keys) + loaded for a in ins["accounts"]):
            raise _err("UOL-SPV-010", "an instruction names an account outside the message")
    return {"signatures": sigs, "message": raw[start:], "version": version, "header": header, "keys": keys,
            "blockhash": blockhash, "instructions": instructions, "lookups": lookups}


def _describe(tx: dict) -> list:
    """The instructions, with the system transfer spelt out; everything here is
    signed content."""
    keys, out = tx["keys"], []
    for ins in tx["instructions"]:
        program = keys[ins["program"]]
        item = {"program": uol_crypto.b58encode(program), "accounts": len(ins["accounts"]), "kind": "other"}
        data = ins["data"]
        if program == SYSTEM_PROGRAM and len(data) == 12 and int.from_bytes(data[:4], "little") == 2 \
                and len(ins["accounts"]) == 2 and max(ins["accounts"]) < len(keys):
            item.update({"kind": "transfer",
                         "from": uol_crypto.b58encode(keys[ins["accounts"][0]]),
                         "to": uol_crypto.b58encode(keys[ins["accounts"][1]]),
                         "lamports": int.from_bytes(data[4:], "little")})
        out.append(item)
    return out


def verify(raw: bytes, signature: str | None = None) -> dict:
    """Check every required signature; give the signed content."""
    tx = parse(raw)
    for i, sig in enumerate(tx["signatures"]):
        if not uol_crypto.ed25519_verify(tx["keys"][i], tx["message"], sig):
            raise _err("UOL-SPV-011", "signature %d is not %s's signature over the message"
                       % (i, uol_crypto.b58encode(tx["keys"][i])))
    txid = uol_crypto.b58encode(tx["signatures"][0])
    if signature is not None and txid != signature:
        raise _err("UOL-SPV-011", "the node gave the transaction signed %s, not %s" % (txid, signature))
    required, ro_signed, _ = tx["header"]
    return {
        "txid": txid,
        "version": tx["version"],
        "fee_payer": uol_crypto.b58encode(tx["keys"][0]),
        "signers": [uol_crypto.b58encode(k) for k in tx["keys"][:required]],
        "writable_signers": [uol_crypto.b58encode(k) for k in tx["keys"][:required - ro_signed]],
        "recent_blockhash": uol_crypto.b58encode(tx["blockhash"]),
        "instructions": _describe(tx),
        "lookup_tables": [uol_crypto.b58encode(t["table"]) for t in tx["lookups"]],
    }


# ------------------------------------------------------------------ the node

def _ask(chain, url, signature, timeout, network):
    params = [signature, {"encoding": "base64", "commitment": "finalized", "maxSupportedTransactionVersion": 0}]
    return uol_rpc.call_with_fallback(chain, [url], "getTransaction", params, timeout=timeout, network=network)


def inclusion(chain: str, urls: list, signature: str, timeout: float = 10.0, network: str | None = None) -> dict:
    try:
        if len(uol_crypto.b58decode(signature)) != 64:
            raise ValueError
    except ValueError:
        raise _err("UOL-SPV-010", "%r is not a Solana transaction signature (64 bytes in base58)" % signature)
    answers, silent, unreachable = [], [], []
    for url in urls:
        try:
            got = _ask(chain, url, signature, timeout, network)["result"]
        except (RuntimeError, OSError, ValueError) as exc:
            unreachable.append({"url": url, "error": str(exc)})
            continue
        if not got:
            silent.append(url)
            continue
        try:
            payload, encoding = got["transaction"]
            if encoding != "base64":
                raise ValueError(encoding)
            raw = base64.b64decode(payload, validate=True)
            slot = int(got["slot"])
            meta = got.get("meta")
            if not isinstance(meta, dict):
                raise ValueError("no meta")
        except (KeyError, TypeError, ValueError):
            raise _err("UOL-SPV-010", "%s answered with something that is not a transaction" % url)
        answers.append({"url": url, "raw": raw, "slot": slot, "err": meta.get("err"), "fee": meta.get("fee"),
                        "block_time": got.get("blockTime")})
    if not answers:
        why = "; ".join("%s: %s" % (u["url"], u["error"]) for u in unreachable)
        raise _err("UOL-SPV-012", "no endpoint knows a finalized transaction %s%s"
                   % (signature, (" (" + why + ")") if why else ""))
    first = answers[0]
    for other in answers[1:]:
        for field in ("raw", "slot", "err"):
            if other[field] != first[field]:
                raise _err("UOL-SPV-013", "%s and %s disagree on the transaction's %s"
                           % (first["url"], other["url"], "bytes" if field == "raw" else
                              "outcome" if field == "err" else field))
    out = verify(first["raw"], signature)
    out.update({
        "included": True,
        "slot": first["slot"],
        "status": "success" if first["err"] is None else "failed",
        "fee": first["fee"],
        "block_time": first["block_time"],
        "source": first["url"],
        "verified": ["signatures", "txid"],
        # the slot, the finality and the outcome are what the endpoints say
        "node_reported": ["included", "slot", "finalized", "status", "fee", "block_time"],
        "endpoints": {"agreed": len(answers), "asked": len(urls), "silent": silent,
                      "unreachable": [u["url"] for u in unreachable]},
    })
    if first["err"] is not None:
        out["error"] = first["err"]
    return out
