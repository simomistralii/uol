"""What an EVM account's own signatures give away.

`signatures(node, txhashes)` reads each transaction on the user's node and
checks its ECDSA signature for the attacks a signer can fall to:

- a nonce used twice: two signatures with the same `r` from the same key let
  anyone compute the private key from the two transactions alone (critical);
  the same `r` across two keys points to a broken random number generator;
- a transaction with no chain id (a legacy one signed before EIP-155, `v` 27 or
  28): it can be replayed on every EVM chain where the account's nonce matches;
- a high `s`: the same transaction has a second valid signature, which EIP-2
  refuses on Ethereum since Homestead, so its presence means a signer or a
  chain that does not follow it.

The private key is never computed: a reuse is reported as what it is.
"""

from __future__ import annotations

import uol_rpc

#: secp256k1's group order
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141


def _int(v) -> int:
    if isinstance(v, int):
        return v
    return int(v, 16) if isinstance(v, str) and v.startswith("0x") else int(v)


def analyse(txs: list) -> dict:
    """Findings over transactions as a node returns them."""
    findings, rows, by_r = [], [], {}
    for tx in txs:
        h = tx["hash"]
        sender = (tx.get("from") or "").lower()
        r, s, v = _int(tx["r"]), _int(tx["s"]), _int(tx["v"])
        ttype = _int(tx.get("type", "0x0"))
        if not (0 < r < N and 0 < s < N):
            findings.append({"severity": "critical", "kind": "invalid", "tx": h,
                             "what": "%s carries a signature outside the curve's range" % h})
            continue
        rows.append({"tx": h, "from": sender, "type": ttype})
        by_r.setdefault(r, []).append((h, sender))
        if ttype == 0 and v in (27, 28):
            findings.append({"severity": "high", "kind": "replay", "tx": h,
                             "what": "%s has no chain id: it can be replayed on any EVM chain where %s has "
                                     "the same nonce" % (h, sender)})
        if s > N // 2:
            findings.append({"severity": "medium", "kind": "malleable", "tx": h,
                             "what": "%s has a high s: a second valid signature exists for it, which EIP-2 "
                                     "refuses" % h})
    for r, seen in by_r.items():
        if len(seen) < 2:
            continue
        senders = sorted({who for _, who in seen})
        hashes = [h for h, _ in seen]
        if len(senders) == 1:
            findings.append({"severity": "critical", "kind": "nonce_reuse", "tx": hashes[0],
                             "what": "%s signed %s with the same ECDSA nonce: anyone can compute its private "
                                     "key from them; move what it holds to a new key now"
                                     % (senders[0], " and ".join(hashes))})
        else:
            findings.append({"severity": "high", "kind": "shared_nonce", "tx": hashes[0],
                             "what": "%s share an ECDSA nonce across %s: their signer's random numbers repeat"
                                     % (" and ".join(hashes), ", ".join(senders))})
    order = {"critical": 0, "high": 1, "medium": 2}
    findings.sort(key=lambda f: order[f["severity"]])
    counts = {k: sum(1 for f in findings if f["severity"] == k) for k in order}
    return {"checked": len(rows), "findings": findings, "counts": counts}


def check(chain: str, urls: list, hashes: list, timeout: float = 5.0, network: str | None = None) -> dict:
    txs = []
    for h in hashes:
        tx = uol_rpc.call_with_fallback(chain, urls, "eth_getTransactionByHash", [h], timeout=timeout,
                                        network=network)["result"]
        if not tx:
            raise ValueError("UOL-SCAM-010: the node knows no transaction %s" % h)
        txs.append(tx)
    return analyse(txs)
