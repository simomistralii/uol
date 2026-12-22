"""Whether an EVM account's public key is already public.

An EVM address is a hash of a public key, so the key stays hidden until the
account signs something the chain keeps: every transaction it sends carries a
signature the key is recovered from, and so does an EIP-7702 authorization. So
an account with a nonce above zero, or whose code is a delegation, has shown
its key; a contract has no key at all. Signatures given off the chain (a permit,
a login message) are not visible here, and the answer says so.
"""

from __future__ import annotations

import uol_bytecode
import uol_rpc


def evm(chain: str, urls: list, addresses: list, timeout: float = 5.0, network: str | None = None) -> dict:
    out = {}
    for address in addresses:
        nonce = uol_rpc.call_with_fallback(chain, urls, "eth_getTransactionCount", [address, "latest"],
                                           timeout=timeout, network=network)["result"]
        raw = uol_rpc.call_with_fallback(chain, urls, "eth_getCode", [address, "latest"], timeout=timeout,
                                         network=network)["result"] or "0x"
        code = uol_bytecode.analyse(bytes.fromhex(raw[2:] if raw.startswith("0x") else raw))
        out[address] = {"nonce": int(nonce, 16), "code": code["kind"]}
    return out
