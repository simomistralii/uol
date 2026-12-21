"""Transaction construction and broadcast.

Phase 2 scope: EVM EIP-1559 only, in this file. Bitcoin PSBT and Solana message
compilation are not implemented yet, and `build` says so by raising rather than
returning something that looks finished.

Mainnet is refused by chain id (1, 56, 137). That guard is deliberate and it is
not configurable from a UOL program.
"""

from __future__ import annotations

import json
import time

import uol_address
import uol_crypto
import uol_mesh
import uol_rpc

#: kept for callers that ask, but the guard itself reads registry-lab: a chain
#: it lists as mainnet is refused without anyone maintaining a set here
MAINNET_CHAIN_IDS = {1, 56, 137}
TESTNET_NAMES = {11155111: "sepolia", 17000: "holesky", 97: "bsc-testnet", 80001: "polygon-mumbai", 80002: "polygon-amoy"}


# --------------------------------------------------------------------------
# RLP
# --------------------------------------------------------------------------


def _rlp_bytes(data: bytes) -> bytes:
    if len(data) == 1 and data[0] < 0x80:
        return data
    if len(data) < 56:
        return bytes([0x80 + len(data)]) + data
    length = len(data).to_bytes((len(data).bit_length() + 7) // 8, "big")
    return bytes([0xB7 + len(length)]) + length + data


def _rlp_int(value: int) -> bytes:
    if value == 0:
        return b"\x80"
    return _rlp_bytes(value.to_bytes((value.bit_length() + 7) // 8, "big"))


def rlp_encode(item) -> bytes:
    if isinstance(item, int):
        return _rlp_int(item)
    if isinstance(item, (bytes, bytearray)):
        return _rlp_bytes(bytes(item))
    if isinstance(item, str):
        return _rlp_bytes(bytes.fromhex(item[2:] if item.startswith("0x") else item))
    if isinstance(item, (list, tuple)):
        payload = b"".join(rlp_encode(x) for x in item)
        if len(payload) < 56:
            return bytes([0xC0 + len(payload)]) + payload
        length = len(payload).to_bytes((len(payload).bit_length() + 7) // 8, "big")
        return bytes([0xF7 + len(length)]) + length + payload
    raise TypeError("cannot RLP-encode %r" % (type(item),))


def rlp_decode(data: bytes, depth: int = 0):
    """One RLP item, the whole input: bytes, or a list of items. Non-canonical
    lengths are refused, so one transaction has one encoding."""
    item, at = _rlp_item(bytes(data), 0, depth)
    if at != len(data):
        raise ValueError("RLP: %d bytes after the item" % (len(data) - at))
    return item


def _rlp_len(d: bytes, at: int, size: int) -> int:
    if at + size > len(d) or d[at] == 0:
        raise ValueError("RLP: a length that is cut short or has a leading zero")
    n = int.from_bytes(d[at:at + size], "big")
    if n < 56:
        raise ValueError("RLP: a long length that fits in a short one")
    return n


def _rlp_item(d: bytes, at: int, depth: int):
    if depth > 16:
        raise ValueError("RLP: nested too deeply")
    if at >= len(d):
        raise ValueError("RLP: the item ends early")
    b = d[at]
    if b < 0x80:
        return d[at:at + 1], at + 1
    if b < 0xB8:
        n, start = b - 0x80, at + 1
        if n == 1 and start < len(d) and d[start] < 0x80:
            raise ValueError("RLP: a single byte under 0x80 is its own encoding")
    elif b < 0xC0:
        size = b - 0xB7
        n, start = _rlp_len(d, at + 1, size), at + 1 + size
    else:
        if b < 0xF8:
            n, start = b - 0xC0, at + 1
        else:
            size = b - 0xF7
            n, start = _rlp_len(d, at + 1, size), at + 1 + size
        end = start + n
        if end > len(d):
            raise ValueError("RLP: a list runs past the end")
        out, pos = [], start
        while pos < end:
            item, pos = _rlp_item(d, pos, depth + 1)
            out.append(item)
        if pos != end:
            raise ValueError("RLP: a list's items overrun it")
        return out, end
    if start + n > len(d):
        raise ValueError("RLP: a string runs past the end")
    return d[start:start + n], start + n


# --------------------------------------------------------------------------
# EVM EIP-1559
# --------------------------------------------------------------------------


def _hexint(value) -> int:
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        return int(value, 16) if value.startswith("0x") else int(value)
    raise TypeError("not an integer: %r" % (value,))


def _to_bytes(value) -> bytes:
    if value in (None, "", "0x"):
        return b""
    if isinstance(value, (bytes, bytearray)):
        return bytes(value)
    text = value[2:] if isinstance(value, str) and value.startswith("0x") else value
    if isinstance(text, str):
        return bytes.fromhex(text) if text else b""
    raise TypeError("not hex: %r" % (value,))


#: default ceiling on gas x max fee: 0.1 of the chain's native unit
MAX_FEE_TOTAL_WEI = 10 ** 17


def check_destination(chain: str, tx: dict) -> str:
    """The recipient of an EVM transaction, validated, or "" for an explicit creation.

    A transaction with no `to` creates a contract and burns its value into it if
    that was not the intent, so a missing recipient is refused unless the
    program says `"create": true` and carries the init code in `data`.
    """
    to = tx.get("to")
    if to in (None, ""):
        if tx.get("create") is True and tx.get("data"):
            return ""
        raise ValueError(
            "UOL-ADDR-006: this transaction has no \"to\", which would create a contract; "
            "name the recipient, or say \"create\": true with the init code in \"data\""
        )
    if tx.get("create") is True:
        raise ValueError("UOL-ADDR-006: a transaction cannot both name a recipient and create a contract")
    return uol_address.validate(chain, to, strict=True)["address"]


def _evm_chain(chain: str) -> str:
    c = uol_crypto.normalize_chain(chain)
    if uol_crypto.family_of(c) not in ("eth", "bnb", "polygon", "arbitrum", "optimism", "base", "avalanche"):
        raise ValueError("EIP-1559 is an EVM transaction; %s is not an EVM chain" % c)
    return c


def prepare_eip1559(chain: str, from_addr: str, tx: dict, urls: list | None, to: str) -> dict:
    """Everything an EIP-1559 transaction needs from the node, with no key:
    nonce, chain id, fees, gas (from a simulation), and the fields to sign."""
    urls = urls or []
    if not urls:
        raise ValueError("signing a transaction needs the node it is meant for, to read nonce and chain id")
    chain_id = _hexint(uol_rpc.call_with_fallback(chain or "eth-devnet", urls, "eth_chainId", [])["result"])
    if chain_id in MAINNET_CHAIN_IDS:
        raise ValueError(
            "refusing to build a transaction for mainnet (chain id %d): UOL is testnet and regtest only" % chain_id
        )
    nonce = _hexint(uol_rpc.call_with_fallback(chain or "eth-devnet", urls, "eth_getTransactionCount", [from_addr, "pending"])["result"])

    # "value": "all" moves the whole balance, less the most the fee can be
    sweep = tx.get("value") == "all"
    value = 0 if sweep else _hexint(tx.get("value", 0))
    data = _to_bytes(tx.get("data", ""))
    if sweep and (data or not to):
        raise ValueError("UOL-ROTATE-003: \"value\": \"all\" moves the balance in a plain transfer, with no "
                         "data and a recipient")
    # an approval lets someone else move the tokens later: an unlimited one, one
    # for every token of a collection, or one to an address with no code is
    # refused unless the program says so
    import uol_approvals
    grant = uol_approvals.check_calldata(chain or "eth-devnet", urls, data, tx) if to else None

    gas = tx.get("gas")
    if gas is None:
        call = {"from": from_addr, "to": to or None, "value": hex(value), "data": "0x" + data.hex()}
        try:
            # estimating gas executes the call: a revert surfaces here
            estimate = uol_rpc.call_with_fallback(chain or "eth-devnet", urls, "eth_estimateGas", [call])["result"]
        except RuntimeError as exc:
            raise ValueError("UOL-SIM-003: the call reverts in simulation (%s); nothing was signed" % exc) from None
        gas = int(_hexint(estimate) * 12 // 10)  # 20% headroom
    else:
        gas = _hexint(gas)

    block = uol_rpc.call_with_fallback(chain or "eth-devnet", urls, "eth_getBlockByNumber", ["latest", False])["result"]
    base_fee = _hexint(block.get("baseFeePerGas", "0x0"))
    if base_fee == 0:
        raise ValueError("this node reports no base fee; it is not an EIP-1559 chain")
    tip = _hexint(tx.get("max_priority_fee", tx.get("max_priority_fee_per_gas", 1_000_000_000)))
    max_fee = tx.get("max_fee", tx.get("max_fee_per_gas"))
    max_fee = _hexint(max_fee) if max_fee is not None else base_fee * 2 + tip
    if max_fee < base_fee + tip:
        raise ValueError("max_fee %d is below base_fee + tip (%d)" % (max_fee, base_fee + tip))
    # the most this transaction can cost in fees, refused above a ceiling: a fee
    # field typed in ether instead of gwei is the classic loss
    ceiling = _hexint(tx.get("max_fee_total", MAX_FEE_TOTAL_WEI))
    if gas * max_fee > ceiling:
        raise ValueError(
            "UOL-FEE-004: this transaction may cost up to %d wei in fees (gas %d x max fee %d), above the "
            "ceiling of %d wei; if that is intended, say \"max_fee_total\" in the transaction"
            % (gas * max_fee, gas, max_fee, ceiling))
    if "gas" in tx:
        # gas was given, so nothing has simulated the call yet: eth_call does,
        # against the latest state, and a revert is refused before signing
        call = {"from": from_addr, "to": to or None, "value": hex(value), "data": "0x" + data.hex()}
        try:
            uol_rpc.call_with_fallback(chain or "eth-devnet", urls, "eth_call", [call, "latest"])
        except Exception as exc:  # noqa: BLE001 - a revert is the answer
            raise ValueError("UOL-SIM-003: the call reverts in simulation (%s); nothing was signed" % exc) from None

    # what the call would move, from a trace on the node: transfers, approvals
    # (an approval granted through another contract is checked like one in
    # the calldata), native value between contracts
    effects = None
    if data and to and not sweep:
        import uol_effects
        call = {"from": from_addr, "to": to, "value": hex(value), "data": "0x" + data.hex()}
        effects = uol_effects.simulate(chain or "eth-devnet", urls, call, tx)

    left_at_most = 0
    if sweep:
        code = uol_rpc.call_with_fallback(chain or "eth-devnet", urls, "eth_getCode", [to, "latest"])["result"]
        if code not in ("0x", "", None):
            raise ValueError("UOL-ROTATE-003: %s is a contract; a sweep goes to an account with no code, where "
                             "21000 gas is exact" % to)
        gas = 21000
        balance = _hexint(uol_rpc.call_with_fallback(chain or "eth-devnet", urls, "eth_getBalance",
                                                     [from_addr, "pending"])["result"])
        value = balance - gas * max_fee
        if value <= 0:
            raise ValueError("UOL-ROTATE-001: %s holds %d wei, which does not cover the fee of up to %d wei"
                             % (from_addr, balance, gas * max_fee))
        # the fee is charged at base fee + tip, so what max_fee did not use stays behind
        left_at_most = gas * (max_fee - base_fee)

    fields = [chain_id, nonce, tip, max_fee, gas, to, value, data, []]
    extra = {"sweep": True, "left_behind_at_most": str(left_at_most)} if sweep else {}
    if grant is not None:
        extra["approval"] = grant
    if effects is not None:
        extra["effects"] = effects
    return {"fields": fields, "from": from_addr, "extra": extra}


def describe_eip1559(fields: list, from_addr: str) -> dict:
    """The fields of an EIP-1559 transaction, as a program reads them."""
    chain_id, nonce, tip, max_fee, gas, to, value = fields[:7]
    if isinstance(to, (bytes, bytearray)):
        to = uol_crypto.eip55(bytes(to).hex()) if to else ""
    return {
        "from": from_addr,
        "to": to,
        "value": str(value),
        "nonce": nonce,
        "gas": gas,
        "max_fee_per_gas": str(max_fee),
        "max_priority_fee_per_gas": str(tip),
        "chain_id": chain_id,
        "network": TESTNET_NAMES.get(chain_id, "chain-id-%d" % chain_id),
        "type": "eip1559",
    }


def signed_eip1559(fields: list, recid: int, r: int, s: int) -> dict:
    raw = b"\x02" + rlp_encode(list(fields) + [recid, r, s])
    return {"raw_tx": "0x" + raw.hex(), "hash": "0x" + uol_crypto.keccak256(raw).hex()}


def eip1559_digest(fields: list) -> bytes:
    return uol_crypto.keccak256(b"\x02" + rlp_encode(fields))


def sign_evm_eip1559(mnemonic: str, chain: str, tx: dict, urls: list | None = None) -> dict:
    """Build, sign and describe an EIP-1559 transaction. Nothing is sent here."""
    c = _evm_chain(chain)
    to = check_destination(c, tx)
    acct = uol_crypto.derive_account(mnemonic, c, tx.get("path"))
    priv = acct.pop("key")
    prep = prepare_eip1559(c, acct["address"], tx, urls, to)
    fields = prep["fields"]
    r, s, recid = uol_crypto.ecdsa_sign_recoverable(priv, eip1559_digest(fields))
    out = signed_eip1559(fields, recid, r, s)
    out.update(describe_eip1559(fields, acct["address"]))
    out.update(prep["extra"])
    out["signed_locally"] = True
    return out


#: chains whose writes this build has actually run against a real node. Adding a
#: name here without a test that proves it would be a claim, not a fact.
WRITE_PROVEN = {"eth-devnet"}


def build(chain: str, mnemonic: str, tx: dict, urls: list | None = None) -> dict:
    c = uol_crypto.normalize_chain(chain)
    if uol_crypto.family_of(c) in ("eth", "bnb", "polygon", "arbitrum", "optimism", "base", "avalanche") and c not in WRITE_PROVEN:
        raise ValueError(
            "UOL-CHAIN-002: writing on %s is not proven in this build (reads work); "
            "only %s has been run against a real node" % (c, ", ".join(sorted(WRITE_PROVEN)))
        )
    if uol_crypto.family_of(c) in ("eth", "bnb", "polygon", "arbitrum", "optimism", "base", "avalanche"):
        return sign_evm_eip1559(mnemonic, c, tx, urls)
    raise ValueError(
        "raw transaction construction for %s is not implemented in this release (EVM EIP-1559 only); "
        "refusing rather than returning a transaction that cannot be sent" % c
    )


def send_raw(urls: list, raw_tx: str, expect_chain_id: int | None = None, timeout: float = 10.0,
             chain: str = "eth-devnet") -> dict:
    """Send a signed raw transaction, refusing mainnet and any chain mismatch."""
    chain_id = _hexint(uol_rpc.call_with_fallback(chain or "eth-devnet", urls, "eth_chainId", [], timeout=timeout)["result"])
    if uol_mesh.is_mainnet(chain_id=chain_id) or chain_id in MAINNET_CHAIN_IDS:
        raise ValueError("refusing to broadcast to mainnet (chain id %d)" % chain_id)
    if expect_chain_id is not None and chain_id != expect_chain_id:
        raise ValueError("node reports chain id %d but the transaction was built for %d" % (chain_id, expect_chain_id))
    out = uol_rpc.send_with_mesh(chain, urls, "eth_sendRawTransaction", [raw_tx], timeout=timeout)
    tx_hash = out["result"]
    receipt = None
    for _ in range(20):
        r = uol_rpc.call_with_fallback(chain or "eth-devnet", urls, "eth_getTransactionReceipt", [tx_hash], timeout=timeout)
        if r["result"]:
            receipt = r["result"]
            break
        time.sleep(0.5)
    return {
        "tx_hash": tx_hash,
        "source": out["source"],
        "provenance": out["provenance"],
        "chain_id": chain_id,
        "network": TESTNET_NAMES.get(chain_id, "chain-id-%d" % chain_id),
        "block": int(receipt["blockNumber"], 16) if receipt else None,
        "status": int(receipt["status"], 16) if receipt else None,
        "gas_used": int(receipt["gasUsed"], 16) if receipt else None,
        "mined": receipt is not None,
    }
