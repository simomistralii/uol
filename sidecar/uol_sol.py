"""Solana transaction construction (native SOL transfer).

Scope: a single System Program transfer, one signer. Program instructions,
address lookup tables and versioned messages are not implemented, and `build`
says so rather than producing something a validator would reject.

Mainnet is refused by genesis hash, which is the only honest way to know which
cluster a node is on.
"""

from __future__ import annotations

import base64
import time

import uol_address
import uol_crypto
import uol_mesh
import uol_rpc

SYSTEM_PROGRAM = "11111111111111111111111111111111"

GENESIS = {
    "5eykt4UsFv8P8NJdTREpY1vzqKqZKvdpKuc147dw2N9d": "mainnet",
    "4uhcVJyU9pJkvQyS88uRDiswHXSCkY3zQawwpjk2NsNY": "testnet",
    "EtWTRABZaYq6iMfeYKouRu166VU2xqa1wcaWoxPkrZBG": "devnet",
}


def shortvec(n: int) -> bytes:
    out = b""
    while True:
        byte = n & 0x7F
        n >>= 7
        if n == 0:
            out += bytes([byte])
            return out
        out += bytes([byte | 0x80])


def _u32(n: int) -> bytes:
    return n.to_bytes(4, "little")


def _u64(n: int) -> bytes:
    return n.to_bytes(8, "little")


def compile_transfer(payer: bytes, recipient: bytes, lamports: int, blockhash: bytes) -> bytes:
    """The message a single-signer SOL transfer compiles to."""
    header = bytes([1, 0, 1])  # 1 required signature, 0 readonly signed, 1 readonly unsigned
    keys = payer + recipient + uol_crypto.b58decode(SYSTEM_PROGRAM).rjust(32, b"\x00")
    data = _u32(2) + _u64(lamports)  # SystemInstruction::Transfer
    instruction = bytes([2]) + shortvec(2) + bytes([0, 1]) + shortvec(len(data)) + data
    return header + shortvec(3) + keys + blockhash + shortvec(1) + instruction


def wire_transaction(signature: bytes, message: bytes) -> bytes:
    return shortvec(1) + signature + message


def cluster_of(urls: list, timeout: float = 5.0) -> str:
    genesis = uol_rpc.call_with_fallback("sol-devnet", urls, "getGenesisHash", [], timeout=timeout, verify_identity=False)["result"]
    # an unknown genesis is a local validator; UOL treats it as devnet, because
    # the only distinction that matters to the guard is mainnet or not
    return GENESIS.get(genesis, "devnet")


def build(mnemonic: str, chain: str, tx: dict, urls: list) -> dict:
    if uol_crypto.family_of(chain) != "sol":
        raise ValueError("Solana construction applies to the sol family, not %r" % chain)
    to = tx.get("to")
    if not to:
        raise ValueError("a Solana transfer needs a recipient")
    # the destination is checked before any node is asked anything
    uol_address.validate(chain, to, strict=True)
    if not urls:
        raise ValueError("building a Solana transaction needs the node it is meant for")
    cluster = cluster_of(urls)
    if cluster == "mainnet":
        raise ValueError("refusing to build a Solana mainnet transaction: UOL is testnet and devnet only")
    acct = uol_crypto.derive_account(mnemonic, chain, tx.get("path"))
    recipient = uol_address.b58decode(to)
    # "amount": "all" closes the account: the whole balance, less the fee
    sweep = tx.get("amount") == "all"
    lamports = 0 if sweep else int(tx.get("amount", 0))
    if lamports <= 0 and not sweep:
        raise ValueError("amount must be positive lamports, or \"all\"")

    latest = uol_rpc.call_with_fallback(chain, urls, "getLatestBlockhash", [{"commitment": "finalized"}])["result"]
    blockhash = uol_crypto.b58decode(latest["value"]["blockhash"])
    if len(blockhash) != 32:
        raise ValueError("the node returned a blockhash that is not 32 bytes")

    payer = uol_crypto.b58decode(acct["address"])
    if sweep:
        # the fee does not depend on the amount, so the node prices the message
        # with the amount left at zero, then the balance less that fee is sent
        draft = compile_transfer(payer, recipient, 0, blockhash)
        fee = uol_rpc.call_with_fallback(chain, urls, "getFeeForMessage",
                                         [base64.b64encode(draft).decode(), {"commitment": "finalized"}])["result"]
        fee = (fee or {}).get("value")
        if not isinstance(fee, int):
            raise ValueError("the node did not price this transfer (its blockhash may have expired); try again")
        balance = uol_rpc.call_with_fallback(chain, urls, "getBalance",
                                             [acct["address"], {"commitment": "finalized"}])["result"]["value"]
        lamports = int(balance) - fee
        if lamports <= 0:
            raise ValueError("UOL-ROTATE-001: %s holds %d lamports, which does not cover the %d lamport fee"
                             % (acct["address"], balance, fee))
    message = compile_transfer(payer, recipient, lamports, blockhash)
    seed = acct.pop("key")
    signature = uol_crypto.ed25519_sign(seed, message)
    raw = wire_transaction(signature, message)
    encoded = base64.b64encode(raw).decode()
    return {
        "raw_tx": encoded,
        "hash": uol_crypto.b58encode(signature),
        "from": acct["address"],
        "to": to,
        "value": str(lamports),
        "network": cluster,
        "type": "sol-transfer",
        **({"sweep": True} if sweep else {}),
        "encoding": "base64",
        "signed_locally": True,
    }


def send_raw(urls: list, raw_tx: str, expect_chain: str | None = None, timeout: float = 20.0) -> dict:
    cluster = cluster_of(urls, timeout)
    if cluster == "mainnet":
        raise ValueError("refusing to broadcast to Solana mainnet")
    expect_net = uol_mesh.network_of(expect_chain) if expect_chain else None
    # a local validator is a devnet-class cluster: the key says "local" because no
    # registry can name its genesis, the node says "devnet"
    expect_net = uol_rpc.NETWORK_ALIASES.get(expect_net, expect_net)
    if expect_net and cluster != expect_net:
        raise ValueError("node is on %r but the transaction was built for %r" % (cluster, expect_chain))
    # simulate first: a transaction that would fail is refused before it is sent
    sim = uol_rpc.call_with_fallback(expect_chain or "sol-devnet", urls, "simulateTransaction",
                                     [raw_tx, {"encoding": "base64", "sigVerify": True, "commitment": "confirmed"}],
                                     timeout=timeout)["result"]
    sim_value = (sim or {}).get("value") or {}
    if sim_value.get("err") is not None:
        logs = "; ".join((sim_value.get("logs") or [])[-3:])
        raise ValueError("UOL-SIM-002: the validator rejected the transaction in simulation (%s)%s; nothing was sent"
                         % (sim_value["err"], (": " + logs) if logs else ""))
    try:
        out = uol_rpc.send_with_mesh(expect_chain or "sol-devnet", urls, "sendTransaction", [raw_tx, {"encoding": "base64", "preflightCommitment": "confirmed"}],
            timeout=timeout,
        )
    except RuntimeError as exc:
        raise ValueError("the validator rejected the transaction: %s" % exc) from None
    signature = out["result"]
    confirmed = False
    for _ in range(20):
        status = uol_rpc.call_with_fallback(expect_chain or "sol-devnet", urls, "getSignatureStatuses", [[signature]])["result"]
        value = (status.get("value") or [None])[0]
        if value and value.get("err"):
            # a failed transaction can still reach confirmed status; the error is
            # the answer, and reporting it as success would be a lie
            raise ValueError("the validator rejected the transaction: %s" % value["err"])
        if value and value.get("confirmationStatus") in ("confirmed", "finalized"):
            confirmed = True
            break
        time.sleep(0.5)
    return {
        "tx_hash": signature,
        "source": out["source"],
        "provenance": out["provenance"],
        "network": cluster,
        "mined": confirmed,
        "block": None,
        "status": 1 if confirmed else None,
        "simulated": True,
    }
