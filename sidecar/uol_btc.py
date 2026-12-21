"""Bitcoin transaction construction: P2WPKH (BIP-143) and Taproot key-path
(BIP-341, BIP-86) spends.

Scope: spending native segwit v0 or Taproot outputs that the wallet controls,
with change back to the same address. A Taproot account is the one at a BIP-86
path (m/86'/...), given as "path" in the transaction. Legacy inputs, multisig
and Taproot script paths are not implemented.

Testnet and regtest only. Mainnet is refused by the node's chain field, which
Bitcoin Core reports through getblockchaininfo.
"""

from __future__ import annotations

import hashlib

import uol_address
import uol_crypto
import uol_mesh
import uol_rpc

REGTEST_HRP = "bcrt"
TESTNET_HRP = "tb"
MAINNET_HRP = "bc"

#: fee-rate bounds, in satoshis per virtual byte. Below the floor a node will not
#: relay the transaction; above the ceiling the fee is almost certainly a typo
#: (an amount typed into the fee field). A program raises the ceiling on purpose
#: with "max_fee_rate".
MIN_FEE_RATE = 1
MAX_FEE_RATE = 1000
#: change below this is uneconomic to spend and is added to the fee, which the
#: result then reports
DUST_CHANGE = 546


def _dsha(data: bytes) -> bytes:
    return hashlib.sha256(hashlib.sha256(data).digest()).digest()


def _varint(n: int) -> bytes:
    if n < 0xFD:
        return bytes([n])
    if n <= 0xFFFF:
        return b"\xfd" + n.to_bytes(2, "little")
    if n <= 0xFFFFFFFF:
        return b"\xfe" + n.to_bytes(4, "little")
    return b"\xff" + n.to_bytes(8, "little")


def _der_int(value: int) -> bytes:
    raw = value.to_bytes((value.bit_length() + 7) // 8 or 1, "big")
    if raw[0] & 0x80:
        raw = b"\x00" + raw
    return raw


def der_signature(r: int, s: int, sighash: int = 1) -> bytes:
    r_bytes = _der_int(r)
    s_bytes = _der_int(s)
    body = b"\x02" + bytes([len(r_bytes)]) + r_bytes + b"\x02" + bytes([len(s_bytes)]) + s_bytes
    return b"\x30" + bytes([len(body)]) + body + bytes([sighash])


def p2wpkh_script(pubkey: bytes) -> bytes:
    return b"\x00\x14" + uol_crypto.hash160(pubkey)


def output_script(address: str, network: str = "regtest", family: str = "btc") -> bytes:
    """The scriptPubKey that pays `address`, after full validation.

    The checksum, the network and the address type all decide the script: a
    P2SH address is paid with a P2SH script, a Taproot address with a v1
    program, and an address for another network is refused (uol_address).
    """
    return uol_address.output_script("%s-%s" % (family, network), address)


def _sighash_bip143(inputs, index, script_code, amount, outputs, locktime, version: int = 2) -> bytes:
    hash_prevouts = _dsha(b"".join(i["txid_le"] + i["vout"].to_bytes(4, "little") for i in inputs))
    hash_sequence = _dsha(b"".join(i["sequence"].to_bytes(4, "little") for i in inputs))
    hash_outputs = _dsha(b"".join(o["value"].to_bytes(8, "little") + _varint(len(o["script"])) + o["script"] for o in outputs))
    this = inputs[index]
    preimage = (
        version.to_bytes(4, "little")
        + hash_prevouts
        + hash_sequence
        + this["txid_le"]
        + this["vout"].to_bytes(4, "little")
        + _varint(len(script_code))
        + script_code
        + amount.to_bytes(8, "little")
        + this["sequence"].to_bytes(4, "little")
        + hash_outputs
        + locktime.to_bytes(4, "little")
        + (1).to_bytes(4, "little")
    )
    return _dsha(preimage)


def sighash_taproot(version: int, locktime: int, inputs, spent, outputs, index: int) -> bytes:
    """BIP-341 key-path signature hash, SIGHASH_DEFAULT. `spent` is the
    (amount, scriptPubKey) of every input: Taproot signs them all, which is
    what lets an offline signer trust the amounts it is shown."""
    sha = lambda b: hashlib.sha256(b).digest()  # noqa: E731
    msg = (
        b"\x00"  # hash type: SIGHASH_DEFAULT
        + version.to_bytes(4, "little") + locktime.to_bytes(4, "little")
        + sha(b"".join(i["txid_le"] + i["vout"].to_bytes(4, "little") for i in inputs))
        + sha(b"".join(a.to_bytes(8, "little") for a, _s in spent))
        + sha(b"".join(_varint(len(sc)) + sc for _a, sc in spent))
        + sha(b"".join(i["sequence"].to_bytes(4, "little") for i in inputs))
        + sha(b"".join(o["value"].to_bytes(8, "little") + _varint(len(o["script"])) + o["script"] for o in outputs))
        + b"\x00"  # spend type: key path, no annex
        + index.to_bytes(4, "little")
    )
    return uol_crypto.tagged_hash("TapSighash", b"\x00" + msg)


def serialize(inputs, outputs, witnesses=None, locktime=0) -> bytes:
    """Serialize a transaction. With no witnesses, the legacy (witness-free)
    form is produced, which is what the txid is computed over: the txid excludes
    witness data, the wtxid includes it."""
    out = (2).to_bytes(4, "little")
    if witnesses is not None:
        out += b"\x00\x01"  # segwit marker + flag
    out += _varint(len(inputs))
    for i in inputs:
        out += i["txid_le"] + i["vout"].to_bytes(4, "little") + _varint(len(i.get("script_sig", b""))) + i.get("script_sig", b"") + i["sequence"].to_bytes(4, "little")
    out += _varint(len(outputs))
    for o in outputs:
        out += o["value"].to_bytes(8, "little") + _varint(len(o["script"])) + o["script"]
    if witnesses is not None:
        for w in witnesses:
            out += _varint(len(w))
            for item in w:
                out += _varint(len(item)) + item
    out += locktime.to_bytes(4, "little")
    return out


def _network_of(chain: str) -> str:
    if chain == "btc-regtest":
        return "regtest"
    if chain == "btc-testnet":
        return "testnet"
    return "mainnet"


WRITE_PROVEN = {"btc-regtest"}


def build(mnemonic: str, chain: str, tx: dict, urls: list) -> dict:
    if chain not in WRITE_PROVEN:
        raise ValueError(
            "UOL-CHAIN-002: writing on %s is not proven in this build (reads work); "
            "only %s has been run against a real node" % (chain, ", ".join(sorted(WRITE_PROVEN)))
        )
    network = _network_of(chain)
    if network == "mainnet":
        raise ValueError("refusing to build a Bitcoin mainnet transaction: UOL is testnet and regtest only")
    if not tx.get("to"):
        raise ValueError("a Bitcoin transaction needs a recipient")
    # the destination is checked before any node is asked anything
    uol_address.validate("btc-%s" % network, tx.get("to"), strict=True)
    if not urls:
        raise ValueError("building a Bitcoin transaction needs the node it is meant for, to read its UTXOs")
    info = uol_rpc.call_with_fallback(chain, urls, "getblockchaininfo", [])["result"]
    if info.get("chain") == "main":
        raise ValueError("the node reports chain 'main': UOL refuses to build a mainnet transaction")
    if info.get("chain") != network:
        raise ValueError("node is on %r but the program asked for %r" % (info.get("chain"), network))

    musig = None
    if isinstance(mnemonic, list):
        # MuSig2: every signer's key is here, and they spend their shared address
        import uol_musig
        musig = [uol_crypto.derive_account(m, chain, tx.get("path"))["key"] for m in mnemonic]
        address = uol_musig.shared_key(chain, [uol_crypto.pubkey_compressed(k).hex() for k in musig])["address"]
        priv = pub = script_code = None
        taproot = True
    else:
        acct = uol_crypto.derive_account(mnemonic, chain, tx.get("path"))
        address = acct["address"]
        priv = acct.pop("key")
        pub = bytes.fromhex(acct["public_key"])
        script_code = b"\x76\xa9\x14" + uol_crypto.hash160(pub) + b"\x88\xac"
        taproot = acct.get("type") == "p2tr"
    our_script = output_script(address, network)

    to = tx.get("to")
    if not to:
        raise ValueError("a Bitcoin transaction needs a recipient")
    # "amount": "all" sweeps every output of the address, less the fee, with no change
    sweep = tx.get("amount") == "all"
    amount = 0 if sweep else int(tx.get("amount", 0))
    fee = int(tx.get("fee", 2000))
    if amount <= 0 and not sweep:
        raise ValueError("amount must be positive satoshis, or \"all\"")

    scan = uol_rpc.call_with_fallback(chain, urls, "scantxoutset", ["start", ["addr(%s)" % address]])["result"]
    utxos = sorted(scan.get("unspents", []), key=lambda u: u["amount"], reverse=True)
    if not utxos:
        raise ValueError("no spendable output for %s on this node" % address)
    selected, total = [], 0
    for u in utxos:
        selected.append(u)
        total += int(round(u["amount"] * 10 ** 8))
        if total >= amount + fee and not sweep:
            break
    if sweep:
        amount = total - fee
        if amount <= DUST_CHANGE:
            raise ValueError("UOL-ROTATE-001: %s holds %d sats; after the %d sat fee nothing worth sending is "
                             "left" % (address, total, fee))
    if total < amount + fee:
        raise ValueError("insufficient funds: %d sats available, %d needed" % (total, amount + fee))

    inputs = [
        {
            "txid_le": bytes.fromhex(u["txid"])[::-1],
            "vout": int(u["vout"]),
            "sequence": 0xFFFFFFFD,
            "amount": int(round(u["amount"] * 10 ** 8)),
        }
        for u in selected
    ]
    outputs = [{"value": amount, "script": output_script(to, network)}]
    change = total - amount - fee
    absorbed = 0
    if change > DUST_CHANGE:
        outputs.append({"value": change, "script": our_script})
    else:
        absorbed = change

    witnesses = []
    spent = [(inp["amount"], our_script) for inp in inputs]
    for index, inp in enumerate(inputs):
        if taproot:
            digest = sighash_taproot(2, 0, inputs, spent, outputs, index)
            if musig is not None:
                witnesses.append([uol_musig.sign_taproot(musig, digest)])
            else:
                witnesses.append([uol_crypto.schnorr_sign_taproot(priv, digest)])
        else:
            digest = _sighash_bip143(inputs, index, script_code, inp["amount"], outputs, 0)
            r, s, _recid = uol_crypto.ecdsa_sign_recoverable(priv, digest)
            witnesses.append([der_signature(r, s), pub])

    raw = serialize(inputs, outputs, witnesses)
    stripped = serialize(inputs, outputs, None)
    txid = _dsha(stripped)[::-1].hex()
    paid = fee + absorbed
    vsize = vsize_of(len(stripped), len(raw))
    check_fee(paid, amount, vsize, tx)
    return {
        "raw_tx": raw.hex(),
        "hash": txid,
        "from": address,
        "to": to,
        "value": str(amount),
        "fee": str(paid),
        "fee_rate": round(paid / vsize, 2),
        "vsize": vsize,
        "change_absorbed": str(absorbed),
        **({"sweep": True} if sweep else {}),
        "inputs": len(inputs),
        "outputs": len(outputs),
        "network": network,
        "type": "p2tr" if taproot else "p2wpkh",
        **({"signers": len(musig), "scheme": "musig2"} if musig is not None else {}),
        "signed_locally": True,
    }


def vsize_of(stripped_len: int, full_len: int) -> int:
    """Virtual size (BIP-141): weight / 4, rounded up; weight = 3 * base + total."""
    return (3 * stripped_len + full_len + 3) // 4


def check_fee(fee: int, amount: int, vsize: int, tx: dict) -> None:
    """Refuse a fee that cannot relay, or one that is almost certainly a typo."""
    rate = fee / vsize
    ceiling = float(tx.get("max_fee_rate", MAX_FEE_RATE))
    if rate < MIN_FEE_RATE:
        raise ValueError(
            "UOL-FEE-001: a fee of %d sats is %.2f sat/vB for %d vbytes, below the %d sat/vB a node relays"
            % (fee, rate, vsize, MIN_FEE_RATE))
    if rate > ceiling:
        raise ValueError(
            "UOL-FEE-002: a fee of %d sats is %.0f sat/vB, above the ceiling of %g sat/vB; if that is "
            "intended, say \"max_fee_rate\" in the transaction" % (fee, rate, ceiling))
    if fee >= amount and not tx.get("allow_fee_above_amount"):
        raise ValueError(
            "UOL-FEE-003: the fee (%d sats) is not smaller than the amount sent (%d sats); "
            "say \"allow_fee_above_amount\": true if that is intended" % (fee, amount))


def send_raw(urls: list, raw_tx: str, expect_chain: str | None = None, timeout: float = 15.0) -> dict:
    info = uol_rpc.call_with_fallback(expect_chain or "btc-regtest", urls, "getblockchaininfo", [], timeout=timeout)["result"]
    chain_name = info.get("chain")
    if chain_name == "main" or uol_mesh.is_mainnet(key=uol_mesh.mesh_key(expect_chain or "btc-regtest")):
        raise ValueError("refusing to broadcast to Bitcoin mainnet")
    expect_net = uol_mesh.network_of(expect_chain) if expect_chain else None
    expect_net = uol_rpc.NETWORK_ALIASES.get(expect_net, expect_net)
    if expect_net and chain_name != expect_net:
        raise ValueError("node is on %r but the transaction was built for %r" % (chain_name, expect_chain))
    # the node judges the transaction before it is sent: a rejection here costs
    # nothing, a rejection after broadcast can leave a half-known state
    verdict = uol_rpc.call_with_fallback(expect_chain or "btc-regtest", urls, "testmempoolaccept", [[raw_tx]],
                                         timeout=timeout)["result"]
    first = (verdict or [{}])[0]
    if not first.get("allowed"):
        raise ValueError("UOL-SIM-001: the node would reject this transaction (testmempoolaccept: %s); "
                         "nothing was sent" % first.get("reject-reason", "no reason given"))
    out = uol_rpc.send_with_mesh(expect_chain or "btc-regtest", urls, "sendrawtransaction", [raw_tx], timeout=timeout)
    txid = out["result"]
    mined = False
    block = None
    for _ in range(6):
        try:
            entry = uol_rpc.call_with_fallback(expect_chain or "btc-regtest", urls, "getmempoolentry", [txid], timeout=timeout)["result"]
            if entry:
                break
        except Exception:  # noqa: BLE001 - not in mempool yet is not an error here
            pass
        import time as _t

        _t.sleep(0.5)
    try:
        raw = uol_rpc.call_with_fallback(expect_chain or "btc-regtest", urls, "getrawtransaction", [txid, True], timeout=timeout)["result"]
        if raw.get("blockhash"):
            mined = True
            block = uol_rpc.call_with_fallback(expect_chain or "btc-regtest", urls, "getblock", [raw["blockhash"]], timeout=timeout)["result"].get("height")
    except Exception:  # noqa: BLE001
        pass
    return {
        "tx_hash": txid,
        "source": out["source"],
        "provenance": out["provenance"],
        "network": chain_name,
        "mined": mined,
        "block": block,
        "status": 1 if mined else None,
        "simulated": True,
    }
