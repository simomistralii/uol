"""PSBT (BIP-174, version 0) for the air-gapped workflow.

An online machine that holds no key builds the transaction and its PSBT
(`create`): it reads the UTXOs of an address from the node and writes, for each
input, the output it spends. An offline machine that holds the key signs it
(`sign`): it asks no node anything, shows what it is about to sign, checks the
fee, signs the inputs that are its own, and, when every input is signed,
finalises the PSBT and extracts the raw transaction. The online machine then
broadcasts that, after the node has accepted it in simulation.

Scope: P2WPKH inputs (SIGHASH_ALL) and Taproot key-path inputs (BIP-86,
SIGHASH_DEFAULT). A PSBT made by another wallet (Bitcoin Core's
`createpsbt`, `walletcreatefundedpsbt`) is accepted: inputs that are not this
key's are left alone, and the PSBT is returned partially signed. Unknown keys
are kept as they are, as BIP-174 asks.
"""

from __future__ import annotations

import base64
import hashlib

import uol_address
import uol_btc
import uol_crypto

MAGIC = b"psbt\xff"

# key types (BIP-174)
GLOBAL_UNSIGNED_TX = 0x00
IN_NON_WITNESS_UTXO = 0x00
IN_WITNESS_UTXO = 0x01
IN_PARTIAL_SIG = 0x02
IN_SIGHASH_TYPE = 0x03
IN_FINAL_SCRIPTSIG = 0x07
IN_FINAL_SCRIPTWITNESS = 0x08
IN_TAP_KEY_SIG = 0x13

SIGHASH_ALL = 1

# virtual sizes used to estimate a fee before anything is signed
P2WPKH_INPUT_VBYTES = 68
P2TR_INPUT_VBYTES = 58
TX_OVERHEAD_VBYTES = 11  # 10.5, rounded up


class PSBTError(ValueError):
    pass


def _err(code: str, message: str) -> PSBTError:
    return PSBTError("%s: %s" % (code, message))


# --------------------------------------------------------------------------
# bytes
# --------------------------------------------------------------------------


class _Reader:
    def __init__(self, data: bytes):
        self.data = data
        self.pos = 0

    def take(self, n: int) -> bytes:
        if n < 0 or self.pos + n > len(self.data):
            raise _err("UOL-PSBT-001", "the PSBT ends in the middle of a field")
        out = self.data[self.pos:self.pos + n]
        self.pos += n
        return out

    def varint(self) -> int:
        first = self.take(1)[0]
        if first < 0xFD:
            return first
        size = {0xFD: 2, 0xFE: 4, 0xFF: 8}[first]
        return int.from_bytes(self.take(size), "little")

    def done(self) -> bool:
        return self.pos == len(self.data)


def _varint(n: int) -> bytes:
    return uol_btc._varint(n)


def parse_tx(raw: bytes) -> dict:
    """Parse a transaction (with or without witness data)."""
    r = _Reader(raw)
    version = int.from_bytes(r.take(4), "little")
    segwit = False
    if r.data[r.pos:r.pos + 2] == b"\x00\x01":
        r.take(2)
        segwit = True
    inputs = []
    for _ in range(r.varint()):
        txid_le = r.take(32)
        vout = int.from_bytes(r.take(4), "little")
        script_sig = r.take(r.varint())
        sequence = int.from_bytes(r.take(4), "little")
        inputs.append({"txid_le": txid_le, "vout": vout, "script_sig": script_sig, "sequence": sequence})
    outputs = []
    for _ in range(r.varint()):
        value = int.from_bytes(r.take(8), "little")
        script = r.take(r.varint())
        outputs.append({"value": value, "script": script})
    witnesses = None
    if segwit:
        witnesses = []
        for _ in inputs:
            witnesses.append([r.take(r.varint()) for _ in range(r.varint())])
    locktime = int.from_bytes(r.take(4), "little")
    if not r.done():
        raise _err("UOL-PSBT-001", "bytes left over after the transaction")
    return {"version": version, "inputs": inputs, "outputs": outputs, "witnesses": witnesses, "locktime": locktime}


def serialize_tx(tx: dict, witnesses=None) -> bytes:
    out = tx["version"].to_bytes(4, "little")
    if witnesses is not None:
        out += b"\x00\x01"
    out += _varint(len(tx["inputs"]))
    for i in tx["inputs"]:
        sig = i.get("script_sig", b"")
        out += i["txid_le"] + i["vout"].to_bytes(4, "little") + _varint(len(sig)) + sig + i["sequence"].to_bytes(4, "little")
    out += _varint(len(tx["outputs"]))
    for o in tx["outputs"]:
        out += o["value"].to_bytes(8, "little") + _varint(len(o["script"])) + o["script"]
    if witnesses is not None:
        for w in witnesses:
            out += _varint(len(w)) + b"".join(_varint(len(item)) + item for item in w)
    out += tx["locktime"].to_bytes(4, "little")
    return out


# --------------------------------------------------------------------------
# the PSBT container
# --------------------------------------------------------------------------


def _read_map(r: _Reader) -> list:
    entries = []
    seen = set()
    while True:
        klen = r.varint()
        if klen == 0:
            return entries
        key = r.take(klen)
        value = r.take(r.varint())
        if key in seen:
            raise _err("UOL-PSBT-002", "the key %s appears twice in one map" % key.hex())
        seen.add(key)
        entries.append((key, value))


def _write_map(entries: list) -> bytes:
    out = b""
    for key, value in entries:
        out += _varint(len(key)) + key + _varint(len(value)) + value
    return out + b"\x00"


def _get(entries: list, ktype: int):
    for key, value in entries:
        if key[:1] == bytes([ktype]) and len(key) == 1:
            return value
    return None


def _set(entries: list, ktype: int, value: bytes, keydata: bytes = b"") -> None:
    key = bytes([ktype]) + keydata
    for n, (k, _v) in enumerate(entries):
        if k == key:
            entries[n] = (key, value)
            return
    entries.append((key, value))


def _drop(entries: list, ktypes) -> list:
    return [(k, v) for k, v in entries if k[0] not in ktypes]


def decode(text: str) -> dict:
    try:
        raw = base64.b64decode(text.strip(), validate=True)
    except Exception:  # noqa: BLE001 - any decoding failure is the same refusal
        raise _err("UOL-PSBT-001", "a PSBT is base64 text, and this is not") from None
    if not raw.startswith(MAGIC):
        raise _err("UOL-PSBT-001", "this is not a PSBT (no psbt magic)")
    r = _Reader(raw[len(MAGIC):])
    glob = _read_map(r)
    unsigned = _get(glob, GLOBAL_UNSIGNED_TX)
    if unsigned is None:
        raise _err("UOL-PSBT-001", "the PSBT has no unsigned transaction (version 2 PSBTs are not read yet)")
    tx = parse_tx(unsigned)
    if tx["witnesses"] is not None or any(i["script_sig"] for i in tx["inputs"]):
        raise _err("UOL-PSBT-002", "the PSBT's transaction must be unsigned")
    ins = [_read_map(r) for _ in tx["inputs"]]
    outs = [_read_map(r) for _ in tx["outputs"]]
    if not r.done():
        raise _err("UOL-PSBT-001", "bytes left over after the last output map")
    return {"global": glob, "tx": tx, "inputs": ins, "outputs": outs}


def encode(psbt: dict) -> str:
    raw = MAGIC + _write_map(psbt["global"])
    raw += b"".join(_write_map(m) for m in psbt["inputs"])
    raw += b"".join(_write_map(m) for m in psbt["outputs"])
    return base64.b64encode(raw).decode()


# --------------------------------------------------------------------------
# combine (BIP-174's Combiner)
# --------------------------------------------------------------------------

MAX_COPIES = 64


def _merge(maps: list, where: str) -> list:
    out, seen = [], {}
    for entries in maps:
        for key, value in entries:
            if key in seen:
                if seen[key] != value:
                    raise _err("UOL-PSBT-011", "two copies give different values for the same field (%s, key type "
                                               "0x%02x); UOL does not pick one, so nothing is combined"
                               % (where, key[0]))
                continue
            seen[key] = value
            out.append((key, value))
    return out


def combine(texts: list) -> dict:
    """Merge copies of one PSBT that signers filled in parallel (BIP-174).

    Every copy must carry the same unsigned transaction. Fields are united; two
    copies that give the same field two different values are refused, because a
    combiner that picks one could drop a signature or keep a forged one. The
    result is checked by whoever signs or finalises next, as any PSBT is."""
    if not isinstance(texts, list) or not 2 <= len(texts) <= MAX_COPIES:
        raise _err("UOL-PSBT-010", "combining takes 2 to %d copies of one PSBT" % MAX_COPIES)
    copies = [decode(t) for t in texts]
    unsigned = _get(copies[0]["global"], GLOBAL_UNSIGNED_TX)
    for n, c in enumerate(copies[1:], 2):
        if _get(c["global"], GLOBAL_UNSIGNED_TX) != unsigned:
            raise _err("UOL-PSBT-010", "copy %d is a PSBT of another transaction; only copies of one PSBT combine" % n)
    tx = copies[0]["tx"]
    merged = {"global": _merge([c["global"] for c in copies], "global"), "tx": tx,
              "inputs": [_merge([c["inputs"][i] for c in copies], "input %d" % i) for i in range(len(tx["inputs"]))],
              "outputs": [_merge([c["outputs"][i] for c in copies], "output %d" % i)
                          for i in range(len(tx["outputs"]))]}
    out = {"copies": len(copies), "inputs": len(tx["inputs"]), "complete": False}
    # MuSig2 needs no key to finish: once every partial signature is in, the
    # combiner checks them all, aggregates and extracts the transaction
    import uol_musig_psbt
    if uol_musig_psbt._shared_inputs(merged) and not uol_musig_psbt._waiting(merged, uol_musig_psbt.IN_MUSIG2_PARTIAL_SIG):
        spent, digests = uol_musig_psbt._digests(merged)
        final = uol_musig_psbt._finalise(merged, digests, spent, {})
        out.update(final)
        out["complete"] = bool(final)
    text = encode(merged)
    decode(text)  # what is handed on must read back
    out["psbt"] = text
    return out


# --------------------------------------------------------------------------
# what an input spends
# --------------------------------------------------------------------------


def _txout(value: int, script: bytes) -> bytes:
    return value.to_bytes(8, "little") + _varint(len(script)) + script


def _parse_txout(data: bytes) -> tuple:
    r = _Reader(data)
    value = int.from_bytes(r.take(8), "little")
    script = r.take(r.varint())
    if not r.done():
        raise _err("UOL-PSBT-001", "a witness UTXO has bytes left over")
    return value, script


def spent_output(psbt: dict, index: int) -> tuple:
    """(value, script, verified): what input `index` spends. `verified` is true
    when the PSBT carries the whole previous transaction and it hashes to the
    input's txid, so the amount is proven rather than asserted."""
    entries = psbt["inputs"][index]
    txin = psbt["tx"]["inputs"][index]
    full = _get(entries, IN_NON_WITNESS_UTXO)
    witness = _get(entries, IN_WITNESS_UTXO)
    if full is not None:
        prev = parse_tx(full)
        stripped = serialize_tx(prev)
        if hashlib.sha256(hashlib.sha256(stripped).digest()).digest() != txin["txid_le"]:
            raise _err("UOL-PSBT-003", "input %d: the previous transaction does not hash to the txid it spends" % index)
        if txin["vout"] >= len(prev["outputs"]):
            raise _err("UOL-PSBT-003", "input %d spends output %d, which does not exist" % (index, txin["vout"]))
        out = prev["outputs"][txin["vout"]]
        if witness is not None and _parse_txout(witness) != (out["value"], out["script"]):
            raise _err("UOL-PSBT-003", "input %d: the witness UTXO disagrees with the previous transaction" % index)
        return out["value"], out["script"], True
    if witness is not None:
        value, script = _parse_txout(witness)
        return value, script, False
    raise _err("UOL-PSBT-004", "input %d says nothing about the output it spends, so its amount is unknown" % index)


#: every bitcoin there will ever be, in satoshis: no amount can be larger
MAX_MONEY = 21_000_000 * 100_000_000


def check_amounts(tx: dict, spent: list) -> int:
    """The fee, once every amount is one that can exist: each value and each total at
    most 21 million BTC, and the outputs no more than the inputs. A PSBT can claim
    anything; a summary or a signature must not show a negative fee or an amount
    that no transaction can carry."""
    for what, values in (("input", [v for v, _s, _p in spent]), ("output", [o["value"] for o in tx["outputs"]])):
        for n, v in enumerate(values):
            if v > MAX_MONEY:
                raise _err("UOL-PSBT-009", "%s %d claims %d sats, more than all the bitcoin there will ever be" % (what, n, v))
    total_in = sum(v for v, _s, _p in spent)
    total_out = sum(o["value"] for o in tx["outputs"])
    if total_in > MAX_MONEY or total_out > MAX_MONEY:
        raise _err("UOL-PSBT-009", "the amounts add up to more than all the bitcoin there will ever be")
    if total_out > total_in:
        raise _err("UOL-PSBT-009", "the outputs (%d sats) are more than the inputs (%d sats)" % (total_out, total_in))
    return total_in - total_out


def script_to_address(script: bytes, family: str, network: str) -> str:
    hrp, p2pkh, p2sh = uol_address.BITCOIN_PARAMS[family][network]
    if len(script) in (22, 34) and script[0] == 0x00 and script[1] == len(script) - 2 and hrp:
        return uol_crypto.bech32_encode(hrp, 0, script[2:])
    if len(script) == 34 and script[0] == 0x51 and script[1] == 0x20 and hrp:
        return uol_crypto.bech32_encode(hrp, 1, script[2:])
    if len(script) == 25 and script[:3] == b"\x76\xa9\x14" and script[23:] == b"\x88\xac":
        payload = bytes([p2pkh[0]]) + script[3:23]
        return uol_crypto.b58encode(payload + uol_btc._dsha(payload)[:4])
    if len(script) == 23 and script[:2] == b"\xa9\x14" and script[22] == 0x87:
        payload = bytes([p2sh[0]]) + script[2:22]
        return uol_crypto.b58encode(payload + uol_btc._dsha(payload)[:4])
    if script[:1] == b"\x6a":
        return "OP_RETURN " + script[1:].hex()
    return "script " + script.hex()


def _is_p2tr(script: bytes) -> bool:
    return len(script) == 34 and script[:2] == b"\x51\x20"


def estimate_vsize(n_inputs: int, output_scripts: list, taproot_inputs: int = 0) -> int:
    return (TX_OVERHEAD_VBYTES + P2WPKH_INPUT_VBYTES * (n_inputs - taproot_inputs)
            + P2TR_INPUT_VBYTES * taproot_inputs + sum(9 + len(s) for s in output_scripts))


# --------------------------------------------------------------------------
# create (online, no key)
# --------------------------------------------------------------------------


def create(chain: str, from_address: str, tx: dict, urls: list) -> dict:
    """Build an unsigned PSBT that pays tx["to"] tx["amount"] sats from
    `from_address`, with change back to it. No key is involved."""
    import uol_rpc

    family, _, network = chain.partition("-")
    if family != "btc":
        raise _err("UOL-PSBT-006", "PSBTs are built for Bitcoin; %s is not supported yet" % family)
    if network == "mainnet":
        raise ValueError("refusing to build a Bitcoin mainnet transaction: UOL is testnet and regtest only")
    if not tx.get("to"):
        raise ValueError("a Bitcoin transaction needs a recipient")
    from_script = uol_btc.output_script(from_address, network)
    to_script = uol_btc.output_script(tx["to"], network)
    taproot = _is_p2tr(from_script)
    if from_script[:2] != b"\x00\x14" and not taproot:
        raise _err("UOL-PSBT-006", "the sending address must be P2WPKH or Taproot (P2TR) for now")
    amount = int(tx.get("amount", 0))
    if amount <= 0:
        raise ValueError("amount must be positive satoshis")
    if not urls:
        raise ValueError("building a PSBT needs the node that holds the sender's UTXOs")
    info = uol_rpc.call_with_fallback(chain, urls, "getblockchaininfo", [])["result"]
    if info.get("chain") == "main":
        raise ValueError("the node reports chain 'main': UOL refuses to build a mainnet transaction")
    if info.get("chain") != network:
        raise ValueError("node is on %r but the program asked for %r" % (info.get("chain"), network))

    scan = uol_rpc.call_with_fallback(chain, urls, "scantxoutset", ["start", ["addr(%s)" % from_address]])["result"]
    utxos = sorted(scan.get("unspents", []), key=lambda u: u["amount"], reverse=True)
    if not utxos:
        raise ValueError("no spendable output for %s on this node" % from_address)

    fee_rate = tx.get("fee_rate")
    selected, total, fee = [], 0, 0
    for u in utxos:
        selected.append(u)
        total += int(round(u["amount"] * 10 ** 8))
        vsize = estimate_vsize(len(selected), [to_script, from_script], len(selected) if taproot else 0)
        fee = int(round(float(fee_rate) * vsize)) if fee_rate is not None else int(tx.get("fee", 2000))
        if total >= amount + fee:
            break
    if total < amount + fee:
        raise ValueError("insufficient funds: %d sats available, %d needed" % (total, amount + fee))

    outputs = [{"value": amount, "script": to_script}]
    change = total - amount - fee
    absorbed = 0
    if change > uol_btc.DUST_CHANGE:
        outputs.append({"value": change, "script": from_script})
    else:
        absorbed = change
    vsize = estimate_vsize(len(selected), [o["script"] for o in outputs], len(selected) if taproot else 0)
    uol_btc.check_fee(fee + absorbed, amount, vsize, tx)

    unsigned = {
        "version": 2,
        "inputs": [{"txid_le": bytes.fromhex(u["txid"])[::-1], "vout": int(u["vout"]),
                    "script_sig": b"", "sequence": 0xFFFFFFFD} for u in selected],
        "outputs": outputs,
        "locktime": 0,
    }
    psbt = {"global": [(bytes([GLOBAL_UNSIGNED_TX]), serialize_tx(unsigned))], "tx": unsigned,
            "inputs": [], "outputs": [[] for _ in outputs]}
    proven = 0
    for u in selected:
        entries = [(bytes([IN_WITNESS_UTXO]), _txout(int(round(u["amount"] * 10 ** 8)), from_script))]
        # the whole previous transaction lets the signer prove the amount
        # (BIP-143 signs only the amount it is told); a node without -txindex
        # may not have it, and the signer then says the amounts are unproven
        try:
            raw_prev = uol_rpc.call_with_fallback(chain, urls, "getrawtransaction", [u["txid"]])["result"]
            if isinstance(raw_prev, str):
                entries.insert(0, (bytes([IN_NON_WITNESS_UTXO]), bytes.fromhex(raw_prev)))
                proven += 1
        except Exception:  # noqa: BLE001 - the witness UTXO is still enough to sign
            pass
        if not taproot:
            # Taproot inputs sign SIGHASH_DEFAULT, which a PSBT says by saying nothing
            entries.append((bytes([IN_SIGHASH_TYPE]), SIGHASH_ALL.to_bytes(4, "little")))
        psbt["inputs"].append(entries)
    if tx.get("musig") is not None:
        # several signers on several machines: the PSBT names them (BIP-373)
        import uol_musig_psbt
        if not taproot or not isinstance(tx["musig"], list):
            raise _err("UOL-PSBT-006", "\"musig\" lists the participants' public keys of a MuSig2 Taproot address")
        uol_musig_psbt.add_participants(psbt, tx["musig"], from_script)
    if tx.get("frost") is not None:
        # k of n signers with FROST shares: the PSBT names the group's internal key
        import uol_frost_psbt
        if not taproot:
            raise _err("UOL-PSBT-006", "\"frost\" is the group key of a FROST Taproot address")
        uol_frost_psbt.add_group(psbt, tx["frost"], from_script)
    return {
        "psbt": encode(psbt),
        "from": from_address,
        "to": tx["to"],
        "value": str(amount),
        "fee": str(fee + absorbed),
        "vsize_estimate": vsize,
        "inputs": len(selected),
        "outputs": len(outputs),
        "amounts_proven": proven == len(selected),
        "network": network,
        "signed": False,
    }


# --------------------------------------------------------------------------
# sign (offline, with the key)
# --------------------------------------------------------------------------


def _sighash(tx: dict, index: int, script_code: bytes, amount: int) -> bytes:
    d = uol_btc._dsha
    hash_prevouts = d(b"".join(i["txid_le"] + i["vout"].to_bytes(4, "little") for i in tx["inputs"]))
    hash_sequence = d(b"".join(i["sequence"].to_bytes(4, "little") for i in tx["inputs"]))
    hash_outputs = d(b"".join(_txout(o["value"], o["script"]) for o in tx["outputs"]))
    this = tx["inputs"][index]
    preimage = (
        tx["version"].to_bytes(4, "little") + hash_prevouts + hash_sequence
        + this["txid_le"] + this["vout"].to_bytes(4, "little")
        + _varint(len(script_code)) + script_code + amount.to_bytes(8, "little")
        + this["sequence"].to_bytes(4, "little") + hash_outputs
        + tx["locktime"].to_bytes(4, "little") + SIGHASH_ALL.to_bytes(4, "little")
    )
    return d(preimage)


def sign(mnemonic: str, chain: str, psbt_text: str, opts: dict | None = None) -> dict:
    """Sign the inputs of `psbt_text` that this key owns. Asks no node."""
    opts = opts or {}
    family, _, network = chain.partition("-")
    if family != "btc":
        raise _err("UOL-PSBT-006", "PSBTs are signed for Bitcoin; %s is not supported yet" % family)
    if network == "mainnet":
        raise ValueError("refusing to sign a Bitcoin mainnet transaction: UOL is testnet and regtest only")
    if opts.get("musig") is not None:
        # one signer's part of a MuSig2 spend, on that signer's machine (BIP-373)
        import uol_musig_psbt
        rounds = {"nonce": uol_musig_psbt.nonce_round, "sign": uol_musig_psbt.sign_round}
        if opts["musig"] not in rounds:
            raise _err("UOL-PSBT-006", "\"musig\" is \"nonce\" (round 1) or \"sign\" (round 2)")
        return rounds[opts["musig"]](mnemonic, chain, psbt_text, opts)
    psbt = decode(psbt_text)
    tx = psbt["tx"]
    acct = uol_crypto.derive_account(mnemonic, chain, opts.get("path"))
    pub = bytes.fromhex(acct["public_key"])
    priv = bytes.fromhex(acct["private_key"])
    taproot = acct.get("type") == "p2tr"
    mine = uol_btc.output_script(acct["address"], network)
    script_code = b"\x76\xa9\x14" + uol_crypto.hash160(pub) + b"\x88\xac"

    spent = [spent_output(psbt, n) for n in range(len(tx["inputs"]))]
    owned = [n for n, (_v, script, _p) in enumerate(spent) if script == mine]
    if not owned:
        raise _err("UOL-PSBT-005", "no input of this PSBT spends %s, so there is nothing for this key to sign"
                   % acct["address"])
    for n in owned:
        stype = _get(psbt["inputs"][n], IN_SIGHASH_TYPE)
        allowed = (0,) if taproot else (SIGHASH_ALL,)
        if stype is not None and int.from_bytes(stype, "little") not in allowed:
            raise _err("UOL-PSBT-007", "input %d asks for sighash type %d; UOL signs %s only"
                       % (n, int.from_bytes(stype, "little"), "SIGHASH_DEFAULT" if taproot else "SIGHASH_ALL"))

    fee = check_amounts(tx, spent)
    total_out = sum(o["value"] for o in tx["outputs"])
    shown = [{"address": script_to_address(o["script"], family, network), "value": str(o["value"]),
              "change": o["script"] == mine} for o in tx["outputs"]]
    paid_out = sum(o["value"] for o in tx["outputs"] if o["script"] != mine)
    n_taproot = sum(1 for _v, sc, _p in spent if _is_p2tr(sc))
    vsize = estimate_vsize(len(tx["inputs"]), [o["script"] for o in tx["outputs"]], n_taproot)
    uol_btc.check_fee(fee, paid_out if paid_out else total_out, vsize, opts)

    for n in owned:
        value, _script, _p = spent[n]
        if taproot:
            digest = uol_btc.sighash_taproot(tx["version"], tx["locktime"], tx["inputs"],
                                             [(v, sc) for v, sc, _p in spent], tx["outputs"], n)
            _set(psbt["inputs"][n], IN_TAP_KEY_SIG, uol_crypto.schnorr_sign_taproot(priv, digest))
        else:
            r, s, _recid = uol_crypto.ecdsa_sign_recoverable(priv, _sighash(tx, n, script_code, value))
            _set(psbt["inputs"][n], IN_PARTIAL_SIG, uol_btc.der_signature(r, s), keydata=pub)

    # finalise every input that is complete: ours now, or already final
    complete = True
    witnesses = []
    for n, entries in enumerate(psbt["inputs"]):
        final = _get(entries, IN_FINAL_SCRIPTWITNESS)
        if n in owned:
            if taproot:
                witness = [_get(entries, IN_TAP_KEY_SIG)]
            else:
                witness = [dict(entries)[bytes([IN_PARTIAL_SIG]) + pub], pub]
            # BIP-174/371 finaliser: keep the UTXOs, the final fields and what is unknown
            spent_only = (IN_PARTIAL_SIG, IN_SIGHASH_TYPE, 0x04, 0x05, 0x06) + tuple(range(0x13, 0x19))
            psbt["inputs"][n] = _drop(entries, spent_only) + [
                (bytes([IN_FINAL_SCRIPTWITNESS]), _varint(len(witness)) + b"".join(_varint(len(i)) + i for i in witness))]
            witnesses.append(witness)
        elif final is not None:
            r = _Reader(final)
            witnesses.append([r.take(r.varint()) for _ in range(r.varint())])
        else:
            complete = False
    out = {
        "psbt": encode(psbt),
        "complete": complete,
        "from": acct["address"],
        "outputs": shown,
        "fee": str(fee),
        "signed_inputs": len(owned),
        "inputs": len(tx["inputs"]),
        "amounts_proven": all(p for _v, _s, p in spent),
        "network": network,
        "signed_locally": True,
        "signer": acct.get("signer"),
    }
    if complete:
        raw = serialize_tx(tx, witnesses)
        stripped = serialize_tx(tx)
        out["raw_tx"] = raw.hex()
        out["hash"] = uol_btc._dsha(stripped)[::-1].hex()
        out["vsize"] = uol_btc.vsize_of(len(stripped), len(raw))
        uol_btc.check_fee(fee, paid_out if paid_out else total_out, out["vsize"], opts)
    return out


def summary(psbt_text: str, chain: str) -> dict:
    """What a PSBT pays, read without any key or node."""
    family, _, network = chain.partition("-")
    psbt = decode(psbt_text)
    spent = [spent_output(psbt, n) for n in range(len(psbt["tx"]["inputs"]))]
    fee = check_amounts(psbt["tx"], spent)
    return {
        "inputs": len(spent),
        "outputs": [{"address": script_to_address(o["script"], family, network), "value": str(o["value"])}
                    for o in psbt["tx"]["outputs"]],
        "fee": str(fee),
        "amounts_proven": all(p for _v, _s, p in spent),
    }
