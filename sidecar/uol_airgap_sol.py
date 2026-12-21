"""Air-gapped signing for Solana, in the QR format Keystone wallets read
(`sol-sign-request`, tag 1101, and `sol-signature`, tag 1102, as Uniform
Resources), the counterpart of uol_airgap for EVM chains.

- `request` runs online with no key: it reads a recent blockhash from the
  user's validator, compiles the transfer and returns a `sol-sign-request`;
- `sign` runs offline with no node: it decodes the message, accepts only a
  single SOL transfer paid by this key, signs it with Ed25519 and returns the
  `sol-signature` and the signed transaction;
- `attach` runs online: it checks the signature against the request's payer
  and returns the transaction for `broadcast`.

The layout is Keystone's (bc-ur-registry-sol): a request is a map of 1
request id (UUID, tag 37), 2 the bytes to sign, 3 the derivation path
(crypto-keypath, tag 304), 4 the address (the payer's 32 bytes), 5 the origin
and 6 the sign type (1, a transaction); a signature is 1 the request id and 2
the 64 signature bytes.
"""

from __future__ import annotations

import base64
import os
import uuid

import uol_address
import uol_crypto
import uol_rpc
import uol_signer
import uol_sol
import uol_ur
from uol_airgap import ORIGIN, TAG_UUID, _err, _keypath, _path_of

REQUEST = "sol-sign-request"
SIGNATURE = "sol-signature"
SIGN_TRANSACTION = 1
DEFAULT_PATH = "m/44'/501'/0'/0'"
SYSTEM = uol_crypto.b58decode(uol_sol.SYSTEM_PROGRAM).rjust(32, b"\x00")


def _shortvec(b: bytes, at: int) -> tuple:
    n, shift = 0, 0
    for i in range(3):
        if at + i >= len(b):
            break
        byte = b[at + i]
        n |= (byte & 0x7F) << shift
        shift += 7
        if not byte & 0x80:
            return n, at + i + 1
    raise _err("UOL-UR-004", "the message's length prefix does not decode")


def transfer_of(message: bytes) -> dict:
    """What a message does, if it is a single SOL transfer, as `uol_sol` compiles one."""
    if len(message) < 3 or message[:3] != bytes([1, 0, 1]):
        raise _err("UOL-UR-004", "UOL signs a single SOL transfer offline, with one signer, and this message is "
                                 "not one (its header differs)")
    n, at = _shortvec(message, 3)
    if n != 3 or len(message) < at + 96 + 32:
        raise _err("UOL-UR-004", "a SOL transfer names three accounts: payer, recipient, System Program")
    payer, recipient, program = message[at:at + 32], message[at + 32:at + 64], message[at + 64:at + 96]
    if program != SYSTEM:
        raise _err("UOL-UR-004", "the message calls a program other than the System Program")
    blockhash = message[at + 96:at + 128]
    at += 128
    count, at = _shortvec(message, at)
    expect = bytes([2]) + uol_sol.shortvec(2) + bytes([0, 1]) + uol_sol.shortvec(12)
    if count != 1 or message[at:at + len(expect)] != expect:
        raise _err("UOL-UR-004", "the message is not one System Program transfer from the payer to the recipient")
    data = message[at + len(expect):]
    if len(data) != 12 or data[:4] != (2).to_bytes(4, "little"):
        raise _err("UOL-UR-004", "the instruction is not a SystemInstruction::Transfer")
    if payer == recipient:
        raise _err("UOL-UR-004", "the transfer pays the payer")
    return {"from": uol_crypto.b58encode(payer), "to": uol_crypto.b58encode(recipient),
            "value": str(int.from_bytes(data[4:], "little")), "blockhash": uol_crypto.b58encode(blockhash),
            "payer": payer}


def _decode_request(text: str) -> dict:
    _type, m = uol_ur.decode(text, REQUEST)
    if not isinstance(m, dict) or not isinstance(m.get(2), bytes):
        raise _err("UOL-UR-004", "a sol-sign-request carries the message to sign (key 2)")
    if m.get(6, SIGN_TRANSACTION) != SIGN_TRANSACTION:
        raise _err("UOL-UR-004", "this request asks to sign a message (sign type %r); UOL signs transactions "
                                 "offline" % (m.get(6),))
    rid = m.get(1)
    if rid is not None and not (isinstance(rid, uol_ur.Tag) and rid.tag == TAG_UUID and isinstance(rid.value, bytes)
                                and len(rid.value) == 16):
        raise _err("UOL-UR-004", "the request id is not a UUID")
    move = transfer_of(m[2])
    address = m.get(4)
    if address is not None:
        if not (isinstance(address, bytes) and len(address) == 32):
            raise _err("UOL-UR-004", "the request's address is not 32 bytes")
        if address != move["payer"]:
            raise _err("UOL-UR-004", "the request names %s, and its message is paid by %s"
                       % (uol_crypto.b58encode(address), move["from"]))
    return {"message": m[2], "move": move, "path": _path_of(m.get(3)),
            "id": rid.value if rid is not None else None}


def _show(req: dict) -> dict:
    move = req["move"]
    out = {"from": move["from"], "to": move["to"], "value": move["value"], "blockhash": move["blockhash"],
           "path": req["path"], "type": "sol-transfer"}
    if req["id"] is not None:
        out["request_id"] = str(uuid.UUID(bytes=req["id"]))
    return out


def _signed(req: dict, signature: bytes) -> dict:
    raw = uol_sol.wire_transaction(signature, req["message"])
    return {"raw_tx": base64.b64encode(raw).decode(), "hash": uol_crypto.b58encode(signature), "encoding": "base64"}


def request(chain: str, from_addr: str, tx: dict, urls: list) -> dict:
    """Online, with no key: a sol-sign-request for a SOL transfer."""
    c = uol_crypto.normalize_chain(chain)
    payer = uol_crypto.b58decode(uol_address.validate(c, from_addr, strict=True)["address"])
    to = tx.get("to")
    if not to:
        raise _err("UOL-UR-004", "a Solana transfer needs a recipient")
    recipient = uol_crypto.b58decode(uol_address.validate(c, to, strict=True)["address"])
    lamports = tx.get("amount")
    if isinstance(lamports, bool) or not isinstance(lamports, int) or lamports <= 0:
        raise _err("UOL-UR-004", "\"amount\" is a positive number of lamports (a sweep is signed online)")
    if not urls:
        raise ValueError("a sign request needs the validator it is meant for, to read a recent blockhash")
    cluster = uol_sol.cluster_of(urls)
    if cluster == "mainnet":
        raise _err("UOL-UR-004", "refusing a Solana mainnet transaction: UOL is testnet and devnet only")
    latest = uol_rpc.call_with_fallback(c, urls, "getLatestBlockhash", [{"commitment": "finalized"}])["result"]
    blockhash = uol_crypto.b58decode(latest["value"]["blockhash"])
    if len(blockhash) != 32:
        raise ValueError("the node returned a blockhash that is not 32 bytes")
    message = uol_sol.compile_transfer(payer, recipient, lamports, blockhash)
    rid = bytearray(os.urandom(16))
    rid[6], rid[8] = (rid[6] & 0x0F) | 0x40, (rid[8] & 0x3F) | 0x80   # a version 4 UUID
    xfp = tx.get("xfp")
    if xfp is not None:
        try:
            xfp = int(xfp, 16) if isinstance(xfp, str) else int(xfp)
        except ValueError:
            raise _err("UOL-UR-004", "\"xfp\" is the signer's 4-byte master key fingerprint, in hex") from None
        if not 0 <= xfp < 2 ** 32:
            raise _err("UOL-UR-004", "\"xfp\" is the signer's 4-byte master key fingerprint, in hex")
    body = {1: uol_ur.Tag(TAG_UUID, bytes(rid)), 2: message, 3: _keypath(tx.get("path") or DEFAULT_PATH, xfp),
            4: payer, 5: ORIGIN, 6: SIGN_TRANSACTION}
    text = uol_ur.encode(REQUEST, body)
    out = _show(_decode_request(text))
    import uol_airgap
    out.update({"request": text, "parts": uol_airgap.parts_of(REQUEST, body, tx), "network": cluster,
                "signed_locally": False,
                "last_valid_block_height": latest["value"].get("lastValidBlockHeight")})
    return out


def sign(mnemonic, chain: str, text: str, opts: dict | None = None) -> dict:
    """Offline, with no node: sign the transfer the request asks for, after checking it."""
    c = uol_crypto.normalize_chain(chain)
    if uol_crypto.family_of(c) != "sol":
        raise _err("UOL-UR-004", "a sol-sign-request is signed with a Solana key, not on %s" % c)
    req = _decode_request(text)
    acct = uol_crypto.derive_account(mnemonic, c, req["path"])
    if acct["address"] != req["move"]["from"]:
        raise _err("UOL-UR-005", "the request is paid by %s, and this key at %s is %s"
                   % (req["move"]["from"], req["path"], acct["address"]))
    key = acct.pop("key")
    signature = uol_crypto.ed25519_sign(key, req["message"])
    body = {2: signature}
    if req["id"] is not None:
        body[1] = uol_ur.Tag(TAG_UUID, req["id"])
    out = _show(req)
    out.update(_signed(req, signature))
    out.update({"signature": uol_ur.encode(SIGNATURE, body), "signed_locally": True, "offline": True,
                "signer": uol_signer.name()})
    return out


def attach(request_text: str, signature_text: str) -> dict:
    """Online: the signed transaction, once the signature is checked against the payer."""
    req = _decode_request(request_text)
    _type, m = uol_ur.decode(signature_text, SIGNATURE)
    if not isinstance(m, dict) or not isinstance(m.get(2), bytes) or len(m[2]) != 64:
        raise _err("UOL-UR-005", "a sol-signature carries 64 bytes of signature (key 2)")
    rid = m.get(1)
    if req["id"] is not None:
        if not (isinstance(rid, uol_ur.Tag) and rid.tag == TAG_UUID and rid.value == req["id"]):
            raise _err("UOL-UR-005", "this signature answers another request (its id differs)")
    if not uol_crypto.ed25519_verify(req["move"]["payer"], req["message"], m[2]):
        raise _err("UOL-UR-005", "the signature is not %s's over this message" % req["move"]["from"])
    out = _show(req)
    out.update(_signed(req, m[2]))
    out.update({"signature_checked": True, "signed_elsewhere": True, "signed_locally": True})
    return out
