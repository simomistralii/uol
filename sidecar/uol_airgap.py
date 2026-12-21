"""Air-gapped signing for EVM chains, in the QR format hardware wallets read
(ERC-4527: `eth-sign-request` and `eth-signature`, as Uniform Resources).

Three steps, on two machines:

- `request` runs online with no key: it reads the nonce, the fees and the gas
  (by simulation) from the user's node and returns an `eth-sign-request`, the
  text of a QR code;
- `sign` runs offline with no node: it decodes the request, checks that it is a
  plain EIP-1559 transaction for this chain and this key, bounds its fee, signs,
  and returns the `eth-signature` (and the signed transaction itself);
- `attach` runs online again: it joins the signature to the request, recovers
  the signer from the signature and requires the request's own address, and
  returns the signed transaction for `broadcast`.

The PSBT plays this part on Bitcoin (uol_psbt).
"""

from __future__ import annotations

import os
import uuid

import uol_address
import uol_crypto
import uol_signer
import uol_tx
import uol_ur

REQUEST = "eth-sign-request"
SIGNATURE = "eth-signature"
TYPED_TRANSACTION = 4
TAG_UUID = 37
TAG_KEYPATH = 304
DEFAULT_PATH = "m/44'/60'/0'/0/0"
ORIGIN = "uol"


def _err(code: str, msg: str) -> ValueError:
    return ValueError("%s: %s" % (code, msg))


def _keypath(path: str, xfp: int | None) -> uol_ur.Tag:
    flat = []
    for index in uol_crypto.parse_path(path):
        flat += [index & 0x7FFFFFFF, bool(index & 0x80000000)]
    value = {1: flat}
    if xfp is not None:
        value[2] = xfp
    return uol_ur.Tag(TAG_KEYPATH, value)


def _path_of(keypath) -> str:
    if not (isinstance(keypath, uol_ur.Tag) and keypath.tag == TAG_KEYPATH and isinstance(keypath.value, dict)):
        raise _err("UOL-UR-004", "the request's derivation path is not a crypto-keypath")
    flat = keypath.value.get(1)
    if not isinstance(flat, list) or len(flat) % 2 or not flat or len(flat) > 20:
        raise _err("UOL-UR-004", "the request's derivation path has no components")
    parts = ["m"]
    for index, hardened in zip(flat[0::2], flat[1::2]):
        if not isinstance(index, int) or isinstance(index, bool) or not 0 <= index < 0x80000000 \
                or not isinstance(hardened, bool):
            raise _err("UOL-UR-004", "a derivation path component is not an index and a hardened flag")
        parts.append("%d%s" % (index, "'" if hardened else ""))
    return "/".join(parts)


def _int(b: bytes, what: str) -> int:
    if not isinstance(b, bytes) or len(b) > 32 or (b and b[0] == 0):
        raise _err("UOL-UR-004", "the transaction's %s is not a canonical integer" % what)
    return int.from_bytes(b, "big")


def _fields(unsigned: bytes) -> list:
    """The nine fields of an unsigned EIP-1559 transaction, checked."""
    if not unsigned or unsigned[0] != 2:
        raise _err("UOL-UR-004", "UOL signs EIP-1559 (type 2) transactions offline, and this is not one")
    try:
        items = uol_tx.rlp_decode(unsigned[1:])
    except ValueError as exc:
        raise _err("UOL-UR-004", "the transaction does not decode (%s)" % exc) from None
    if not isinstance(items, list) or len(items) != 9 or any(isinstance(x, list) for x in items[:8]):
        raise _err("UOL-UR-004", "an unsigned EIP-1559 transaction has nine fields")
    chain_id, nonce, tip, max_fee, gas = (_int(items[i], n) for i, n in
                                          enumerate(("chain id", "nonce", "tip", "max fee", "gas")))
    to = items[5]
    if len(to) != 20:
        raise _err("UOL-UR-004", "the transaction creates a contract or names no 20-byte recipient; UOL signs "
                                 "transfers and calls offline")
    value, data, access = _int(items[6], "value"), items[7], items[8]
    if access != []:
        raise _err("UOL-UR-004", "the transaction carries an access list, which UOL does not sign offline")
    if tip > max_fee:
        raise _err("UOL-UR-004", "the tip is above the max fee")
    return [chain_id, nonce, tip, max_fee, gas, to, value, data, []]


def _decode_request(text: str) -> dict:
    _type, m = uol_ur.decode(text, REQUEST)
    if not isinstance(m, dict) or not isinstance(m.get(2), bytes):
        raise _err("UOL-UR-004", "an eth-sign-request carries the data to sign (key 2)")
    if m.get(3) != TYPED_TRANSACTION:
        raise _err("UOL-UR-004", "this request asks to sign data type %r; UOL signs EIP-1559 transactions (4) "
                                 "offline, not messages or typed data" % (m.get(3),))
    rid = m.get(1)
    if rid is not None and not (isinstance(rid, uol_ur.Tag) and rid.tag == TAG_UUID and isinstance(rid.value, bytes)
                                and len(rid.value) == 16):
        raise _err("UOL-UR-004", "the request id is not a UUID")
    address = m.get(6)
    if address is not None and not (isinstance(address, bytes) and len(address) == 20):
        raise _err("UOL-UR-004", "the request's address is not 20 bytes")
    fields = _fields(m[2])
    if m.get(4) is not None and m.get(4) != fields[0]:
        raise _err("UOL-UR-004", "the request says chain id %r and its transaction says %d" % (m.get(4), fields[0]))
    if fields[0] in uol_tx.MAINNET_CHAIN_IDS:
        raise _err("UOL-UR-004", "the transaction is for mainnet (chain id %d): UOL is testnet and regtest only"
                   % fields[0])
    return {"unsigned": m[2], "fields": fields, "path": _path_of(m.get(5)),
            "id": rid.value if rid is not None else None,
            "address": uol_crypto.eip55(address.hex()) if address is not None else None}


def _show(req: dict) -> dict:
    out = uol_tx.describe_eip1559(req["fields"], req["address"])
    out["data"] = "0x" + req["fields"][7].hex()
    out["path"] = req["path"]
    if req["id"] is not None:
        out["request_id"] = str(uuid.UUID(bytes=req["id"]))
    return out


def _is_sol(text) -> bool:
    # one UR, or the parts of an animated QR code: their type is in each part
    if isinstance(text, (list, tuple)):
        return bool(text) and all(_is_sol(t) for t in text)
    return isinstance(text, str) and text.strip().lower().startswith("ur:sol-sign-request/")


def parts_of(ur_type: str, body, tx: dict) -> list:
    """The request as an animated QR code: a list of parts, or one UR alone
    when it fits in one fragment (`max_fragment` bytes, 200 by default)."""
    size = tx.get("max_fragment")
    if size is not None and (isinstance(size, bool) or not isinstance(size, int) or not 10 <= size <= 2000):
        raise _err("UOL-UR-004", "\"max_fragment\" is a number of bytes from 10 to 2000")
    return uol_ur.encode_parts(ur_type, body, size)


def request(chain: str, from_addr: str, tx: dict, urls: list) -> dict:
    """Online, with no key: an eth-sign-request for an EIP-1559 transaction
    (a sol-sign-request on Solana, uol_airgap_sol)."""
    if uol_crypto.family_of(uol_crypto.normalize_chain(chain)) == "sol":
        import uol_airgap_sol
        return uol_airgap_sol.request(chain, from_addr, tx, urls)
    c = uol_tx._evm_chain(chain)
    sender = uol_address.validate(c, from_addr, strict=True)["address"]
    to = uol_tx.check_destination(c, tx)
    if not to:
        raise _err("UOL-UR-004", "a contract creation is not signed offline; name the recipient")
    prep = uol_tx.prepare_eip1559(c, sender, tx, urls, to)
    fields = prep["fields"]
    unsigned = b"\x02" + uol_tx.rlp_encode(fields)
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
    path = tx.get("path") or DEFAULT_PATH
    body = {1: uol_ur.Tag(TAG_UUID, bytes(rid)), 2: unsigned, 3: TYPED_TRANSACTION, 4: fields[0],
            5: _keypath(path, xfp), 6: bytes.fromhex(sender[2:]), 7: ORIGIN}
    text = uol_ur.encode(REQUEST, body)
    out = _show(_decode_request(text))
    out.update(prep["extra"])
    out.update({"request": text, "parts": parts_of(REQUEST, body, tx), "unsigned": "0x" + unsigned.hex(),
                "signed_locally": False})
    return out


def sign(mnemonic: str, chain: str, text: str, opts: dict | None = None) -> dict:
    """Offline, with no node: sign what the request asks, after checking it."""
    if _is_sol(text) or uol_crypto.family_of(uol_crypto.normalize_chain(chain)) == "sol":
        import uol_airgap_sol
        return uol_airgap_sol.sign(mnemonic, chain, text, opts)
    opts = opts or {}
    c = uol_tx._evm_chain(chain)
    req = _decode_request(text)
    acct = uol_crypto.derive_account(mnemonic, c, req["path"])
    if req["address"] is not None and req["address"].lower() != acct["address"].lower():
        raise _err("UOL-UR-005", "the request is for %s, and this key at %s is %s"
                   % (req["address"], req["path"], acct["address"]))
    fields = req["fields"]
    ceiling = uol_tx._hexint(opts.get("max_fee_total", uol_tx.MAX_FEE_TOTAL_WEI))
    if fields[4] * fields[3] > ceiling:
        raise ValueError("UOL-FEE-004: this transaction may cost up to %d wei in fees (gas %d x max fee %d), above "
                         "the ceiling of %d wei; if that is intended, say \"max_fee_total\""
                         % (fields[4] * fields[3], fields[4], fields[3], ceiling))
    key = acct.pop("key")
    r, s, recid = uol_crypto.ecdsa_sign_recoverable(key, uol_crypto.keccak256(req["unsigned"]))
    sig = r.to_bytes(32, "big") + s.to_bytes(32, "big") + bytes([recid])
    body = {2: sig, 3: ORIGIN}
    if req["id"] is not None:
        body[1] = uol_ur.Tag(TAG_UUID, req["id"])
    out = _show(dict(req, address=acct["address"]))
    out.update(uol_tx.signed_eip1559(fields, recid, r, s))
    out.update({"signature": uol_ur.encode(SIGNATURE, body), "signed_locally": True, "offline": True,
                "signer": uol_signer.name()})
    return out


def attach(request_text: str, signature_text: str) -> dict:
    """Online: the signed transaction, once the signature is checked against the request."""
    if _is_sol(request_text):
        import uol_airgap_sol
        return uol_airgap_sol.attach(request_text, signature_text)
    req = _decode_request(request_text)
    _type, m = uol_ur.decode(signature_text, SIGNATURE)
    if not isinstance(m, dict) or not isinstance(m.get(2), bytes) or len(m[2]) != 65:
        raise _err("UOL-UR-005", "an eth-signature carries 65 bytes of signature (key 2)")
    rid = m.get(1)
    if req["id"] is not None:
        if not (isinstance(rid, uol_ur.Tag) and rid.tag == TAG_UUID and rid.value == req["id"]):
            raise _err("UOL-UR-005", "this signature answers another request (its id differs)")
    if req["address"] is None:
        raise _err("UOL-UR-005", "the request names no address, so the signature cannot be checked against one")
    sig = m[2]
    r, s, v = int.from_bytes(sig[:32], "big"), int.from_bytes(sig[32:64], "big"), sig[64]
    recid = {0: 0, 1: 1, 27: 0, 28: 1}.get(v)
    if recid is None or s > uol_crypto.N_SECP // 2:
        raise _err("UOL-UR-005", "the signature is not a low-s EIP-1559 signature (v is %d)" % v)
    import uol_rotate
    q = uol_rotate._recover(uol_crypto.keccak256(req["unsigned"]), r, s, recid)
    signer = uol_crypto.eip55(uol_crypto.keccak256(q[0].to_bytes(32, "big") + q[1].to_bytes(32, "big"))[-20:].hex()) \
        if q is not None else None
    if signer is None or signer.lower() != req["address"].lower():
        raise _err("UOL-UR-005", "the signature was made by %s, not by %s, the request's address"
                   % (signer or "no key", req["address"]))
    out = _show(req)
    out.update(uol_tx.signed_eip1559(req["fields"], recid, r, s))
    out.update({"signature_checked": True, "signed_elsewhere": True, "signed_locally": True})
    return out
