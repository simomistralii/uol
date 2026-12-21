"""Signing a message: never a transaction in disguise.

`sign(phrase, chain, "<hex>")` used to sign the bytes as they were on EVM and
Bitcoin: a 32-byte payload was signed as a digest, anything else as its
SHA-256. A 32-byte digest is exactly what a transaction's signature covers, so
a program handed a transaction's hash as "a message" signed the transaction,
with no way to see it (the blind signing `eth_sign` was retired for). And no
wallet could check such a signature: no chain signs messages that way.

A message is now signed the way each chain's wallets sign and check one, with
a prefix that no transaction starts with:

- EVM chains: EIP-191 `personal_sign`, keccak256 of "\\x19Ethereum Signed
  Message:\\n" + the length + the bytes, a 65-byte r || s || v signature that
  `ecrecover`, `ethers.verifyMessage` and every EVM wallet check;
- Bitcoin, Litecoin, Dogecoin: BIP-137, double SHA-256 of the chain's magic +
  the length + the bytes, base64 with the header byte of the address's kind
  (P2PKH, P2SH-P2WPKH, P2WPKH), which `verifymessage` checks, and for a
  P2WPKH address the same proof in BIP-322's simple form too; a Taproot
  address has no BIP-137 form and is signed with BIP-322's simple variant;
- Solana: the off-chain message format v0 of the Solana SDK, "\\xffsolana
  offchain" + version 0 + format + length + the text, which no transaction
  message can start with; the bytes must be text (UTF-8), as the format asks.

The signing itself stays where the key is (uol-signer); this module only builds
what is signed, and checks a signature from public data (`verify`).
"""

from __future__ import annotations

import base64

import uol_address
import uol_bip322
import uol_crypto
import uol_rotate

MAX_MESSAGE = 65515  # the Solana SDK's v0 bound; the same for every chain here
SOL_DOMAIN = b"\xffsolana offchain"
SOL_LEDGER_MAX = 1212


def _err(code: str, msg: str) -> ValueError:
    return ValueError("%s: %s" % (code, msg))


def payload(payload_hex: str) -> bytes:
    if not isinstance(payload_hex, str):
        raise _err("UOL-MSG-001", "a message to sign is given as hex")
    text = payload_hex[2:] if payload_hex.lower().startswith("0x") else payload_hex
    try:
        data = bytes.fromhex(text)
    except ValueError:
        raise _err("UOL-MSG-001", "a message to sign is given as hex (an even number of 0-9a-f)") from None
    if not data:
        raise _err("UOL-MSG-001", "an empty message has nothing to sign")
    if len(data) > MAX_MESSAGE:
        raise _err("UOL-MSG-001", "a message of at most %d bytes" % MAX_MESSAGE)
    return data


def solana_offchain(message: bytes) -> bytes:
    """The Solana SDK's OffchainMessage v0, serialized: what the key signs."""
    try:
        message.decode("utf-8")
    except UnicodeDecodeError:
        raise _err("UOL-MSG-002", "a Solana message is text (UTF-8): the off-chain format signs nothing else, so "
                                  "that no transaction can pass for one") from None
    if len(message) <= SOL_LEDGER_MAX:
        fmt = 0 if all(0x20 <= b <= 0x7E for b in message) else 1
    else:
        fmt = 2
    return SOL_DOMAIN + b"\x00" + bytes([fmt]) + len(message).to_bytes(2, "little") + message


def sign(mnemonic, chain: str, payload_hex: str, path: str | None = None) -> dict:
    msg = payload(payload_hex)
    c = uol_crypto.normalize_chain(chain)
    family = uol_crypto.family_of(c)
    acct = uol_crypto.derive_account(mnemonic, c, path)
    out = {"address": acct["address"], "path": acct["path"], "signer": uol_signer_name(), "message_hex": msg.hex(),
           "blind": False}
    try:
        if family == "sol":
            framed = solana_offchain(msg)
            sig = uol_crypto.ed25519_sign(acct["key"], framed)
            out.update({"scheme": "solana-offchain-v0", "signature": sig.hex(),
                        "signed_bytes": framed.hex()})
            return out
        if family in uol_rotate.MAGIC and acct.get("type") == "p2tr":
            if family != "btc":
                raise _err("UOL-MSG-003", "a Taproot address on %s has no message signature here" % c)
            # BIP-137 has no Taproot form: BIP-322's simple variant proves it
            script = uol_address.output_script(c, acct["address"])
            out.update({"scheme": "bip322-simple", "signature": uol_bip322.sign_p2tr(acct["key"], script, msg)})
            return out
        if family not in uol_rotate.MAGIC and family not in uol_rotate.EVM:
            raise _err("UOL-MSG-003", "message signing is not built for %s" % c)
        signed = uol_rotate._sign(acct, c, msg)
        if family == "btc" and acct.get("public_key") and uol_rotate._btc_kind(c, acct["address"]) == "p2wpkh":
            # the same proof in BIP-322's form, for verifiers that read only that
            out["bip322"] = uol_bip322.sign_p2wpkh(acct["key"], bytes.fromhex(acct["public_key"]), msg)
    finally:
        acct.pop("key", None)
    out.update(signed)
    out["scheme"] = {"eip191": "eip191-personal-sign"}.get(signed["scheme"], signed["scheme"])
    if family in uol_rotate.EVM:
        out["message_hash"] = "0x" + uol_rotate._eip191_digest(msg).hex()
    return out


def verify(chain: str, address: str, payload_hex: str, signature: str, scheme: str) -> bool:
    """Whether `signature` is `address`'s over the message, from public data."""
    msg = payload(payload_hex)
    c = uol_crypto.normalize_chain(chain)
    if scheme == "solana-offchain-v0":
        try:
            sig = bytes.fromhex(signature)
            return len(sig) == 64 and uol_crypto.ed25519_verify(uol_crypto.b58decode(address), solana_offchain(msg),
                                                                sig)
        except ValueError:
            return False
    if scheme == "bip322-simple":
        try:
            return uol_bip322.verify(uol_address.output_script(c, address), msg, signature)
        except ValueError:
            return False
    return uol_rotate._check(c, address, {"eip191-personal-sign": "eip191"}.get(scheme, scheme), signature, msg)


def uol_signer_name() -> str:
    import uol_signer
    return uol_signer.name()
