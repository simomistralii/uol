"""Address validation: the one check every destination and every read passes.

A wrong address is the one mistake a chain never forgives, so nothing here is
lenient. Every address is decoded in full, its checksum is verified, and its
network is compared with the chain it is used on:

* Bitcoin family (btc, ltc, doge): Bech32 for witness version 0 and Bech32m for
  version 1 (BIP-173, BIP-350), with the human-readable part of the chain's own
  network; Base58Check (P2PKH and P2SH) with the version byte of that network.
  Witness versions 2 to 16 are valid encodings but nothing spends them today,
  so they are refused rather than paid.
* EVM family: `0x` and 40 hex digits. A mixed-case address must match its
  EIP-55 checksum. An address in one case carries no checksum: it is accepted
  for a read and refused as the destination of a signature, where a typo
  would be a loss.
* Solana: Base58 that decodes to exactly 32 bytes.

The same rules run statically in the compiler (crates/uol-core/src/address.rs)
for addresses written as literals; this module is the runtime authority for
every address, literal or computed, before anything is signed or read.
"""

from __future__ import annotations

import hashlib

import uol_crypto

BECH32_CONST = 1
BECH32M_CONST = 0x2BC830A3
CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"

#: family -> network -> (bech32 hrp or None, p2pkh versions, p2sh versions)
BITCOIN_PARAMS = {
    "btc": {
        "mainnet": ("bc", (0x00,), (0x05,)),
        "testnet": ("tb", (0x6F,), (0xC4,)),
        "regtest": ("bcrt", (0x6F,), (0xC4,)),
    },
    "ltc": {
        "mainnet": ("ltc", (0x30,), (0x32, 0x05)),
        "testnet": ("tltc", (0x6F,), (0x3A, 0xC4)),
        "regtest": ("rltc", (0x6F,), (0x3A, 0xC4)),
    },
    "doge": {
        "mainnet": (None, (0x1E,), (0x16,)),
        "testnet": (None, (0x71,), (0xC4,)),
        "regtest": (None, (0x6F,), (0xC4,)),
    },
}
EVM_FAMILIES = ("eth", "bnb", "polygon", "arbitrum", "optimism", "base", "avalanche")


class AddressError(ValueError):
    """A refused address. The message starts with its UOL-ADDR code."""


def _err(code: str, message: str) -> AddressError:
    return AddressError("%s: %s" % (code, message))


def split_chain(chain: str) -> tuple[str, str | None]:
    """`btc-regtest` -> ("btc", "regtest"); a bare family has no network."""
    c = chain.strip().lower()
    c = uol_crypto.CHAIN_ALIASES.get(c, c)
    family, _, network = c.partition("-")
    return family, (network or None)


# --------------------------------------------------------------------------
# Bech32 / Bech32m, strict (BIP-173 and BIP-350)
# --------------------------------------------------------------------------

def _polymod(values) -> int:
    gen = (0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3)
    chk = 1
    for v in values:
        top = chk >> 25
        chk = ((chk & 0x1FFFFFF) << 5) ^ v
        for i in range(5):
            if (top >> i) & 1:
                chk ^= gen[i]
    return chk


def _hrp_expand(hrp: str) -> list:
    return [ord(x) >> 5 for x in hrp] + [0] + [ord(x) & 31 for x in hrp]


def _convertbits_strict(data, frombits: int, tobits: int):
    acc = bits = 0
    out = []
    maxv = (1 << tobits) - 1
    for value in data:
        acc = (acc << frombits) | value
        bits += frombits
        while bits >= tobits:
            bits -= tobits
            out.append((acc >> bits) & maxv)
    if bits >= frombits or ((acc << (tobits - bits)) & maxv):
        return None
    return out


def bech32_decode(text: str):
    """Return (hrp, data, const) for a well-formed Bech32 or Bech32m string, or None."""
    if any(ord(c) < 33 or ord(c) > 126 for c in text):
        return None
    if text.lower() != text and text.upper() != text:
        return None
    text = text.lower()
    pos = text.rfind("1")
    if pos < 1 or pos + 7 > len(text) or len(text) > 90:
        return None
    if any(c not in CHARSET for c in text[pos + 1:]):
        return None
    hrp = text[:pos]
    data = [CHARSET.index(c) for c in text[pos + 1:]]
    const = _polymod(_hrp_expand(hrp) + data)
    if const not in (BECH32_CONST, BECH32M_CONST):
        return None
    return hrp, data[:-6], const


def decode_segwit(hrp_expected: str, text: str):
    """Decode a segwit address for `hrp_expected`. Returns (version, program) or raises."""
    decoded = bech32_decode(text)
    if decoded is None:
        raise _err("UOL-ADDR-001", "%r is not a valid Bech32 or Bech32m string (bad checksum, case or character)" % text)
    hrp, data, const = decoded
    if hrp != hrp_expected:
        raise _err("UOL-ADDR-002", "%r is an address for the %r network prefix, not %r" % (text, hrp, hrp_expected))
    if not data:
        raise _err("UOL-ADDR-001", "%r carries no witness program" % text)
    version = data[0]
    program = _convertbits_strict(data[1:], 5, 8)
    if version > 16 or program is None or not 2 <= len(program) <= 40:
        raise _err("UOL-ADDR-001", "%r does not decode to a witness program" % text)
    if version == 0 and const != BECH32_CONST:
        raise _err("UOL-ADDR-001", "%r is witness version 0 and must use Bech32, not Bech32m" % text)
    if version != 0 and const != BECH32M_CONST:
        raise _err("UOL-ADDR-001", "%r is witness version %d and must use Bech32m (BIP-350)" % (text, version))
    if version == 0 and len(program) not in (20, 32):
        raise _err("UOL-ADDR-001", "%r: a version 0 program is 20 or 32 bytes, got %d" % (text, len(program)))
    if version == 1 and len(program) != 32:
        raise _err("UOL-ADDR-005", "%r: a version 1 program other than 32 bytes is not Taproot" % text)
    if version > 1:
        raise _err("UOL-ADDR-005",
                   "%r is witness version %d: a valid encoding, but nothing spends it today, so UOL "
                   "will not pay it" % (text, version))
    return version, bytes(program)


# --------------------------------------------------------------------------
# Base58
# --------------------------------------------------------------------------

def b58decode(text: str) -> bytes:
    if not text or any(c not in B58 for c in text):
        raise _err("UOL-ADDR-001", "%r contains a character outside the Base58 alphabet" % text)
    n = 0
    for c in text:
        n = n * 58 + B58.index(c)
    body = n.to_bytes((n.bit_length() + 7) // 8, "big") if n else b""
    pad = len(text) - len(text.lstrip("1"))
    return b"\x00" * pad + body


def _dsha(data: bytes) -> bytes:
    return hashlib.sha256(hashlib.sha256(data).digest()).digest()


def b58check_decode(text: str) -> bytes:
    raw = b58decode(text)
    if len(raw) < 5 or _dsha(raw[:-4])[:4] != raw[-4:]:
        raise _err("UOL-ADDR-001", "%r fails its Base58Check checksum" % text)
    return raw[:-4]


# --------------------------------------------------------------------------
# per family
# --------------------------------------------------------------------------

def _script_for(kind: str, program: bytes, version: int = 0) -> bytes:
    if kind == "p2pkh":
        return b"\x76\xa9\x14" + program + b"\x88\xac"
    if kind == "p2sh":
        return b"\xa9\x14" + program + b"\x87"
    op = 0 if version == 0 else 0x50 + version
    return bytes([op, len(program)]) + program


def _bitcoin(family: str, network: str | None, text: str) -> dict:
    params = BITCOIN_PARAMS[family]
    networks = [network] if network else list(params)
    if network and network not in params:
        raise _err("UOL-ADDR-002", "%s has no network %r" % (family, network))
    # Which network does the address itself claim?
    claimed = None
    low = text.lower()
    for net, (hrp, _p2pkh, _p2sh) in params.items():
        if hrp and low.startswith(hrp + "1") and (claimed is None or len(hrp) > len(params[claimed][0] or "")):
            claimed = net
    if claimed is not None:
        if claimed not in networks:
            raise _err("UOL-ADDR-002", "%r is a %s-%s address, used on %s-%s" % (text, family, claimed, family, network))
        version, program = decode_segwit(params[claimed][0], text)
        kind = {(0, 20): "p2wpkh", (0, 32): "p2wsh", (1, 32): "p2tr"}[(version, len(program))]
        return {"family": family, "network": claimed, "kind": kind,
                "script": _script_for(kind, program, version).hex()}
    if "1" in low and bech32_decode(text) is not None:
        hrp = bech32_decode(text)[0]
        raise _err("UOL-ADDR-002", "%r uses the prefix %r, which is not a %s network" % (text, hrp, family))
    payload = b58check_decode(text)
    if len(payload) != 21:
        raise _err("UOL-ADDR-001", "%r decodes to %d bytes; an address is a version byte and 20 bytes" % (text, len(payload)))
    version, body = payload[0], payload[1:]
    for net in networks:
        _hrp, p2pkh, p2sh = params[net]
        if version in p2pkh:
            return {"family": family, "network": net, "kind": "p2pkh", "script": _script_for("p2pkh", body).hex()}
        if version in p2sh:
            return {"family": family, "network": net, "kind": "p2sh", "script": _script_for("p2sh", body).hex()}
    owners = [n for n, (_h, a, b) in params.items() if version in a + b]
    if owners:
        raise _err("UOL-ADDR-002", "%r is a %s-%s address, used on %s-%s" % (text, family, owners[0], family, network))
    raise _err("UOL-ADDR-001", "%r has version byte 0x%02x, which no %s network uses" % (text, version, family))


def _evm(text: str, strict: bool) -> dict:
    if not (isinstance(text, str) and len(text) == 42 and text[:2] in ("0x", "0X")):
        raise _err("UOL-ADDR-001", "%r is not 0x followed by 40 hex digits" % (text,))
    body = text[2:]
    if any(c not in "0123456789abcdefABCDEF" for c in body):
        raise _err("UOL-ADDR-001", "%r contains a character that is not hex" % text)
    checksummed = uol_crypto.eip55(body)
    # an address whose EIP-55 form has no letter to raise (all digits, or every
    # letter's hash nibble below 8) is its own checksum: one case is all it has
    if checksummed[2:] == body:
        return {"family": "evm", "kind": "account", "checksum": True, "address": checksummed}
    if body.lower() == body or body.upper() == body:
        if strict:
            raise _err("UOL-ADDR-003",
                       "%r carries no EIP-55 checksum, and a destination must; write %s" % (text, checksummed))
        return {"family": "evm", "kind": "account", "checksum": False, "address": checksummed}
    if "0x" + body != checksummed:
        raise _err("UOL-ADDR-004", "%r fails its EIP-55 checksum (one character is wrong somewhere)" % text)
    return {"family": "evm", "kind": "account", "checksum": True, "address": checksummed}


def _solana(text: str) -> dict:
    raw = b58decode(text)
    if len(raw) != 32:
        raise _err("UOL-ADDR-001", "%r decodes to %d bytes; a Solana address is 32" % (text, len(raw)))
    return {"family": "sol", "kind": "account", "address": text}


def validate(chain: str, address: str, strict: bool = False) -> dict:
    """Validate `address` for `chain`, or raise AddressError.

    `strict` is for destinations of a signature: an EVM address without its
    EIP-55 checksum is refused there and accepted for a read.
    """
    if not isinstance(address, str) or not address:
        raise _err("UOL-ADDR-001", "an address must be a non-empty string, got %r" % (address,))
    family, network = split_chain(chain)
    if family in BITCOIN_PARAMS:
        return _bitcoin(family, network, address)
    if family in EVM_FAMILIES:
        return _evm(address, strict)
    if family == "sol":
        return _solana(address)
    raise _err("UOL-ADDR-001", "no address rules for chain %r" % chain)


def output_script(chain: str, address: str) -> bytes:
    """The scriptPubKey that pays `address` on a Bitcoin-family `chain`."""
    return bytes.fromhex(validate(chain, address, strict=True)["script"])
