"""Shamir backup of a BIP-39 phrase in SLIP-39 shares.

`split(phrase, threshold, count)` turns a phrase into `count` SLIP-39 mnemonics,
any `threshold` of which give the phrase back with `combine(shares)`; fewer give
nothing about it. The shares are standard SLIP-39 (checksum, digest, encryption
of the secret with the passphrase), made and read by uol-signer in Rust and
checked against the reference test vectors.

What is split is the phrase's BIP-39 entropy, so the phrase that comes back is
the same phrase, and the same keys. A SLIP-39 wallet (Trezor's, for one) treats
the recovered secret as a BIP-32 seed instead, so it would derive other keys
from these shares: recover them with UOL, or with any tool that turns the
recovered entropy back into a BIP-39 phrase.
"""

from __future__ import annotations

import os

import uol_crypto
import uol_signer


def _err(code: str, message: str) -> ValueError:
    return ValueError("%s: %s" % (code, message))


def _signer():
    if not uol_signer.available():
        raise _err("UOL-SHARE-003", "Shamir shares are made and read by uol-signer, which is not built (cargo build)")


def _entropy(phrase: str) -> bytes:
    words = uol_crypto.wordlist()
    parts = phrase.split()
    if not uol_crypto.validate_mnemonic(phrase):
        raise _err("UOL-SHARE-001", "the phrase to split is not a valid BIP-39 phrase (word, count or checksum)")
    total = "".join(bin(words.index(w))[2:].zfill(11) for w in parts)
    ent_bits = len(parts) * 11 * 32 // 33
    return int(total[:ent_bits], 2).to_bytes(ent_bits // 8, "big")


def split(phrase: str, threshold: int, count: int, passphrase: str = "") -> dict:
    _signer()
    if not (1 <= int(threshold) <= int(count) <= 16):
        raise _err("UOL-SHARE-002", "a threshold of 1 to %d and a count of up to 16 shares" % int(count))
    if int(threshold) == 1 and int(count) > 1:
        raise _err("UOL-SHARE-002", "a threshold of 1 with several shares would make each share the whole secret; "
                                    "keep the phrase itself, or ask for at least 2")
    entropy = _entropy(phrase)
    try:
        out = uol_signer.call("slip39_split", secret=entropy.hex(), random=os.urandom(4096).hex(),
                              passphrase=passphrase, group_threshold=1, groups=[[int(threshold), int(count)]],
                              iteration_exponent=1, extendable=True)
    except ValueError as exc:
        raise _err("UOL-SHARE-002", str(exc).split(": ", 1)[-1]) from None
    shares = out["groups"][0]
    # every share set is read back before it is handed out
    if combine(shares[:int(threshold)], passphrase)["phrase"] != " ".join(phrase.split()):
        raise _err("UOL-SHARE-002", "the shares just made do not give the phrase back")
    return {"shares": shares, "threshold": int(threshold), "count": int(count), "scheme": "slip-0039"}


def combine(shares: list, passphrase: str = "") -> dict:
    _signer()
    if not isinstance(shares, list) or not all(isinstance(s, str) for s in shares):
        raise _err("UOL-SHARE-002", "shares are a list of SLIP-39 mnemonics")
    try:
        out = uol_signer.call("slip39_combine", mnemonics=shares, passphrase=passphrase)
    except ValueError as exc:
        raise _err("UOL-SHARE-002", str(exc).split(": ", 1)[-1]) from None
    entropy = bytes.fromhex(out["secret"])
    try:
        phrase = uol_crypto.entropy_to_mnemonic(entropy)
    except ValueError:
        raise _err("UOL-SHARE-002", "these shares hold a %d-byte secret, which is not a BIP-39 phrase's entropy"
                   % len(entropy)) from None
    return {"phrase": phrase, "words": len(phrase.split())}
