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


MAX_NAME = 32


def guardians(phrase: str, plan: dict, passphrase: str = "") -> dict:
    """Social recovery: the phrase split among groups of guardians (SLIP-39
    groups). `plan` is {"need": k, "groups": [{"name", "threshold", "count"}]}:
    the phrase comes back from `threshold` members of each of any `need` groups,
    and from nothing less."""
    _signer()
    if not isinstance(plan, dict) or not isinstance(plan.get("groups"), list):
        raise _err("UOL-SHARE-004", "a guardian plan is {\"need\": k, \"groups\": [{\"name\", \"threshold\", "
                                    "\"count\"}, ...]}")
    groups = plan["groups"]
    if not 1 <= len(groups) <= 16:
        raise _err("UOL-SHARE-004", "a plan has 1 to 16 groups")
    need = plan.get("need")
    if isinstance(need, bool) or not isinstance(need, int) or not 1 <= need <= len(groups):
        raise _err("UOL-SHARE-004", "\"need\" is how many groups recover the phrase: 1 to %d" % len(groups))
    names, shape = [], []
    for g in groups:
        if not isinstance(g, dict):
            raise _err("UOL-SHARE-004", "each group is {\"name\", \"threshold\", \"count\"}")
        name, t, n = g.get("name"), g.get("threshold"), g.get("count")
        if not isinstance(name, str) or not 1 <= len(name) <= MAX_NAME or name in names:
            raise _err("UOL-SHARE-004", "each group has its own name, 1 to %d characters" % MAX_NAME)
        if any(isinstance(x, bool) or not isinstance(x, int) for x in (t, n)) or not 1 <= t <= n <= 16:
            raise _err("UOL-SHARE-004", "group %r: a threshold of 1 to its count, and at most 16 members" % name)
        if t == 1 and n > 1:
            raise _err("UOL-SHARE-004", "group %r: a threshold of 1 with several members would give each member the "
                                        "whole group; give it one member, or a threshold of 2 or more" % name)
        names.append(name)
        shape.append([t, n])
    entropy = _entropy(phrase)
    try:
        out = uol_signer.call("slip39_split", secret=entropy.hex(), random=os.urandom(16384).hex(),
                              passphrase=passphrase, group_threshold=need, groups=shape,
                              iteration_exponent=1, extendable=True)
    except ValueError as exc:
        raise _err("UOL-SHARE-004", str(exc).split(": ", 1)[-1]) from None
    made = out["groups"]
    # the smallest recovery is read back before anything is handed out: the
    # threshold of each of the `need` groups that need the fewest members
    order = sorted(range(len(shape)), key=lambda i: shape[i][0])[:need]
    pick = [s for i in order for s in made[i][:shape[i][0]]]
    if combine(pick, passphrase)["phrase"] != " ".join(phrase.split()):
        raise _err("UOL-SHARE-004", "the shares just made do not give the phrase back")
    return {"need": need, "scheme": "slip-0039",
            "groups": [{"name": names[i], "threshold": shape[i][0], "count": shape[i][1], "shares": made[i]}
                       for i in range(len(shape))]}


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
