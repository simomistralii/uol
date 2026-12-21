#!/usr/bin/env python3
"""Mutation fuzz of every parser that reads bytes a node, a file or a person hands UOL.

Each parser is fed valid samples and seeded mutations of them (bit flips,
truncations, insertions, duplicated and deleted spans, random bytes). The rule is
the one every refusal follows: an input is either read, or refused with a
ValueError. Any other exception (IndexError, KeyError, TypeError, OverflowError,
RecursionError, ...) is a crash, and a crash is a finding.

    python3 fuzz/parsers.py --cases 300            # what every push runs, per parser
    python3 fuzz/parsers.py --cases 20000 --seed 7 # what the schedule runs

A finding prints the parser, the seed and the input in hex, so it reproduces.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import os
import random
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "sidecar"))

import uol_abi  # noqa: E402
import uol_address  # noqa: E402
import uol_btc  # noqa: E402
import uol_bytecode  # noqa: E402
import uol_crypto  # noqa: E402
import uol_frost  # noqa: E402
import uol_frost_dkg  # noqa: E402
import uol_frost_psbt  # noqa: E402
import uol_mpt  # noqa: E402
import uol_psbt  # noqa: E402
import uol_spv  # noqa: E402


# ------------------------------------------------------------------ samples

def _psbt_sample() -> bytes:
    script = uol_btc.p2wpkh_script(b"\x02" + b"\x11" * 32)
    tx = {"version": 2, "inputs": [{"txid_le": b"\x22" * 32, "vout": 1, "script_sig": b"", "sequence": 0xFFFFFFFD}],
          "outputs": [{"value": 5000, "script": script}, {"value": 7000, "script": b"\x6a\x01\x00"}], "locktime": 0}
    psbt = {"global": [(b"\x00", uol_psbt.serialize_tx(tx))], "tx": tx,
            "inputs": [[(b"\x01", uol_psbt._txout(13000, script)), (b"\x03", (1).to_bytes(4, "little"))]],
            "outputs": [[], []]}
    return base64.b64decode(uol_psbt.encode(psbt))


def _merkle_sample() -> bytes:
    dsha = uol_spv.dsha
    leaves = [dsha(b"t%d" % i) for i in range(5)]
    level = list(leaves)
    while len(level) > 1:
        if len(level) % 2:
            level.append(level[-1])
        level = [dsha(level[i] + level[i + 1]) for i in range(0, len(level), 2)]
    header = (4).to_bytes(4, "little") + b"\x00" * 32 + level[0] + b"\x00" * 4 + (0x207FFFFF).to_bytes(4, "little") + b"\x00" * 4
    # every leaf as a hash, no leaf matched: the simplest valid tree
    return header + (5).to_bytes(4, "little") + bytes([1]) + level[0] + bytes([1, 0])


#: one type of every kind, nested: what an answer to eth_call is decoded as
ABI_TYPES = [uol_abi.parse_type(t) for t in
             ("uint8", "int64", "address", "bool", "bytes4", "bytes", "string", "uint256[]",
              "(string name, uint16[2] pair, bytes[] blobs)", "string[][]")]


def _abi_sample() -> bytes:
    return uol_abi.encode(ABI_TYPES, [
        "200", "-5", "0x70997970C51812dc3A010C7d01b50e0d17dc79C8", True, "0xdeadbeef", "0x0102", "héllo",
        ["1", "2", "3"], {"name": "n", "pair": ["7", "8"], "blobs": ["0x", "0xff"]}, [["a", "b"], [], ["c"]],
    ], strict_address=False)


def _frost_samples() -> tuple:
    """A share file and a PSBT holding FROST commitments and a share, made from
    fixed numbers so that every run of the fuzz starts from the same bytes."""
    import json
    made = uol_frost.split(0x1234567 * 7919, 2, 3, coefficients=[0xABCDEF * 104729])
    public = uol_frost._public("btc-regtest", 2, 3, made["commitment"])
    share = dict(public, format=uol_frost.SHARE_FORMAT, identifier=2,
                 signing_share=uol_frost.ser_scalar(made["shares"][2]).hex())
    script = b"\x51\x20" + bytes.fromhex(public["output_key"])
    tx = {"version": 2, "inputs": [{"txid_le": b"\x07" * 32, "vout": 0, "script_sig": b"", "sequence": 0xFFFFFFFD}],
          "outputs": [{"value": 50_000, "script": script}], "locktime": 0}
    psbt = {"global": [(b"\x00", uol_psbt.serialize_tx(tx))], "tx": tx,
            "inputs": [[(bytes([uol_psbt.IN_WITNESS_UTXO]), uol_psbt._txout(60_000, script))]], "outputs": [[]]}
    uol_frost_psbt.add_group(psbt, public["group_key"], script)
    suite = uol_frost.Suite(uol_frost.TAPROOT)
    for i in (1, 2):
        _n, (d, e) = uol_frost.commit(suite, made["shares"][i], bytes([i]) * 32, bytes([i + 8]) * 32)
        uol_psbt._set(psbt["inputs"][0], uol_frost_psbt.IN_PROPRIETARY, uol_frost.ser_element(d)
                      + uol_frost.ser_element(e), keydata=uol_frost_psbt._key(uol_frost_psbt.SUB_COMMITMENT, i))
    uol_psbt._set(psbt["inputs"][0], uol_frost_psbt.IN_PROPRIETARY, uol_frost.ser_scalar(12345),
                  keydata=uol_frost_psbt._key(uol_frost_psbt.SUB_SHARE, 1))
    return json.dumps(share, sort_keys=True).encode(), base64.b64decode(uol_psbt.encode(psbt))


FROST_SHARE, FROST_PSBT = _frost_samples()


def _dkg_round1_sample() -> bytes:
    import json
    a0, a1 = 0x5150 * 7907, 0x4242 * 6151
    data = {"format": uol_frost_dkg.ROUND1_FORMAT, "chain": "btc-regtest", "threshold": 2, "count": 3,
            "identifier": 2, "commitment": [uol_frost.ser_element(uol_frost._mul(c)).hex() for c in (a0, a1)],
            "encryption_key": uol_frost.ser_element(uol_frost._mul(99991)).hex(),
            "proof": uol_frost_dkg.proof_of_knowledge(2, a0, rand=lambda n: bytes([7]) * n).hex()}
    return json.dumps(data, sort_keys=True).encode()


DKG_ROUND1 = _dkg_round1_sample()


def _rlp_sample() -> bytes:
    return uol_mpt.rlp_encode([b"\x01", [b"cat", b"dog" * 30], b"", [[b"\x80"], b"x" * 70]])


TRIE_KEY = b"\x01" * 20


def _trie_sample() -> bytes:
    # a trie with one account: one leaf node holding the whole hashed key
    path = b"\x20" + uol_mpt.keccak(TRIE_KEY)  # hex prefix: leaf, even length
    return uol_mpt.rlp_encode([path, uol_mpt.rlp_encode([b"\x01", b"\x05", b"\x56" * 32, b"\xc5" * 32])])


SAMPLES = {
    "psbt": [_psbt_sample()],
    "psbt-b64": [base64.b64encode(_psbt_sample())],
    "tx": [uol_psbt.serialize_tx({"version": 2, "inputs": [{"txid_le": b"\x01" * 32, "vout": 0, "script_sig": b"\x51",
                                                         "sequence": 1}],
                                  "outputs": [{"value": 1, "script": b"\x51"}], "locktime": 0})],
    "merkle": [_merkle_sample()],
    "rlp": [_rlp_sample()],
    "trie": [_trie_sample()],
    "bytecode": [bytes.fromhex("6080604052" + "63f2fde38b14" + "7f" + "36" * 32 + "f4ff00")],
    "address": [b"bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu", b"0x70997970C51812dc3A010C7d01b50e0d17dc79C8",
                b"bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr",
                b"9WzDXwBbmkg8ZTbNMqUxvQRAyrZzDsGYdLVL9zYtAWWM", b"1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN2"],
    "abi": [_abi_sample()],
    "abi-signature": [b"balanceOf(address owner) view returns (uint256)", b"erc20:balanceOf",
                      b"erc721:safeTransferFrom(address,address,uint256)",
                      b"event Transfer(address indexed from, address indexed to, uint256 value)",
                      b"f((uint8,bytes32)[2][] calldata xs, tuple(string s) t) returns (bool[3] ok)"],
    "frost-share": [FROST_SHARE],
    "frost-psbt": [FROST_PSBT],
    "frost-dkg-round1": [DKG_ROUND1],
    "mnemonic": [b"abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
                 b"test test test test test test test test test test test junk"],
}


# ------------------------------------------------------------------ targets

def _psbt(data: bytes):
    uol_psbt.decode(base64.b64encode(data).decode())


def _psbt_text(data: bytes):
    uol_psbt.decode(data.decode("latin-1"))


def _tx(data: bytes):
    uol_psbt.parse_tx(data)


def _merkle(data: bytes):
    mb = uol_spv.parse_merkle_block(data)
    uol_spv.merkle_matches(mb)


def _rlp(data: bytes):
    item = uol_mpt.rlp_decode(data)
    if uol_mpt.rlp_encode(item) != data:  # canonical: one item, one encoding
        raise AssertionError("RLP read a non-canonical encoding")


def _trie(data: bytes):
    uol_mpt.verify_path(uol_mpt.keccak(data), TRIE_KEY, [data])


def _bytecode(data: bytes):
    uol_bytecode.analyse(data)


def _address(data: bytes):
    text = data.decode("utf-8", errors="replace")
    read = 0
    for chain in ("btc-mainnet", "btc-regtest", "eth-mainnet", "sol-mainnet", "ltc-testnet", "doge-mainnet"):
        try:  # an address is refused on every chain but its own: that is a refusal, not a crash
            uol_address.validate(chain, text, strict=True)
            read += 1
        except ValueError:
            pass
    if not read:
        raise ValueError("no chain reads %r" % text)


def _abi_roundtrip(types: list, data: bytes):
    values = uol_abi.decode(types, data)
    # what was read is re-encoded and read again: the same values, or a bug
    again = uol_abi.decode(types, uol_abi.encode(types, values, strict_address=False))
    if again != values:
        raise AssertionError("ABI values change through encode and decode: %r != %r" % (values, again))


def _abi(data: bytes):
    _abi_roundtrip(ABI_TYPES, data)


def _abi_signature(data: bytes):
    text = data.decode("utf-8", errors="replace")
    try:
        uol_abi.parse_signature(text)
    except uol_abi.AbiError:
        raise
    except ValueError as exc:
        raise AssertionError("a signature was refused without a code: %s" % exc) from None


def _frost_share(data: bytes):
    uol_frost.parse(data, need_share=True)


def _frost_psbt(data: bytes):
    psbt = uol_psbt.decode(base64.b64encode(data).decode())
    for entries in psbt["inputs"]:
        uol_frost_psbt._commitments(entries)
        uol_frost_psbt._shares(entries)


def _frost_dkg_round1(data: bytes):
    import json
    try:
        parsed = json.loads(data)
    except (ValueError, RecursionError):
        raise ValueError("not JSON") from None
    if not isinstance(parsed, dict):
        raise ValueError("not an object")
    uol_frost_dkg._parse_round1(parsed)


def _psbt_combine(data: bytes):
    # a valid PSBT combined with a mutated copy of itself: merged or refused
    import base64 as b64
    uol_psbt.combine([b64.b64encode(FROST_PSBT).decode(), b64.b64encode(data).decode()])


def _mnemonic(data: bytes):
    if not uol_crypto.validate_mnemonic(data.decode("utf-8", errors="replace")):
        raise ValueError("not a valid mnemonic")


TARGETS = {
    "psbt": (_psbt, "psbt"),
    "psbt-text": (_psbt_text, "psbt-b64"),
    "tx": (_tx, "tx"),
    "merkle": (_merkle, "merkle"),
    "rlp": (_rlp, "rlp"),
    "trie": (_trie, "trie"),
    "bytecode": (_bytecode, "bytecode"),
    "address": (_address, "address"),
    "mnemonic": (_mnemonic, "mnemonic"),
    "abi": (_abi, "abi"),
    "abi-signature": (_abi_signature, "abi-signature"),
    "frost-share": (_frost_share, "frost-share"),
    "frost-psbt": (_frost_psbt, "frost-psbt"),
    "frost-dkg-round1": (_frost_dkg_round1, "frost-dkg-round1"),
    "psbt-combine": (_psbt_combine, "frost-psbt"),
}


# ------------------------------------------------------------------ generators
# Byte flips almost never keep a checksum valid, so they stop at the checksum. These
# build inputs whose checksum is right and whose content is not, to reach the code
# behind it, and typos of real addresses, which must never be accepted.

B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def _b58check(payload: bytes) -> str:
    raw = payload + hashlib.sha256(hashlib.sha256(payload).digest()).digest()[:4]
    n = int.from_bytes(raw, "big")
    out = ""
    while n:
        n, r = divmod(n, 58)
        out = B58[r] + out
    return "1" * (len(raw) - len(raw.lstrip(b"\x00"))) + out


def _bech32(hrp: str, data: list, const: int) -> str:
    values = uol_address._hrp_expand(hrp) + data
    poly = uol_address._polymod(values + [0] * 6) ^ const
    check = [(poly >> 5 * (5 - i)) & 31 for i in range(6)]
    return hrp + "1" + "".join(uol_address.CHARSET[d] for d in data + check)


def gen_address(rng: random.Random) -> bytes:
    """A well-formed encoding with an arbitrary inside."""
    kind = rng.randrange(3)
    if kind == 0:
        hrp = rng.choice(("bc", "tb", "bcrt", "ltc", "tltc", "rltc", "x", "bc1", "BC"))
        version = rng.choice((0, 0, 1, 1, 2, 16, 17, 31))
        n = rng.choice((0, 1, 2, 19, 20, 21, 31, 32, 33, 40, 41, rng.randrange(60)))
        program = [rng.randrange(32) for _ in range(rng.randrange(n * 8 // 5 + 2))]
        const = rng.choice((uol_address.BECH32_CONST, uol_address.BECH32M_CONST))
        return _bech32(hrp.lower(), [version] + program, const).encode()
    if kind == 1:
        size = rng.choice((0, 1, 20, 21, 22, 25, 32, 33, rng.randrange(80)))
        return _b58check(bytes(rng.randrange(256) for _ in range(size))).encode()
    return ("0x" + "".join(rng.choice("0123456789abcdefABCDEF") for _ in range(rng.choice((38, 40, 40, 42))))).encode()


#: (chain, valid address): a one-character typo of each must be refused on its chain.
#: Bech32 and Bech32m guarantee it for any one substitution; Base58Check misses one in
#: 2^32. EIP-55 only guarantees it for a letter whose case changes: another character
#: changed slips through about once in 2^(letters in the address), so the EVM typo here
#: is a case flip, and tests/test_fuzz_parsers.py measures the other kind. Solana
#: addresses carry no checksum at all, so a typo there is a valid address.
TYPO_SAMPLES = [
    ("btc-mainnet", "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu"),
    ("btc-mainnet", "bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr"),
    ("btc-mainnet", "1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN2"),
    ("eth-mainnet", "0x70997970C51812dc3A010C7d01b50e0d17dc79C8"),
]


def gen_typo(rng: random.Random) -> bytes:
    chain, text = rng.choice(TYPO_SAMPLES)
    if text.startswith("0x"):
        i = rng.choice([k for k in range(2, len(text)) if text[k].isalpha()])
        return (chain + " " + text[:i] + text[i].swapcase() + text[i + 1:]).encode()
    if text.startswith("bc1"):
        alphabet, start = uol_address.CHARSET, 3
    else:
        alphabet, start = B58, 1
    i = rng.randrange(start, len(text))
    c = rng.choice([a for a in alphabet if a != text[i]])
    return (chain + " " + text[:i] + c + text[i + 1:]).encode()


def _typo(data: bytes):
    chain, text = data.decode().split(" ", 1)
    try:
        uol_address.validate(chain, text, strict=True)
    except ValueError:
        return
    raise AssertionError("a one-character typo was accepted: %s" % text)


def gen_mnemonic(rng: random.Random) -> bytes:
    words = uol_crypto.wordlist()
    parts = rng.choice(SAMPLES["mnemonic"]).decode().split()
    for _ in range(rng.randint(1, 3)):
        op = rng.randrange(5)
        if op == 0:
            parts[rng.randrange(len(parts))] = rng.choice(words)
        elif op == 1 and len(parts) > 1:
            i, j = rng.randrange(len(parts)), rng.randrange(len(parts))
            parts[i], parts[j] = parts[j], parts[i]
        elif op == 2:
            parts.insert(rng.randrange(len(parts) + 1), rng.choice(words))
        elif op == 3 and parts:
            del parts[rng.randrange(len(parts))]
        else:
            parts = [rng.choice(words) for _ in range(rng.choice((12, 15, 18, 21, 24, 13)))]
    return " ".join(parts).encode()


def _mnemonic_words(data: bytes):
    text = data.decode()
    ok = uol_crypto.validate_mnemonic(text)
    if not isinstance(ok, bool):
        raise AssertionError("validate_mnemonic returned %r" % (ok,))
    if ok:
        uol_crypto.mnemonic_to_seed(text)


TEST_MNEMONIC = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"


MAX_MONEY = 21_000_000 * 100_000_000
_OURS = []


def _our_script() -> bytes:
    if not _OURS:
        acct = uol_crypto.derive_account(TEST_MNEMONIC, "btc-regtest", None)
        _OURS.append(uol_btc.output_script(acct["address"], "regtest"))
    return _OURS[0]


def _check_amounts(out: dict, what: str):
    """What a summary or a signature shows must be a transaction that can exist."""
    if int(out["fee"]) < 0:
        raise AssertionError("%s shows a negative fee: %s" % (what, out["fee"]))
    for o in out["outputs"]:
        if not 0 <= int(o["value"]) <= MAX_MONEY:
            raise AssertionError("%s shows an output of %s sats, more than all bitcoin" % (what, o["value"]))


def gen_psbt_text(rng: random.Random) -> bytes:
    return base64.b64encode(mutate(rng, SAMPLES["psbt"][0]))


def gen_psbt_framed(rng: random.Random) -> bytes:
    """Right framing, an unsigned transaction, and arbitrary keys and values."""
    tx = {"version": rng.choice((1, 2, 3, 0xFFFFFFFF)), "locktime": rng.randrange(2 ** 32),
          "inputs": [{"txid_le": bytes(rng.randrange(256) for _ in range(32)), "vout": rng.choice((0, 1, 2 ** 32 - 1)),
                      "script_sig": b"", "sequence": rng.randrange(2 ** 32)} for _ in range(rng.randrange(4))],
          "outputs": [{"value": rng.choice((0, 546, 1000, 2 ** 63, 2 ** 64 - 1, rng.randrange(10 ** 5))),
                       "script": rng.choice((b"", b"\x6a", b"\x00\x14" + b"\x01" * 20, b"\x51\x20" + b"\x02" * 32,
                                             b"\x76\xa9\x14" + b"\x03" * 20 + b"\x88\xac", b"\xa9\x14" + b"\x04" * 20 + b"\x87",
                                             bytes(rng.randrange(256) for _ in range(rng.randrange(40)))))}
                      for _ in range(rng.randrange(4))]}

    def entries(types):
        out, seen = [], set()
        for _ in range(rng.randrange(5)):
            ktype = rng.choice(types)
            key = bytes([ktype]) + bytes(rng.randrange(256) for _ in range(rng.choice((0, 0, 0, 33))))
            if key in seen:
                continue
            seen.add(key)
            if ktype == 0x01 and rng.random() < 0.7:
                script = _our_script() if rng.random() < 0.6 else rng.choice(tx["outputs"] or [{"script": b""}])["script"]
                value = uol_psbt._txout(rng.choice((0, 1000, 50_000, 10 ** 8, 2 ** 63, 2 ** 64 - 1)), script)
            elif ktype == 0x00 and rng.random() < 0.5:
                value = uol_psbt.serialize_tx(tx)
            else:
                value = bytes(rng.randrange(256) for _ in range(rng.choice((0, 1, 4, 32, 64, 65, 72))))
            out.append((key, value))
        return out

    glob = [(b"\x00", uol_psbt.serialize_tx(tx))] + entries((0x01, 0x02, 0xFB, 0xFC))
    psbt = {"global": glob, "tx": tx,
            "inputs": [entries((0x00, 0x01, 0x02, 0x03, 0x06, 0x13, 0x16, 0x17)) for _ in tx["inputs"]],
            "outputs": [entries((0x00, 0x01, 0x02, 0x05)) for _ in tx["outputs"]]}
    return uol_psbt.encode(psbt).encode()


def _psbt_summary(data: bytes):
    _check_amounts(uol_psbt.summary(data.decode(), "btc-regtest"), "a PSBT summary")


def _psbt_sign(data: bytes):
    _check_amounts(uol_psbt.sign(TEST_MNEMONIC, "btc-regtest", data.decode()), "a signed PSBT")


def gen_merkle_framed(rng: random.Random) -> bytes:
    """A BIP-37 merkle block with the right framing and an arbitrary tree."""
    n = rng.choice((1, 2, 3, 5, 7, 8, 9, rng.randrange(1, 64), 0, 2 ** 32 - 1))
    hashes = [uol_spv.dsha(b"%d" % rng.randrange(6)) for _ in range(rng.randrange(min(n, 20) + 2))]
    flags = bytes(rng.randrange(256) for _ in range(rng.randrange(4)))
    header = (rng.randrange(2 ** 32).to_bytes(4, "little") + bytes(32) + rng.choice(hashes or [bytes(32)])
              + bytes(4) + rng.choice((0x207FFFFF, 0x1D00FFFF, 0x2100FFFF, 0, 0x01003456)).to_bytes(4, "little")
              + rng.randrange(2 ** 32).to_bytes(4, "little"))
    raw = (header + n.to_bytes(4, "little") + uol_btc._varint(len(hashes)) + b"".join(hashes)
           + uol_btc._varint(len(flags)) + flags)
    return raw


def _merkle_verify(data: bytes):
    for network in ("regtest", "mainnet"):
        try:
            uol_spv.verify_merkle_block(data, uol_spv.dsha(b"0")[::-1].hex(), network)
        except ValueError:
            pass


def _rlp_header(n: int, offset: int) -> bytes:
    if n < 56:
        return bytes([offset + n])
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([offset + 55 + len(raw)]) + raw


def gen_rlp(rng: random.Random) -> bytes:
    """Nested lists, deep or wide, and the non-canonical forms of lengths."""
    kind = rng.randrange(4)
    if kind == 0:  # nesting, sometimes far past any real proof
        x = rng.choice((b"\xc0", b"\x80", b"\x01"))
        for _ in range(rng.choice((1, 5, 31, 32, 33, 200, 3000))):
            x = _rlp_header(len(x), 0xC0) + x
        return x
    if kind == 1:  # a byte below 0x80 written as a string; a long form for a short length
        b = rng.randrange(256)
        return rng.choice((bytes([0x81, b]), bytes([0xB8, rng.randrange(56)]) + bytes(55),
                           bytes([0xB9, 0x00, 0x40]) + bytes(64), bytes([0xF8, rng.randrange(56)]) + b"\x80" * 55))
    if kind == 2:  # lengths that claim far more than there is
        return bytes([rng.choice((0xBF, 0xFF))]) + b"\xff" * 8 + bytes(rng.randrange(16))

    def item(d):
        if d > 6 or rng.random() < 0.4:
            return bytes(rng.randrange(256) for _ in range(rng.choice((0, 1, 1, 2, 55, 56, 70))))
        return [item(d + 1) for _ in range(rng.randrange(5))]
    return uol_mpt.rlp_encode(item(0))


_ABI_LEAVES = ("uint8", "uint256", "int16", "int256", "address", "bool", "bytes1", "bytes32", "bytes", "string")


def _gen_abi_type(rng: random.Random, depth: int = 0) -> str:
    roll = rng.random()
    if depth > 3 or roll < 0.5:
        return rng.choice(_ABI_LEAVES)
    if roll < 0.75:
        return _gen_abi_type(rng, depth + 1) + rng.choice(("[]", "[1]", "[2]", "[3]"))
    return "(%s)" % ",".join(_gen_abi_type(rng, depth + 1) for _ in range(rng.randint(1, 3)))


def _gen_abi_value(rng: random.Random, t):
    k = t.kind
    if k == "uint":
        return str(rng.choice((0, 1, (1 << t.size) - 1, rng.randrange(1 << t.size))))
    if k == "int":
        return str(rng.choice((-(1 << (t.size - 1)), -1, 0, (1 << (t.size - 1)) - 1)))
    if k == "address":
        return uol_crypto.eip55(bytes(rng.randrange(256) for _ in range(20)).hex())
    if k == "bool":
        return rng.random() < 0.5
    if k == "fixed_bytes":
        return "0x" + bytes(rng.randrange(256) for _ in range(t.size)).hex()
    if k == "bytes":
        return "0x" + bytes(rng.randrange(256) for _ in range(rng.choice((0, 1, 31, 32, 33)))).hex()
    if k == "string":
        return rng.choice(("", "a", "héllo", "x" * 40))
    if k == "array":
        n = t.length if t.length is not None else rng.randrange(4)
        return [_gen_abi_value(rng, t.elem) for _ in range(n)]
    return [_gen_abi_value(rng, c) for c in t.components]


def gen_abi(rng: random.Random) -> bytes:
    """A real encoding of a random type, then one word made hostile: a huge
    length, an offset past the end, a dirty high bit, or a word cut out."""
    text = _gen_abi_type(rng)
    t = uol_abi.parse_type(text)
    data = bytearray(uol_abi.encode([t], [_gen_abi_value(rng, t)], strict_address=False))
    words = len(data) // 32
    if words and rng.random() < 0.85:
        i = rng.randrange(words) * 32
        hostile = rng.choice(((1 << 256) - 1, 1 << 255, 1 << 64, len(data), len(data) + 32, 2, 0x20, 0x40))
        data[i:i + 32] = hostile.to_bytes(32, "big")
        if rng.random() < 0.2:
            del data[rng.randrange(len(data)):]
    return text.encode() + b"\n" + bytes(data)


def _abi_typed(data: bytes):
    text, _, body = data.partition(b"\n")
    _abi_roundtrip([uol_abi.parse_type(text.decode())], body)


GENERATED = {
    "abi-structured": (_abi_typed, gen_abi),
    "rlp-structured": (_rlp, gen_rlp),
    "trie-structured": (_trie, gen_rlp),
    "psbt-summary": (_psbt_summary, gen_psbt_text),
    "psbt-sign": (_psbt_sign, gen_psbt_text),
    "psbt-framed": (_psbt_summary, gen_psbt_framed),
    "psbt-framed-sign": (_psbt_sign, gen_psbt_framed),
    "merkle-framed": (_merkle_verify, gen_merkle_framed),
    "address-encoded": (_address, gen_address),
    "address-typo": (_typo, gen_typo),
    "mnemonic-words": (_mnemonic_words, gen_mnemonic),
}


# ------------------------------------------------------------------ mutations

def mutate(rng: random.Random, data: bytes) -> bytes:
    b = bytearray(data)
    for _ in range(rng.randint(1, 4)):
        op = rng.randrange(7)
        if op == 0 and b:
            i = rng.randrange(len(b))
            b[i] ^= 1 << rng.randrange(8)
        elif op == 1 and b:
            del b[rng.randrange(len(b)):]
        elif op == 2:
            i = rng.randrange(len(b) + 1)
            b[i:i] = bytes(rng.randrange(256) for _ in range(rng.randint(1, 8)))
        elif op == 3 and b:
            i = rng.randrange(len(b))
            j = min(len(b), i + rng.randint(1, 32))
            b[i:i] = b[i:j]
        elif op == 4 and b:
            i = rng.randrange(len(b))
            del b[i:i + rng.randint(1, 16)]
        elif op == 5 and b:
            i = rng.randrange(len(b))
            b[i] = rng.choice((0x00, 0x7F, 0x80, 0xB7, 0xB8, 0xBF, 0xC0, 0xF7, 0xF8, 0xFD, 0xFE, 0xFF))
        else:
            b = bytearray(rng.randrange(256) for _ in range(rng.randint(0, 64)))
    return bytes(b)


def run(cases: int, seed: int, only: list | None = None) -> list:
    findings = []
    for name, (fn, sample_key) in TARGETS.items():
        if only and name not in only:
            continue
        rng = random.Random("%s:%d" % (name, seed))
        samples = SAMPLES[sample_key]
        for sample in samples:
            fn(sample)  # every sample must be read without even a refusal
        for n in range(cases):
            data = mutate(rng, rng.choice(samples))
            try:
                fn(data)
            except ValueError:
                pass
            except Exception as exc:  # noqa: BLE001 - this is what the fuzzer looks for
                findings.append({"parser": name, "seed": seed, "case": n, "error": "%s: %s" % (type(exc).__name__, exc),
                                 "input": data.hex()})
    for name, (fn, gen) in GENERATED.items():
        if only and name not in only:
            continue
        rng = random.Random("%s:%d" % (name, seed))
        for n in range(cases):
            data = gen(rng)
            try:
                fn(data)
            except ValueError:
                pass
            except Exception as exc:  # noqa: BLE001
                findings.append({"parser": name, "seed": seed, "case": n, "error": "%s: %s" % (type(exc).__name__, exc),
                                 "input": data.hex()})
    return findings


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--cases", type=int, default=300)
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--only", nargs="*")
    args = ap.parse_args()
    findings = run(args.cases, args.seed, args.only)
    for f in findings[:20]:
        print("%(parser)s seed=%(seed)d case=%(case)d %(error)s\n  input %(input)s" % f)
    total = args.cases * len(args.only or list(TARGETS) + list(GENERATED))
    print("%d inputs, %d crashes" % (total, len(findings)))
    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main())
