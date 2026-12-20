"""Bitcoin, Litecoin and Dogecoin blocks: parse, check, and read addresses.

What a Core-style node returns is checked the way the chain itself commits to
it: the 80-byte header hashes (double SHA-256) to the block hash and meets the
target its ``bits`` state; each raw transaction hashes to its txid; the txids
hash up to the header's merkle root. A node that changes an output's amount
or address, drops a transaction or reorders them breaks one of those.

Addresses are worked out here from each output script, with the version bytes
and bech32 prefix registry-lab gives for the chain, rather than taken from the
node's ``address`` field.
"""

from __future__ import annotations

import hashlib
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

from registrylab.encoding import b58encode

from indexerlab.evm import Report
from indexerlab.ripemd160 import ripemd160

#: Chains whose proof of work is scrypt over the header, not double SHA-256.
SCRYPT_CHAINS = frozenset({"litecoin", "dogecoin"})
AUXPOW_FLAG = 0x100  # Dogecoin's merged-mined blocks: the work is in a parent block


class ParseError(ValueError):
    pass


class Unsupported(ValueError):
    """Valid for its chain, but a layout this module does not parse (Litecoin MWEB)."""


def sha256d(data: bytes) -> bytes:
    return hashlib.sha256(hashlib.sha256(data).digest()).digest()


def hash160(data: bytes) -> bytes:
    return ripemd160(hashlib.sha256(data).digest())


# -- reading bytes -----------------------------------------------------------------------
class _Reader:
    def __init__(self, data: bytes) -> None:
        self.data, self.pos = data, 0

    def take(self, n: int) -> bytes:
        if n < 0 or self.pos + n > len(self.data):
            raise ParseError("ran out of bytes")
        out = self.data[self.pos : self.pos + n]
        self.pos += n
        return out

    def u32(self) -> int:
        return int.from_bytes(self.take(4), "little")

    def i32(self) -> int:
        return int.from_bytes(self.take(4), "little", signed=True)

    def u64(self) -> int:
        return int.from_bytes(self.take(8), "little")

    def varint(self) -> int:
        first = self.take(1)[0]
        if first < 0xFD:
            return first
        size = {0xFD: 2, 0xFE: 4, 0xFF: 8}[first]
        return int.from_bytes(self.take(size), "little")

    def varbytes(self) -> bytes:
        return self.take(self.varint())


def _varint(n: int) -> bytes:
    if n < 0xFD:
        return bytes([n])
    if n <= 0xFFFF:
        return b"\xfd" + n.to_bytes(2, "little")
    if n <= 0xFFFFFFFF:
        return b"\xfe" + n.to_bytes(4, "little")
    return b"\xff" + n.to_bytes(8, "little")


# -- transactions -------------------------------------------------------------------------
@dataclass(frozen=True)
class TxIn:
    prev_txid: str
    prev_n: int
    script: bytes
    sequence: int

    @property
    def coinbase(self) -> bool:
        return self.prev_txid == "00" * 32 and self.prev_n == 0xFFFFFFFF


@dataclass(frozen=True)
class TxOut:
    value: int
    script: bytes


@dataclass(frozen=True)
class Tx:
    txid: str
    version: int
    inputs: tuple[TxIn, ...]
    outputs: tuple[TxOut, ...]
    locktime: int
    witness: bool
    mweb: bool = False

    @property
    def coinbase(self) -> bool:
        return len(self.inputs) == 1 and self.inputs[0].coinbase


def _parse_tx(r: _Reader, end: int | None = None) -> Tx:
    """One transaction. ``end`` is where it stops, when known (a lone raw transaction).

    Litecoin marks a transaction that carries MWEB data with flag bit 0x08 and
    puts that data between the witnesses and the locktime. Its length is only
    known by parsing MWEB itself, which this module does not do, so such a
    transaction is read only when ``end`` is known: the MWEB bytes are skipped
    (they are private and not part of the txid), and the rest is read as usual.
    """
    start = r.pos
    version = r.i32()
    witness = mweb = False
    if r.data[r.pos : r.pos + 1] == b"\x00":
        marker_flag = r.take(2)
        flag = marker_flag[1]
        if flag & 0x08:
            if end is None:
                raise Unsupported("a Litecoin MWEB transaction inside a raw block")
            mweb = True
        if flag & ~0x09 or flag == 0:
            raise ParseError(f"unknown transaction flag {flag:#x}")
        witness = bool(flag & 0x01)
    body_start = r.pos
    inputs = []
    for _ in range(r.varint()):
        prev = r.take(32)[::-1].hex()
        n = r.u32()
        inputs.append(TxIn(prev, n, r.varbytes(), r.u32()))
    outputs = []
    for _ in range(r.varint()):
        value = r.u64()
        outputs.append(TxOut(value, r.varbytes()))
    body_end = r.pos
    if witness:
        for _ in inputs:
            for _ in range(r.varint()):
                r.varbytes()
    if mweb:
        assert end is not None
        if end - 4 < r.pos:
            raise ParseError("an MWEB transaction too short for its locktime")
        r.pos = end - 4
    locktime = r.u32()
    stripped = r.data[start : start + 4] + r.data[body_start:body_end] + locktime.to_bytes(4, "little")
    if not inputs:
        if mweb:
            raise Unsupported("an MWEB-only transaction (no inputs outside MWEB)")
        raise ParseError("a transaction with no inputs")
    return Tx(sha256d(stripped)[::-1].hex(), version, tuple(inputs), tuple(outputs), locktime, witness, mweb)


def parse_tx(raw: bytes) -> Tx:
    r = _Reader(raw)
    tx = _parse_tx(r, len(raw))
    if r.pos != len(raw):
        raise ParseError("bytes left over after the transaction")
    return tx


def parse_block(raw: bytes) -> tuple[bytes, list[Tx]]:
    """A raw block (no AuxPoW): its 80-byte header and its transactions."""
    r = _Reader(raw)
    header = r.take(80)
    txs = [_parse_tx(r) for _ in range(r.varint())]
    if r.pos != len(raw):
        raise Unsupported("data after the transactions (a Litecoin MWEB block?)")
    return header, txs


def merkle_root(txids: Sequence[str]) -> str:
    if not txids:
        raise ParseError("a block with no transactions")
    level = [bytes.fromhex(t)[::-1] for t in txids]
    while len(level) > 1:
        if len(level) % 2:
            level.append(level[-1])
        level = [sha256d(level[i] + level[i + 1]) for i in range(0, len(level), 2)]
    return level[0][::-1].hex()


# -- headers --------------------------------------------------------------------------------
def header_bytes(block: Mapping[str, Any]) -> bytes:
    """The 80 bytes a block hash is made of, from a ``getblock`` answer."""
    try:
        return (
            int(block["version"]).to_bytes(4, "little", signed=True)
            + bytes.fromhex(str(block.get("previousblockhash") or "00" * 32))[::-1]
            + bytes.fromhex(str(block["merkleroot"]))[::-1]
            + int(block["time"]).to_bytes(4, "little")
            + bytes.fromhex(str(block["bits"]))[::-1]
            + int(block["nonce"]).to_bytes(4, "little")
        )
    except (KeyError, ValueError, TypeError, OverflowError) as exc:
        raise ParseError(f"header fields: {exc}") from None


def target(bits: int) -> int:
    exponent, mantissa = bits >> 24, bits & 0x7FFFFF
    if bits & 0x800000:
        return 0
    return mantissa << (8 * (exponent - 3)) if exponent >= 3 else mantissa >> (8 * (3 - exponent))


def pow_hash(header: bytes, chain: str) -> int:
    if chain in SCRYPT_CHAINS:
        digest = hashlib.scrypt(header, salt=header, n=1024, r=1, p=1, dklen=32)
    else:
        digest = sha256d(header)
    return int.from_bytes(digest, "little")


# -- addresses ------------------------------------------------------------------------------
_BECH32 = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"


def _polymod(values: Sequence[int]) -> int:
    gen = (0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3)
    chk = 1
    for v in values:
        top = chk >> 25
        chk = (chk & 0x1FFFFFF) << 5 ^ v
        for i in range(5):
            chk ^= gen[i] if (top >> i) & 1 else 0
    return chk


def bech32_address(hrp: str, version: int, program: bytes) -> str:
    """BIP 173 (version 0) or BIP 350 (version 1 and up) segwit address."""
    data = [version]
    acc = bits = 0
    for byte in program:
        acc = acc << 8 | byte
        bits += 8
        while bits >= 5:
            bits -= 5
            data.append(acc >> bits & 31)
    if bits:
        data.append(acc << (5 - bits) & 31)
    const = 1 if version == 0 else 0x2BC830A3
    expanded = [ord(c) >> 5 for c in hrp] + [0] + [ord(c) & 31 for c in hrp]
    poly = _polymod(expanded + data + [0] * 6) ^ const
    checksum = [(poly >> 5 * (5 - i)) & 31 for i in range(6)]
    return hrp + "1" + "".join(_BECH32[d] for d in data + checksum)


def base58check(version: int, payload: bytes) -> str:
    body = bytes([version]) + payload
    return b58encode(body + sha256d(body)[:4])


@dataclass(frozen=True)
class AddressParams:
    p2pkh: int
    p2sh: int
    hrp: str | None

    @classmethod
    def of(cls, chain: Any) -> AddressParams:
        params = chain.bitcoin
        p2sh = params.p2sh2 if params.p2sh2 is not None else params.p2sh
        return cls(params.p2pkh, p2sh, params.bech32_hrp)


def classify(script: bytes, params: AddressParams) -> tuple[str, str | None]:
    """(script type, address or None) for an output script."""
    n = len(script)
    if n == 25 and script[:3] == b"\x76\xa9\x14" and script[23:] == b"\x88\xac":
        return "p2pkh", base58check(params.p2pkh, script[3:23])
    if n == 23 and script[:2] == b"\xa9\x14" and script[22] == 0x87:
        return "p2sh", base58check(params.p2sh, script[2:22])
    if n in (35, 67) and script[0] == n - 2 and script[-1] == 0xAC and script[1] in ((2, 3) if n == 35 else (4,)):
        # Pay-to-pubkey: no address of its own; shown, as explorers do, as the key's P2PKH address.
        return "p2pk", base58check(params.p2pkh, hash160(script[1:-1]))
    if n >= 4 and script[0] == 0x6A:
        return "op_return", None
    if 4 <= n <= 42 and (script[0] == 0 or 0x51 <= script[0] <= 0x60) and script[1] == n - 2 and 2 <= n - 2 <= 40:
        version = 0 if script[0] == 0 else script[0] - 0x50
        program = script[2:]
        kind = {(0, 20): "p2wpkh", (0, 32): "p2wsh", (1, 32): "p2tr"}.get((version, len(program)), "witness_unknown")
        if version == 0 and kind == "witness_unknown":
            return "nonstandard", None
        if params.hrp is None:
            return kind, None
        return kind, bech32_address(params.hrp, version, program)
    if n == 0 and script == b"":
        return "empty", None
    return "nonstandard", None


# -- the whole block -----------------------------------------------------------------------
@dataclass
class UtxoBlock:
    report: Report
    txs: list[Tx] = field(default_factory=list)


def verify_block(block: Mapping[str, Any], raw_txs: Sequence[str], chain: str, *, check_pow: bool = True) -> UtxoBlock:
    """Check a ``getblock`` answer and the raw transactions it lists."""
    claimed = str(block.get("hash", "")).lower()
    number = int(block.get("height", -1))
    report = Report(number, claimed)
    out = UtxoBlock(report)
    try:
        header = header_bytes(block)
    except ParseError as exc:
        report.unchecked.append(f"header: {exc}")
        return out
    if sha256d(header)[::-1].hex() == claimed:
        report.checked.append("header")
    else:
        report.problems.append("the header does not hash to the block hash")
    version = int(block.get("version", 0))
    if check_pow:
        if chain == "dogecoin" and version & AUXPOW_FLAG:
            report.unchecked.append("proof of work: merged-mined, the work is in the parent chain's block")
        elif pow_hash(header, chain) <= target(int(str(block["bits"]), 16)):
            report.checked.append("pow")
        else:
            report.problems.append("the header does not meet the target its bits state")
    listed = [t["txid"] if isinstance(t, Mapping) else str(t) for t in block.get("tx") or []]
    if len(raw_txs) != len(listed):
        report.problems.append(f"{len(raw_txs)} raw transactions for {len(listed)} listed")
        return out
    mweb = 0
    for i, (txid, raw) in enumerate(zip(listed, raw_txs)):
        try:
            tx = parse_tx(bytes.fromhex(raw))
        except Unsupported as exc:
            report.unchecked.append(f"transaction {i}: {exc}")
            return out
        except (ParseError, ValueError) as exc:
            report.problems.append(f"transaction {i} does not parse: {exc}")
            return out
        if tx.txid != str(txid).lower():
            report.problems.append(f"transaction {i}: its bytes do not hash to {txid}")
            return out
        if (i == 0) != tx.coinbase:
            report.problems.append(f"transaction {i}: the coinbase is not first and alone")
            return out
        if tx.mweb:
            mweb += 1
        out.txs.append(tx)
    if mweb:
        report.unchecked.append(
            f"mweb: {mweb} transaction(s) carry MWEB data, which is private; only their other parts are indexed"
        )
    if merkle_root(listed) == str(block.get("merkleroot", "")).lower():
        report.checked.append("transactions")
    else:
        report.problems.append("the transactions do not hash up to the merkle root")
    return out
