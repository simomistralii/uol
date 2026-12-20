"""Check what a node returned against the hashes that commit to it.

A block's hash commits to its header; the header commits to the transaction,
receipt and withdrawal lists through their trie roots; each transaction's
hash commits to its fields, and its signature fixes its sender. Recomputing
all of that here means a single node cannot change a value, a log, a sender or
a receipt in a block without the indexer seeing it. What no hash covers (call
traces) is checked differently; see :mod:`indexerlab.traces`.

Everything takes and returns the JSON-RPC shapes geth, reth, erigon, nethermind
and anvil use (hex strings).
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

from indexerlab import rlp
from indexerlab.hashing import keccak
from indexerlab.secp256k1 import SignatureError, recover
from indexerlab.trie import ordered_root

#: Header fields in the order they are hashed. Everything from baseFeePerGas
#: on was added by a later fork and is hashed only when the block has it.
HEADER_FIELDS: tuple[tuple[str, str], ...] = (
    ("parentHash", "bytes"),
    ("sha3Uncles", "bytes"),
    ("miner", "bytes"),
    ("stateRoot", "bytes"),
    ("transactionsRoot", "bytes"),
    ("receiptsRoot", "bytes"),
    ("logsBloom", "bytes"),
    ("difficulty", "int"),
    ("number", "int"),
    ("gasLimit", "int"),
    ("gasUsed", "int"),
    ("timestamp", "int"),
    ("extraData", "bytes"),
    ("mixHash", "bytes"),
    ("nonce", "bytes"),
)
OPTIONAL_HEADER_FIELDS: tuple[tuple[str, str], ...] = (
    ("baseFeePerGas", "int"),  # London
    ("withdrawalsRoot", "bytes"),  # Shanghai
    ("blobGasUsed", "int"),  # Cancun
    ("excessBlobGas", "int"),  # Cancun
    ("parentBeaconBlockRoot", "bytes"),  # Cancun
    ("requestsHash", "bytes"),  # Prague
    ("blockAccessListHash", "bytes"),  # Amsterdam (EIP-7928)
    ("slotNumber", "int"),  # Amsterdam (EIP-7843)
)

#: Transaction types whose encoding this module knows.
KNOWN_TX_TYPES = frozenset({0, 1, 2, 3, 4})


class EncodingError(ValueError):
    """The object is missing a field its encoding needs, or has a bad one."""


def to_int(value: Any) -> int:
    if isinstance(value, bool):
        raise EncodingError(f"{value!r} is not a quantity")
    if isinstance(value, int):
        return value
    if isinstance(value, str) and value.startswith(("0x", "0X")):
        try:
            return int(value, 16) if len(value) > 2 else 0
        except ValueError:
            pass
    raise EncodingError(f"{value!r} is not a hex quantity")


def to_bytes(value: Any) -> bytes:
    if value is None:
        return b""
    if isinstance(value, str) and value.startswith(("0x", "0X")):
        text = value[2:]
        if len(text) % 2:
            raise EncodingError(f"{value!r} has an odd number of hex digits")
        try:
            return bytes.fromhex(text)
        except ValueError:
            pass
    raise EncodingError(f"{value!r} is not hex data")


def hexstr(data: bytes) -> str:
    return "0x" + data.hex()


def _field(obj: Mapping[str, Any], name: str, kind: str) -> bytes:
    if name not in obj:
        raise EncodingError(f"missing {name}")
    return rlp.int_bytes(to_int(obj[name])) if kind == "int" else to_bytes(obj[name])


# -- headers -------------------------------------------------------------------
def header_rlp(block: Mapping[str, Any]) -> bytes:
    items = [_field(block, name, kind) for name, kind in HEADER_FIELDS]
    present = [name in block and block[name] is not None for name, _ in OPTIONAL_HEADER_FIELDS]
    last = max((i for i, p in enumerate(present) if p), default=-1)
    for i, (name, kind) in enumerate(OPTIONAL_HEADER_FIELDS[: last + 1]):
        if not present[i]:
            raise EncodingError(f"header has {OPTIONAL_HEADER_FIELDS[last][0]} but not {name}")
        items.append(_field(block, name, kind))
    return rlp.encode(items)


def header_hash(block: Mapping[str, Any]) -> bytes:
    return keccak(header_rlp(block))


# -- transactions -----------------------------------------------------------------
def tx_type(tx: Mapping[str, Any]) -> int:
    return to_int(tx.get("type", "0x0"))


def _access_list(raw: Any) -> list[Any]:
    out: list[Any] = []
    for entry in raw or []:
        out.append([to_bytes(entry["address"]), [to_bytes(k) for k in entry.get("storageKeys", [])]])
    return out


def _authorizations(raw: Any) -> list[Any]:
    out: list[Any] = []
    for auth in raw or []:
        parity = auth.get("yParity", auth.get("v"))
        out.append(
            [
                rlp.int_bytes(to_int(auth["chainId"])),
                to_bytes(auth["address"]),
                rlp.int_bytes(to_int(auth["nonce"])),
                rlp.int_bytes(to_int(parity)),
                rlp.int_bytes(to_int(auth["r"])),
                rlp.int_bytes(to_int(auth["s"])),
            ]
        )
    return out


def _q(tx: Mapping[str, Any], name: str) -> bytes:
    if name not in tx:
        raise EncodingError(f"transaction is missing {name}")
    return rlp.int_bytes(to_int(tx[name]))


def _y_parity(tx: Mapping[str, Any]) -> int:
    value = tx.get("yParity", tx.get("v"))
    if value is None:
        raise EncodingError("transaction has no yParity")
    parity = to_int(value)
    if parity not in (0, 1):
        raise EncodingError(f"yParity must be 0 or 1, not {parity}")
    return parity


def _unsigned_fields(tx: Mapping[str, Any]) -> tuple[int, list[Any]]:
    kind = tx_type(tx)
    to = to_bytes(tx.get("to"))
    value, data = _q(tx, "value"), to_bytes(tx.get("input", tx.get("data", "0x")))
    if kind == 0:
        return 0, [_q(tx, "nonce"), _q(tx, "gasPrice"), _q(tx, "gas"), to, value, data]
    access = _access_list(tx.get("accessList"))
    if kind == 1:
        return 1, [_q(tx, "chainId"), _q(tx, "nonce"), _q(tx, "gasPrice"), _q(tx, "gas"), to, value, data, access]
    fees = [_q(tx, "chainId"), _q(tx, "nonce"), _q(tx, "maxPriorityFeePerGas"), _q(tx, "maxFeePerGas"), _q(tx, "gas")]
    if kind == 2:
        return 2, [*fees, to, value, data, access]
    if kind == 3:
        hashes = [to_bytes(h) for h in tx.get("blobVersionedHashes", [])]
        return 3, [*fees, to, value, data, access, _q(tx, "maxFeePerBlobGas"), hashes]
    if kind == 4:
        return 4, [*fees, to, value, data, access, _authorizations(tx.get("authorizationList"))]
    raise EncodingError(f"transaction type {kind:#x} is not one this indexer can check")


def tx_envelope(tx: Mapping[str, Any]) -> bytes:
    """The bytes a transaction hash and the transactions trie are made of."""
    kind, fields = _unsigned_fields(tx)
    r, s = _q(tx, "r"), _q(tx, "s")
    if kind == 0:
        return rlp.encode([*fields, _q(tx, "v"), r, s])
    return bytes([kind]) + rlp.encode([*fields, rlp.int_bytes(_y_parity(tx)), r, s])


def tx_hash(tx: Mapping[str, Any]) -> bytes:
    return keccak(tx_envelope(tx))


def signing_hash(tx: Mapping[str, Any]) -> tuple[bytes, int]:
    """The digest that was signed, and the recovery id."""
    kind, fields = _unsigned_fields(tx)
    if kind == 0:
        v = to_int(tx.get("v"))
        if v in (27, 28):
            return keccak(rlp.encode(fields)), v - 27
        if v < 35:
            raise EncodingError(f"legacy v={v} is neither 27/28 nor EIP-155")
        chain_id = (v - 35) // 2
        return keccak(rlp.encode([*fields, rlp.int_bytes(chain_id), b"", b""])), (v - 35) % 2
    return keccak(bytes([kind]) + rlp.encode(fields)), _y_parity(tx)


def address_of(public_key: bytes) -> str:
    return hexstr(keccak(public_key)[12:])


def sender(tx: Mapping[str, Any]) -> str:
    digest, recid = signing_hash(tx)
    try:
        return address_of(recover(digest, recid, to_int(tx["r"]), to_int(tx["s"])))
    except (SignatureError, KeyError) as exc:
        raise EncodingError(f"signature does not recover: {exc}") from None


def contract_address(sender_address: str, nonce: int) -> str:
    return hexstr(keccak(rlp.encode([to_bytes(sender_address), rlp.int_bytes(nonce)]))[12:])


# -- receipts and withdrawals ---------------------------------------------------------
def receipt_envelope(receipt: Mapping[str, Any]) -> bytes:
    if "status" in receipt and receipt["status"] is not None:
        first = rlp.int_bytes(to_int(receipt["status"]))
    elif receipt.get("root"):
        first = to_bytes(receipt["root"])
    else:
        raise EncodingError("receipt has neither status nor root")
    logs: list[rlp.Item] = [
        [to_bytes(log["address"]), [to_bytes(t) for t in log.get("topics", [])], to_bytes(log.get("data", "0x"))]
        for log in receipt.get("logs", [])
    ]
    body = rlp.encode([first, _q(receipt, "cumulativeGasUsed"), to_bytes(receipt.get("logsBloom")), logs])
    kind = to_int(receipt.get("type", "0x0"))
    return body if kind == 0 else bytes([kind]) + body


def withdrawal_rlp(w: Mapping[str, Any]) -> bytes:
    return rlp.encode([_q(w, "index"), _q(w, "validatorIndex"), to_bytes(w["address"]), _q(w, "amount")])


# -- the whole block ------------------------------------------------------------------
@dataclass
class Report:
    """What was checked in one block, and what did not hold.

    ``problems`` are mismatches: a node returned something the hashes rule
    out. ``unchecked`` lists what could not be checked (an unknown
    transaction type, a pre-London header layout this module does not know),
    which is not the same as wrong.
    """

    number: int
    hash: str
    checked: list[str] = field(default_factory=list)
    problems: list[str] = field(default_factory=list)
    unchecked: list[str] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return not self.problems

    def as_dict(self) -> dict[str, Any]:
        return {
            "number": self.number,
            "hash": self.hash,
            "checked": list(self.checked),
            "problems": list(self.problems),
            "unchecked": list(self.unchecked),
        }


def _same(a: Any, b: Any) -> bool:
    return isinstance(a, str) and isinstance(b, str) and a.lower() == b.lower()


def verify_block(
    block: Mapping[str, Any],
    receipts: Sequence[Mapping[str, Any]] | None = None,
    *,
    senders: bool = True,
) -> Report:
    """Check a full block (``eth_getBlockByNumber(n, true)``) and its receipts."""
    try:
        number = to_int(block.get("number"))
    except EncodingError:
        number = -1
    claimed = str(block.get("hash") or "")
    report = Report(number, claimed.lower())
    try:
        if header_hash(block) == to_bytes(claimed):
            report.checked.append("header")
        else:
            report.problems.append("the header does not hash to the block hash")
    except EncodingError as exc:
        report.unchecked.append(f"header: {exc}")

    txs = block.get("transactions") or []
    if any(isinstance(t, str) for t in txs):
        raise EncodingError("verify_block needs full transactions (eth_getBlockByNumber with true)")
    envelopes: list[bytes] = []
    tx_ok = True
    for i, tx in enumerate(txs):
        label = f"transaction {i}"
        if to_int(tx.get("transactionIndex", hex(i))) != i:
            report.problems.append(f"{label}: transactionIndex says {tx.get('transactionIndex')}")
        if not _same(tx.get("blockHash"), claimed):
            report.problems.append(f"{label}: blockHash is not this block's")
        try:
            envelope = tx_envelope(tx)
        except EncodingError as exc:
            report.unchecked.append(f"{label}: {exc}")
            tx_ok = False
            continue
        envelopes.append(envelope)
        if hexstr(keccak(envelope)) != str(tx.get("hash", "")).lower():
            report.problems.append(f"{label}: its fields do not hash to {tx.get('hash')}")
            tx_ok = False
        if senders:
            try:
                if sender(tx) != str(tx.get("from", "")).lower():
                    report.problems.append(f"{label}: signed by another sender than 'from'")
            except EncodingError as exc:
                report.problems.append(f"{label}: {exc}")
    if tx_ok and envelopes is not None and len(envelopes) == len(txs):
        if hexstr(ordered_root(envelopes)) == str(block.get("transactionsRoot", "")).lower():
            report.checked.append("transactions")
            if senders:
                report.checked.append("senders")
        else:
            report.problems.append("the transactions do not match transactionsRoot")

    withdrawals = block.get("withdrawals")
    if withdrawals is not None:
        try:
            root = ordered_root([withdrawal_rlp(w) for w in withdrawals])
            if hexstr(root) == str(block.get("withdrawalsRoot", "")).lower():
                report.checked.append("withdrawals")
            else:
                report.problems.append("the withdrawals do not match withdrawalsRoot")
        except (EncodingError, KeyError) as exc:
            report.unchecked.append(f"withdrawals: {exc}")

    if receipts is not None:
        _verify_receipts(block, txs, receipts, report)
    return report


def effective_gas_price(tx: Mapping[str, Any], base_fee: int | None) -> int | None:
    kind = tx_type(tx)
    if kind in (0, 1):
        return to_int(tx["gasPrice"])
    if base_fee is None:
        return None
    return min(to_int(tx["maxFeePerGas"]), base_fee + to_int(tx["maxPriorityFeePerGas"]))


def _verify_receipts(
    block: Mapping[str, Any],
    txs: Sequence[Mapping[str, Any]],
    receipts: Sequence[Mapping[str, Any]],
    report: Report,
) -> None:
    claimed = str(block.get("hash") or "")
    if len(receipts) != len(txs):
        report.problems.append(f"{len(receipts)} receipts for {len(txs)} transactions")
        return
    unknown = sorted({tx_type(t) for t in txs} - KNOWN_TX_TYPES)
    if unknown:
        report.unchecked.append(
            "receipts: transaction type(s) "
            + ", ".join(f"{k:#x}" for k in unknown)
            + " have receipt encodings this indexer does not know"
        )
        return
    base_fee = to_int(block["baseFeePerGas"]) if block.get("baseFeePerGas") is not None else None
    envelopes: list[bytes] = []
    previous = 0
    for i, (tx, receipt) in enumerate(zip(txs, receipts)):
        label = f"receipt {i}"
        if not _same(receipt.get("transactionHash"), tx.get("hash")):
            report.problems.append(f"{label} is for another transaction")
        if not _same(receipt.get("blockHash"), claimed):
            report.problems.append(f"{label}: blockHash is not this block's")
        if to_int(receipt.get("type", "0x0")) != tx_type(tx):
            report.problems.append(f"{label}: type differs from its transaction's")
        try:
            envelopes.append(receipt_envelope(receipt))
            cumulative = to_int(receipt["cumulativeGasUsed"])
        except (EncodingError, KeyError) as exc:
            report.unchecked.append(f"{label}: {exc}")
            return
        # Not committed directly, but implied by what is: check them too.
        if "gasUsed" in receipt and to_int(receipt["gasUsed"]) != cumulative - previous:
            report.problems.append(f"{label}: gasUsed does not follow from cumulativeGasUsed")
        previous = cumulative
        if tx_type(tx) in KNOWN_TX_TYPES and receipt.get("effectiveGasPrice") is not None:
            expected = effective_gas_price(tx, base_fee)
            if expected is not None and to_int(receipt["effectiveGasPrice"]) != expected:
                report.problems.append(f"{label}: effectiveGasPrice does not follow from the fee fields")
        if not _same(receipt.get("from"), tx.get("from")):
            report.problems.append(f"{label}: from differs from its transaction's")
        created = receipt.get("contractAddress")
        if (
            tx.get("to") is None
            and created
            and tx_type(tx) in KNOWN_TX_TYPES
            and contract_address(str(tx["from"]), to_int(tx["nonce"])) != str(created).lower()
        ):
            report.problems.append(f"{label}: contractAddress is not the one its sender and nonce imply")
    if hexstr(ordered_root(envelopes)) == str(block.get("receiptsRoot", "")).lower():
        report.checked.append("receipts")
    else:
        report.problems.append("the receipts do not match receiptsRoot")
