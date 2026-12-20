"""Bitcoin-family checks against data recorded from Bitcoin Core and Dogecoin Core."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import fakeutxo
import pytest
import registrylab

from indexerlab import ripemd160, utxo

RECORDED = Path(__file__).resolve().parent / "recorded"
REG = registrylab.load()


def params(chain: str) -> utxo.AddressParams:
    return utxo.AddressParams.of(REG.chain(chain))


def _recorded_blocks() -> list[tuple[int, str, bytes]]:
    rows = json.loads((RECORDED / "bitcoin-core" / "blockfilters.json").read_text())[1:]
    return [(row[0], row[1], bytes.fromhex(row[2])) for row in rows]


def as_getblock(height: int, raw: bytes) -> tuple[dict, list[str]]:
    """What ``getblock(hash, 2)`` returns for a raw block, rebuilt from its bytes."""
    header, txs = utxo.parse_block(raw)
    block = {
        "hash": utxo.sha256d(header)[::-1].hex(),
        "height": height,
        "version": int.from_bytes(header[:4], "little"),
        "previousblockhash": header[4:36][::-1].hex(),
        "merkleroot": header[36:68][::-1].hex(),
        "time": int.from_bytes(header[68:72], "little"),
        "bits": header[72:76][::-1].hex(),
        "nonce": int.from_bytes(header[76:80], "little"),
        "tx": [tx.txid for tx in txs],
    }
    # A lone transaction's bytes: walk the block again and cut each one out.
    reader = utxo._Reader(raw)
    reader.take(80)
    raws = []
    for _ in range(reader.varint()):
        start = reader.pos
        utxo._parse_tx(reader)
        raws.append(raw[start : reader.pos].hex())
    return block, raws


@pytest.mark.parametrize(("height", "block_hash", "raw"), _recorded_blocks(), ids=lambda v: str(v)[:12])
def test_recorded_testnet_blocks_check_out(height: int, block_hash: str, raw: bytes) -> None:
    block, raws = as_getblock(height, raw)
    assert block["hash"] == block_hash
    checked = utxo.verify_block(block, raws, "bitcoin-testnet")
    assert checked.report.problems == []
    assert {"header", "pow", "transactions"} <= set(checked.report.checked)
    assert [tx.txid for tx in checked.txs] == block["tx"]


def test_a_changed_byte_anywhere_is_caught() -> None:
    witness_blocks = [(h, r) for h, _, r in _recorded_blocks() if any(t.witness for t in utxo.parse_block(r)[1])]
    height, raw = witness_blocks[0]
    block, raws = as_getblock(height, raw)
    tx = bytearray(bytes.fromhex(raws[1]))
    tx[-5] ^= 1  # inside the last input's witness or an output: either way the bytes change
    lied = [raws[0], tx.hex(), *raws[2:]]
    problems = utxo.verify_block(block, lied, "bitcoin-testnet").report.problems
    witness_only = utxo.parse_tx(bytes(tx)).txid == block["tx"][1]
    if witness_only:  # a witness byte: the txid ignores it, as Bitcoin does
        assert problems == []
    else:
        assert "do not hash" in problems[0]
    assert (
        "header" in utxo.verify_block({**block, "time": block["time"] + 1}, raws, "bitcoin-testnet").report.problems[0]
    )
    assert "raw transactions" in utxo.verify_block(block, raws[:-1], "bitcoin-testnet").report.problems[0]
    swapped = utxo.verify_block({**block, "tx": block["tx"][::-1]}, raws[::-1], "bitcoin-testnet")
    assert swapped.report.problems  # the coinbase is no longer first


def test_witness_bytes_do_not_change_the_txid() -> None:
    raw = next(r for _, _, r in _recorded_blocks() if any(t.witness for t in utxo.parse_block(r)[1]))
    block, raws = as_getblock(0, raw)
    i, tx = next((i, t) for i, t in enumerate(utxo.parse_block(raw)[1]) if t.witness)
    assert utxo.parse_tx(bytes.fromhex(raws[i])).txid == tx.txid


def test_merkle_root_of_one_and_of_an_odd_count() -> None:
    a, b, c = ("11" * 32), ("22" * 32), ("33" * 32)
    assert utxo.merkle_root([a]) == a
    assert utxo.merkle_root([a, b, c]) == utxo.merkle_root([a, b, c, c])


def test_key_io_vectors_classify_to_the_same_addresses() -> None:
    vectors = json.loads((RECORDED / "bitcoin-core" / "key_io_valid.json").read_text())
    chains = {
        "main": "bitcoin",
        "test": "bitcoin-signet",
        "signet": "bitcoin-signet",
        "regtest": "bitcoin-regtest",
        "testnet4": "bitcoin-signet",
    }
    seen = 0
    for address, script_hex, meta in vectors:
        if meta.get("isPrivkey"):
            continue
        kind, got = utxo.classify(bytes.fromhex(script_hex), params(chains[meta["chain"]]))
        assert got == address, (address, kind)
        seen += 1
    assert seen > 40


def test_dogecoin_base58_vectors() -> None:
    vectors = json.loads((RECORDED / "dogecoin-core" / "base58_keys_valid.json").read_text())
    doge = params("dogecoin")
    seen = 0
    for address, payload_hex, meta in vectors:
        if meta.get("isPrivkey") or meta.get("isTestnet"):
            continue
        payload = bytes.fromhex(payload_hex)
        if meta["addrType"] == "pubkey":
            script = b"\x76\xa9\x14" + payload + b"\x88\xac"
        else:
            script = b"\xa9\x14" + payload + b"\x87"
        assert utxo.classify(script, doge)[1] == address
        seen += 1
    assert seen >= 4


def test_the_genesis_output_is_shown_as_the_address_of_its_key() -> None:
    coinbase = utxo.parse_tx(bytes.fromhex(fakeutxo.GENESIS_COINBASE))
    assert coinbase.txid == "4a5e1e4baab89f3a32518a88c31bc87f618f76673e2cc77ab2127b7afdeda33b"
    assert coinbase.coinbase
    kind, address = utxo.classify(coinbase.outputs[0].script, params("bitcoin"))
    assert (kind, address) == ("p2pk", "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa")


@pytest.mark.parametrize(
    ("script", "kind"),
    [
        ("6a0461626364", "op_return"),
        ("51", "nonstandard"),
        ("5120" + "11" * 32, "p2tr"),
        ("0020" + "22" * 32, "p2wsh"),
        ("5210" + "33" * 16, "witness_unknown"),
    ],
)
def test_other_scripts(script: str, kind: str) -> None:
    got_kind, address = utxo.classify(bytes.fromhex(script), params("bitcoin"))
    assert got_kind == kind
    assert (address is None) == (kind in ("op_return", "nonstandard"))


def test_litecoin_and_dogecoin_genesis_headers_meet_their_scrypt_targets() -> None:
    for key in ("litecoin", "dogecoin"):
        g = REG.chain(key).bitcoin.genesis_header
        block = {
            "version": g.version,
            "merkleroot": g.merkle_root,
            "time": g.time,
            "bits": f"{g.bits:08x}",
            "nonce": g.nonce,
        }
        header = utxo.header_bytes(block)
        assert utxo.sha256d(header)[::-1].hex() == REG.chain(key).genesis_hash
        assert utxo.pow_hash(header, key) <= utxo.target(g.bits)
        assert utxo.pow_hash(header, "bitcoin") > utxo.target(g.bits)  # sha256d would not do


def test_a_merge_mined_dogecoin_block_says_its_work_was_not_checked() -> None:
    chain = fakeutxo.cached_chain("dogecoin", 6)
    block = dict(chain.blocks[3])
    raws = [chain.raw[t] for t in block["tx"]]
    block["version"] |= utxo.AUXPOW_FLAG
    report = utxo.verify_block(block, raws, "dogecoin").report
    assert "header" in report.problems[0]  # the version is in the header, so the hash no longer matches
    assert any(u.startswith("proof of work: merged-mined") for u in report.unchecked)


def test_a_litecoin_mweb_transaction_is_read_without_its_mweb_data() -> None:
    chain = fakeutxo.cached_chain("litecoin", 6)
    block = chain.blocks[4]
    raws = [chain.raw[t] for t in block["tx"]]
    segwit = next(i for i, r in enumerate(raws) if utxo.parse_tx(bytes.fromhex(r)).witness)
    raw = bytes.fromhex(raws[segwit])
    assert raw[4:6] == b"\x00\x01"
    mweb = raw[:5] + b"\x09" + raw[6:-4] + b"\x01" + b"\xaa" * 40 + raw[-4:]
    tx = utxo.parse_tx(mweb)
    assert (tx.txid, tx.mweb) == (block["tx"][segwit], True)
    report = utxo.verify_block(block, [*raws[:segwit], mweb.hex(), *raws[segwit + 1 :]], "litecoin").report
    assert report.problems == []
    assert report.unchecked[0].startswith("mweb: 1 transaction")
    with pytest.raises(utxo.Unsupported):
        utxo.parse_block(b"\x00" * 80 + b"\x01" + mweb[:-4] + b"\x00" + mweb[-4:])
    only_mweb = raw[:4] + b"\x00\x08\x00\x00" + b"\xbb" * 30 + raw[-4:]
    with pytest.raises(utxo.Unsupported, match="MWEB-only"):
        utxo.parse_tx(only_mweb)
    with pytest.raises(utxo.ParseError, match="flag"):
        utxo.parse_tx(raw[:5] + b"\x02" + raw[6:])


def test_malformed_transactions_are_refused() -> None:
    raw = bytes.fromhex(fakeutxo.GENESIS_COINBASE)
    with pytest.raises(utxo.ParseError):
        utxo.parse_tx(raw + b"\x00")
    with pytest.raises(utxo.ParseError):
        utxo.parse_tx(raw[:-10])
    with pytest.raises(utxo.ParseError, match="no inputs"):
        utxo.parse_tx(raw[:4] + b"\x00\x01\x00\x00" + raw[-4:])


@pytest.mark.parametrize(
    ("message", "digest"),
    [
        (b"", "9c1185a5c5e9fc54612808977ee8f548b2258d31"),
        (b"abc", "8eb208f7e05d987a9b044a8e98c6b087f15a0bfc"),
        (b"message digest", "5d0689ef49d2fae572b881b123a85ffa21595f36"),
        (b"a" * 1000, None),
        (b"b" * 55, None),
        (b"c" * 56, None),
    ],
)
def test_ripemd160(message: bytes, digest: str | None) -> None:
    pure = ripemd160.pure_ripemd160(message).hex()
    if digest is not None:
        assert pure == digest
    try:
        expected = hashlib.new("ripemd160", message).hexdigest()
    except ValueError:  # OpenSSL 3 without the legacy provider
        return
    assert pure == expected
