"""Solana: Ed25519 against RFC 8032, transactions in both message versions, and what a block says changed."""

from __future__ import annotations

import base64
import copy

import fakesol
import pytest
from registrylab.encoding import b58decode

from indexerlab import ed25519, solana

RFC8032 = [
    (
        "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
        "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
        "",
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46b"
        "d25bf5f0595bbe24655141438e7a100b",
    ),
    (
        "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
        "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
        "72",
        "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c"
        "387b2eaeb4302aeeb00d291612bb0c00",
    ),
]


@pytest.mark.parametrize(("secret", "public", "message", "signature"), RFC8032)
def test_rfc8032_vectors(secret: str, public: str, message: str, signature: str) -> None:
    seed, msg, sig = bytes.fromhex(secret), bytes.fromhex(message), bytes.fromhex(signature)
    assert ed25519.public_key(seed).hex() == public
    assert ed25519.sign(seed, msg).hex() == signature
    for check in (ed25519._verify_pure, ed25519.verify):
        assert check(bytes.fromhex(public), msg, sig)
        assert not check(bytes.fromhex(public), msg + b"x", sig)
        assert not check(bytes.fromhex(public), msg, sig[:-1] + bytes([sig[-1] ^ 1]))
        assert not check(bytes.fromhex(public), msg, sig[:63])


def test_a_signature_with_s_out_of_range_or_a_bad_point_fails() -> None:
    secret, public, _, signature = RFC8032[0]
    sig = bytes.fromhex(signature)
    big_s = sig[:32] + (ed25519.L + int.from_bytes(sig[32:], "little")).to_bytes(32, "little")
    assert not ed25519._verify_pure(bytes.fromhex(public), b"", big_s)
    assert not ed25519._verify_pure(b"\xff" * 32, b"", sig)  # not a point on the curve


@pytest.fixture(scope="module")
def chain() -> fakesol.FakeSolChain:
    return fakesol.cached_chain(40)


def txs_of(block: dict) -> list[solana.Transaction]:
    return [solana.parse_transaction(base64.b64decode(t["transaction"][0])) for t in block["transactions"]]


def test_legacy_and_v0_transactions_parse_and_verify(chain: fakesol.FakeSolChain) -> None:
    versions = set()
    for block in chain.blocks.values():
        for tx in txs_of(block):
            versions.add(tx.message.version)
            assert solana.signatures_ok(tx)
            assert tx.message.recent_blockhash
    assert versions == {"legacy", "0"}
    v0 = next(t for b in chain.blocks.values() for t in txs_of(b) if t.message.version == "0")
    assert (v0.message.lookups, v0.message.looked_up) == (1, (0, 1))


def test_a_changed_byte_breaks_the_signature(chain: fakesol.FakeSolChain) -> None:
    raw = bytearray(base64.b64decode(chain.blocks[2]["transactions"][0]["transaction"][0]))
    raw[-1] ^= 1
    assert not solana.signatures_ok(solana.parse_transaction(bytes(raw)))


@pytest.mark.parametrize(
    ("raw", "problem"),
    [
        (b"", "ran out"),
        (b"\x01" + b"\x00" * 64, "no message"),
        (b"\x01" + b"\x00" * 64 + b"\x81", "version 1"),
        (b"\x00" + bytes([0, 0, 0]) + b"\x00" + b"\x00" * 32 + b"\x00", "0 signatures"),
        (b"\xff\xff\xff\xff", "compact"),
    ],
)
def test_malformed_transactions(raw: bytes, problem: str) -> None:
    with pytest.raises(solana.ParseError, match=problem):
        solana.parse_transaction(raw)


def test_bytes_after_the_message_are_refused(chain: fakesol.FakeSolChain) -> None:
    raw = base64.b64decode(chain.blocks[2]["transactions"][0]["transaction"][0])
    with pytest.raises(solana.ParseError, match="left over"):
        solana.parse_transaction(raw + b"\x00")


def test_what_a_block_says_changed(chain: fakesol.FakeSolChain) -> None:
    block = solana.read_block(chain.blocks[16], 16)
    assert block.report.ok and block.report.checked == ["signatures"]
    assert block.report.unchecked == ["transaction results (meta) are the node's report; no hash commits to them"]
    kinds = [c.kind for c in block.changes]
    assert kinds.count("fee") == len(block.txs) == 3  # SOL transfer, v0 token transfer, failed transfer
    failed = [t for t in block.txs if t.failed]
    assert len(failed) == 1
    assert [c.kind for c in block.changes if c.tx_index == failed[0].tx_index] == ["fee"]
    sol = {c.wallet: c.delta for c in block.changes if c.kind == "sol"}
    assert sol[fakesol.key("bob")] == -sol[fakesol.key("alice")] == 16_000_000
    spl = {c.wallet: (c.delta, c.mint) for c in block.changes if c.kind == "spl"}
    assert spl[fakesol.key("dave")] == (160_000, fakesol.MINT)
    assert spl[fakesol.key("carol")] == (-160_000, fakesol.MINT)
    reward = [c for c in block.changes if c.kind == "reward"]
    assert reward[0].wallet == fakesol.VALIDATOR and reward[0].signature is None
    assert block.digest() == solana.read_block(copy.deepcopy(chain.blocks[16]), 16).digest()


def test_a_block_that_does_not_add_up(chain: fakesol.FakeSolChain) -> None:
    block = copy.deepcopy(chain.blocks[2])
    block["transactions"][0]["meta"]["postBalances"][1] += 7
    out = solana.read_block(block, 2)
    assert out.report.ok
    assert "do not add up" in out.report.unchecked[0]


@pytest.mark.parametrize(
    ("change", "problem"),
    [
        (lambda tx: tx["meta"]["preBalances"].pop(), "balances for"),
        (lambda tx: tx["meta"].__setitem__("loadedAddresses", {"writable": [fakesol.MINT]}), "loaded addresses"),
        (
            lambda tx: tx["meta"]["postTokenBalances"].append(
                {**tx["meta"]["postTokenBalances"][0], "accountIndex": 99}
            ),
            "names account 99",
        ),
        (lambda tx: tx.__setitem__("transaction", ["AAAA", "base64"]), "does not parse"),
    ],
)
def test_a_node_report_that_cannot_be_right(chain: fakesol.FakeSolChain, change, problem: str) -> None:
    block = copy.deepcopy(chain.blocks[2])
    tx = next(t for t in block["transactions"] if t["meta"]["postTokenBalances"])
    change(tx)
    out = solana.read_block(block, 2)
    assert problem in out.report.problems[0]


def test_only_base64_blocks_are_read(chain: fakesol.FakeSolChain) -> None:
    block = copy.deepcopy(chain.blocks[2])
    block["transactions"][0]["transaction"] = {"signatures": [], "message": {}}
    with pytest.raises(solana.ParseError, match="base64"):
        solana.read_block(block, 2)


def test_signatures_can_be_skipped(chain: fakesol.FakeSolChain) -> None:
    block = copy.deepcopy(chain.blocks[2])
    raw = bytearray(base64.b64decode(block["transactions"][0]["transaction"][0]))
    raw[-1] ^= 1
    block["transactions"][0]["transaction"][0] = base64.b64encode(bytes(raw)).decode()
    assert "signature" in solana.read_block(block, 2).report.problems[0]
    skipped = solana.read_block(block, 2, check_signatures=False)
    assert skipped.report.ok and "signatures" not in skipped.report.checked


def test_fake_keys_are_real_ed25519_keys() -> None:
    assert len(b58decode(fakesol.key("alice"))) == 32
    assert ed25519.public_key(fakesol.seed("alice")) == b58decode(fakesol.key("alice"))
