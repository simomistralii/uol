# Changelog

## 0.2.0 (2026-12-20)

Bitcoin, Litecoin, Dogecoin and Solana, beside EVM chains.

* Bitcoin family, from a Core-style node: every block's header hash, proof of
  work (double SHA-256, or scrypt for Litecoin and Dogecoin) against its own
  `bits`, each transaction against its txid and the txids against the merkle
  root. Outputs indexed by address (P2PKH, P2SH, P2WPKH, P2WSH, P2TR, P2PK shown
  as its P2PKH address), and every spend of them. Dogecoin Core's boolean
  `getblock` and `getrawtransaction` are handled; merge-mined Dogecoin blocks
  and Litecoin MWEB data are marked as not checked.
* Solana, from your own validator or RPC node: finalized blocks read as base64
  and parsed here (legacy and v0 messages), every Ed25519 signature verified,
  SOL, fee, SPL token and reward balance changes indexed. `content_quorum`
  stores a block only if a majority of nodes report the same results.
* Address encoders tested against Bitcoin Core's and Dogecoin Core's own test
  vectors, block parsing against real testnet blocks, Ed25519 against RFC 8032.
* Fake Core-style and Solana nodes (`tools/fakeutxo.py`, `tools/fakesol.py`)
  that lie, fork and fall behind, for the tests and the figures.
* The index file is schema version 2; a version 1 file is upgraded in place.
* `pynacl` joins the `fast` extra.
* `serve --allow-host NAME`: answer to another `Host` name (a container's service
  name, for example). Every other `Host` is still refused.

## 0.1.0 (2026-12-20)

First release.

* Checks every block before storing it: header hash, transaction hashes and
  `transactionsRoot` (types 0 to 4), senders recovered from signatures,
  `withdrawalsRoot`, `receiptsRoot` (including pre-Byzantium receipts), and the
  receipt fields implied by them.
* Indexes native transfers, internal transfers from `callTracer` or `trace_block`,
  ERC-20, ERC-721 and ERC-1155 transfers (event topics from registry-lab's ABIs),
  beacon withdrawals and trace-reported block rewards.
* Nodes through rpc-mesh; a node whose answer fails a check is quarantined and the
  batch refetched; with several nodes the tip of each batch is anchored by a
  majority vote; optional `trace_quorum`.
* Reorgs rolled back to the last block the nodes agree on, recorded, with a depth limit.
* SQLite index, resumable, one transaction per batch.
* CLI: `sync`, `check`, `history`, `summary`, `tx`, `coverage`, `serve`.
* A read-only local HTTP API for explorerlab and scripts.
