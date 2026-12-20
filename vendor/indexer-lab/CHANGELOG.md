# Changelog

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
