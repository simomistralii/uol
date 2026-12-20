# Security

## Reporting

Please use GitHub's private vulnerability reporting on this repository
(Security → Report a vulnerability). If that button is not shown, email
**iamsimoka@gmail.com** with the subject `[security] indexer-lab`. Do not open a
public issue for a vulnerability. The
[shared security policy](https://github.com/simomistralii/.github/blob/main/SECURITY.md) says what happens next.

## What indexer-lab promises

* It reads only the nodes in its config, through rpc-mesh, which refuses hosted
  RPC providers and explorers and anything off this machine unless
  `allow_nonlocal` is set.
* With `verify: "full"` (the default), nothing is written for a block unless it
  links to the stored block before it and:
  * EVM: its header hashes to its block hash, its transactions hash to their
    hashes and to `transactionsRoot`, each sender is the key that signed, its
    withdrawals match `withdrawalsRoot`, and its receipts match `receiptsRoot`;
  * Bitcoin, Litecoin, Dogecoin: its header hashes to its block hash and meets
    the target its `bits` state (except Dogecoin merge-mined blocks, which say
    so), each transaction hashes to its txid, and the txids hash to the merkle root;
  * Solana: every signature of every transaction verifies.
* With two or more nodes, a batch is stored only if a majority of the nodes
  that answer agree on the hash of its last block, and a reorg is only rolled
  back when a majority agrees the stored blocks are gone.
* A block and everything that came from it are written, or deleted, in one
  SQLite transaction.
* `indexer-lab serve` only reads the index, binds to 127.0.0.1 by default,
  checks the `Host` header, and answers only GET.

## What it does not promise

* That traces are true. No hash commits to a call trace: a node can lie about
  internal transfers in a way only `trace_quorum` (several tracing nodes, a
  majority must agree) catches.
* That Solana transaction results are true. Fees, errors and balances (`meta`)
  are committed by no hash or signature; only `content_quorum` (a majority of
  nodes must report the same) catches a node that makes them up.
* That a Bitcoin-family header's target is the one the chain required at that
  height; only that the header meets the target it states.
* That a majority of your nodes is honest. If most of them serve the same
  forged chain, the anchor vote goes their way.
* Anything about blocks it could not check. `verify: "best"` stores them and
  says what was not checked; `verify: "off"` checks nothing.
