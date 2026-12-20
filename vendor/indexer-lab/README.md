<p align="center">
  <img src="docs/assets/banner.svg" alt="indexer-lab: blocks from your own nodes, checked against their hashes, into a local index" width="100%">
</p>

<p align="center">
  <a href="https://github.com/simomistralii/indexer-lab/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/simomistralii/indexer-lab/actions/workflows/ci.yml/badge.svg"></a>
  <a href="https://github.com/simomistralii/indexer-lab/actions/workflows/codeql.yml"><img alt="CodeQL" src="https://github.com/simomistralii/indexer-lab/actions/workflows/codeql.yml/badge.svg"></a>
  <img alt="Python 3.10 to 3.14" src="https://img.shields.io/badge/python-3.10%20%E2%80%93%203.14-3776ab">
  <img alt="Explorers and hosted APIs: none" src="https://img.shields.io/badge/explorers%20%26%20hosted%20APIs-none-fb7185">
  <img alt="Every block checked against its hashes" src="https://img.shields.io/badge/every%20block-hash%20checked-34d399">
  <img alt="Typed: mypy clean" src="https://img.shields.io/badge/typing-mypy%20clean-2a6db2">
  <a href="LICENSE"><img alt="License: MIT" src="https://img.shields.io/badge/license-MIT-blue"></a>
</p>

<p align="center">
  <a href="#quick-start">Quick start</a> ·
  <a href="#what-gets-indexed">What gets indexed</a> ·
  <a href="#what-is-checked-before-anything-is-stored">Checks</a> ·
  <a href="#lying-nodes">Lying nodes</a> ·
  <a href="#reorgs">Reorgs</a> ·
  <a href="#querying">Querying</a> ·
  <a href="#honest-limits">Limits</a>
</p>

# indexer-lab

A node can tell you an address's balance, but not its history. `eth_getLogs`
finds token transfers, yet it cannot see ether moved inside a contract call, and
an explorer that can is someone else's database. **indexer-lab** builds that
history itself, from nodes you run: it reads every block, checks it against the
hashes that commit to it, pulls native, internal and token transfers out of the
block, its receipts and its call traces, and keeps them in a SQLite file you can
query by address. It follows the chain, rolls back reorgs, and picks up where
it stopped.

It is the indexing layer of the [lab repos](https://github.com/simomistralii).
It reaches nodes through [rpc-mesh](https://github.com/simomistralii/rpc-mesh)
(fallback, health checks, chain identity, hosted providers refused) and takes
chain identity and token ABIs from [registry-lab](https://github.com/simomistralii/registry-lab).

| | |
| --- | --- |
| **Indexes** | transactions; native, internal, ERC-20, ERC-721 and ERC-1155 transfers; beacon withdrawals; block rewards where traces report them |
| **Checks** | each header against its block hash, each transaction against its hash and the sender against its signature, the transaction, receipt and withdrawal lists against their trie roots |
| **Several nodes** | a node that fails a check is quarantined and the batch refetched; the tip of each batch must win a majority vote; traces can be voted on too |
| **Reorgs** | rolled back to the last block the nodes agree on, recorded, with a depth limit |
| **Resumes** | each batch is one SQLite transaction; a crash leaves the index at the last whole batch |
| **Gives you** | a Python API, a CLI, and a read-only local HTTP API for [explorerlab](https://github.com/simomistralii/explorerlab) |
| **Depends on** | registry-lab and rpc-mesh; [pycryptodome and coincurve](#speed) optional, for speed |
| **Tested by** | 161 tests: recorded answers from a real geth node, and fake nodes that lie, fork and fall behind on purpose |

## Quick start

indexer-lab is not on PyPI. Install it from this repository:

```console
$ pip install "indexer-lab[fast] @ git+https://github.com/simomistralii/indexer-lab"
```

Point it at your node (or nodes), in `indexer.json`:

```json
{
  "chain": "ethereum",
  "endpoints": ["http://127.0.0.1:8545", "http://127.0.0.1:8546"],
  "database": "ethereum.sqlite",
  "start_block": 21000000,
  "confirmations": 2
}
```

```console
$ indexer-lab sync -c indexer.json --follow
$ indexer-lab history -c indexer.json 0xYourAddress --limit 20
$ indexer-lab serve -c indexer.json            # http://127.0.0.1:8700/v1
```

A run against the fake nodes in `tools/fakechain.py`, two of them lying (this
block is generated from the code, like every figure here):

<!-- demo:start -->
```console
$ indexer-lab sync -c indexer.json      # 4 nodes: 2 honest, 1 liar, 1 forger
indexed blocks 0..40 (41 blocks), at the target block 40
rejected fake-liar: block 3: the receipts do not match receiptsRoot
rejected fake-forger: served block 19 as 0x949816…; the majority has 0xc79d17…

$ indexer-lab coverage -c indexer.json
transactions 92, transfers erc1155 30, erc20 13, erc721 10, internal 30, native 71, withdrawal 80
checks    blocks 0..40: header, receipts, senders, transactions, withdrawals
traces    blocks 0..40: callTracer
anchored  blocks 0..40: quorum
```
<!-- demo:end -->

## What gets indexed

| Kind | From | Notes |
| --- | --- | --- |
| `transaction` | the block | every transaction, with its status, gas used, effective gas price and selector |
| `native` | the transaction | its value, when it succeeded |
| `internal` | call traces | `CALL`, `CREATE`, `CREATE2` and `SELFDESTRUCT` frames that moved value and did not revert, nor any frame above them; `DELEGATECALL` and `CALLCODE` report a value but move none |
| `erc20`, `erc721` | receipt logs | the one `Transfer` signature, told apart by how many topics it has |
| `erc1155` | receipt logs | `TransferSingle`, and one row per item of `TransferBatch` |
| `withdrawal` | the block | beacon withdrawals, in wei |
| `reward` | `trace_block` | block and uncle rewards, when the node's traces report them |

Event signatures are computed from registry-lab's ERC ABIs, not pasted. A log
that matches a signature but not its shape is counted and skipped, never guessed.

Internal transfers need a node that traces: `debug_traceBlockByHash` with
`callTracer` (geth, reth, erigon, nethermind, anvil) or `trace_block` (erigon,
reth, nethermind, anvil). indexer-lab finds out which one your node answers.
With neither, it says so: `coverage` reports those blocks as `traces: none`,
and `internal: "require"` makes sync stop instead.

## What is checked before anything is stored

<p align="center"><img src="docs/assets/lies.svg" alt="Each way a node can lie, what caught it, and the index that came out" width="100%"></p>

With `verify: "full"` (the default), a block is written only if all of this holds:

1. **Header**: the fields hash to the block hash (every header layout up to
   Amsterdam's), and the parent hash is the block stored before it.
2. **Transactions**: each one's fields hash to its hash (types 0 to 4,
   legacy with and without EIP-155), the list matches `transactionsRoot`, and
   each `from` is the address that signed.
3. **Withdrawals**: match `withdrawalsRoot`.
4. **Receipts**: match `receiptsRoot` (status receipts and pre-Byzantium state-root
   receipts), and each receipt's `gasUsed`, `effectiveGasPrice`, `from` and
   `contractAddress` follow from what is committed.
5. **Traces**: the outer call of each trace has the transaction's sender,
   recipient and value, and fails exactly when the receipt says it failed.

The encoders are tested against answers recorded from a real geth node (the
[execution-apis](https://github.com/ethereum/execution-apis) test chain, CC0,
in `tests/recorded/`): header hashes from the genesis block to Amsterdam's layout, transaction hashes
and senders for types 0 to 4, the raw transaction, header and receipt
encodings, and the trie roots. `fakechain.py` uses the same encoders, so it
cannot catch them being wrong; those recordings can.

`indexer-lab check -c indexer.json <block>` runs the same checks on one block
and writes nothing.

## Lying nodes

Every check above holds against one node on its own. With several nodes in the
config, two more:

* **Quarantine and refetch.** A node whose answer fails a check is quarantined
  in the mesh (rpc-mesh's own health state for that node) and the batch
  is fetched again from another node. The sync report lists who was rejected and why.
* **Anchoring.** Each batch's last block hash is put to every healthy node. If
  the majority has another hash, the batch is dropped and the node that served
  it quarantined. That is what catches a node serving a whole forged branch
  whose hashes are all valid. A majority vote anchors every block linked below
  it; `coverage` shows which blocks were anchored by a quorum and which by one node.

Traces are the exception: nothing in a block commits to them. A node can report
an internal transfer that never happened and pass every check. `trace_quorum:
true` asks every tracing node and stores only what a majority agrees on (the
last row of the figure). Without it, `coverage` and each block row record that
one node's traces were taken as told.

## Reorgs

<p align="center"><img src="docs/assets/reorg.svg" alt="A reorg rolled back by the indexer" width="100%"></p>

When the next block does not link to the stored tip, indexer-lab asks the nodes
for the hashes below it and walks back to the last block they still agree on.
Everything above it is deleted in one transaction, through foreign keys, so no
transfer outlives its block, and the removed hashes go into the `reorgs` table.
Then it carries on along the new branch. One node alone cannot force a
rollback when there are others: the walk-back is a majority vote too. A reorg
deeper than `max_reorg_depth` (64) stops sync and deletes nothing.
`confirmations` keeps the index that many blocks behind the head, if you would
rather not see shallow reorgs at all.

## Querying

<p align="center"><img src="docs/assets/history.svg" alt="One address's history, newest first" width="100%"></p>

```python
from indexerlab import Store

store = Store("ethereum.sqlite", readonly=True)
page = store.history("0x...", limit=50, kinds=["native", "internal", "erc20"])
more = store.history("0x...", limit=50, before=(21000123, 7))   # the last entry's cursor
store.transaction("0x...")        # one transaction and every transfer in it
store.summary("0x...")            # counts, first and last block, tokens touched
store.coverage()                  # what is indexed, how it was checked, reorgs
```

`indexer-lab serve` puts the same queries on a read-only local HTTP API
(`/v1/address/<a>/history`, `/v1/address/<a>/summary`, `/v1/tx/<h>`,
`/v1/block/<n>`, `/v1/coverage`, `/v1/health`). It opens the file read-only, so
it runs beside `sync`. Every history page carries the indexed block range, so a
client can say "no transfers between blocks X and Y" rather than "no transfers".
[docs/explorerlab.md](docs/explorerlab.md) lists what explorerlab would use.

Amounts are exact integers (stored as decimal text, since uint256 does not fit
SQLite's integers). Token symbols and decimals are not stored; registry-lab has
them for the tokens it lists.

## Config

| Key | Default | |
| --- | --- | --- |
| `chain` | required | a registry-lab key (`ethereum`, `base`, `ethereum-sepolia`, ...), or `anvil` |
| `chain_info` | | for a chain neither knows: `{"family": "evm", "chain_id": 1337}` |
| `endpoints` | required | your nodes; `INDEXERLAB_ENDPOINTS` overrides |
| `mesh` | `{}` | rpc-mesh's per-chain settings, unchanged: `allow_nonlocal`, `strategy`, `max_lag`, `timeout`, `username`, `password_env`, `cookie_file`, ... |
| `database` | `<chain>.sqlite` | next to the config file |
| `start_block` | `0` | history before it is not indexed, and `coverage` says so |
| `confirmations` | `0` | stay this many blocks behind the head |
| `batch_size` | `10` | blocks per request and per transaction |
| `verify` | `full` | `best` stores what it cannot fully check (an unknown transaction type, say) and records what was left unchecked; `off` checks nothing |
| `senders` | `true` | recover each sender from its signature |
| `anchor` | `auto` | the majority vote on each batch's tip, when there are two or more nodes |
| `internal` | `auto` | `require` stops if no node traces; `off` skips traces |
| `trace_quorum` | `false` | store only traces a majority of tracing nodes agree on |
| `max_reorg_depth` | `64` | |

## Speed

Keccak and secp256k1 are not in Python's standard library. Without the `fast`
extra, indexer-lab uses registry-lab's pure-Python Keccak and its own
pure-Python key recovery: the same results (CI runs the checks both ways), but
slow enough that a busy mainnet block takes seconds. With `pip install
"indexer-lab[fast]"`, pycryptodome and coincurve are used instead. `senders:
false` skips the signature recovery, which is the slowest check.

## Where it sits

```text
your nodes ──► rpc-mesh ──► indexer-lab ──► SQLite ──► local API ──► explorerlab
                 ▲               ▲
          registry-lab: chain IDs, genesis hashes, token ABIs
```

## Honest limits

* **EVM only.** Bitcoin and Solana keep their history differently.
* **Traces are taken on trust** unless `trace_quorum` is on and at least two
  nodes trace (see [Lying nodes](#lying-nodes)).
* **A majority of your nodes is trusted.** If most of them serve the same forged
  chain, anchoring believes them.
* **Some chains do not fully check.** OP-stack deposit transactions (type `0x7e`)
  and other chain-specific types have encodings this version does not know;
  `verify: "full"` stops on them and `best` stores them with the gap recorded.
  Chains that change the header layout fail the header check the same way.
* **No balances.** Fees, blob fees and history before `start_block` are not all
  in the index, so it does not claim a balance; ask the node for that.
* **Uncles are not indexed**, and block rewards only appear where the node's
  `trace_block` reports them.
* **The fake chain is not an EVM.** Its blocks, signatures and roots are real;
  its receipts and traces are written to a script, not executed.

## Development

```console
$ pip install -e ".[dev]"
$ python -m pytest                 # connections beyond 127.0.0.1 fail the suite
$ ruff check src tests tools && mypy
$ python tools/figures.py          # redraw the figures and the demo block
$ python tools/fakechain.py --port 8545 --blocks 40    # a fake node to point the CLI at
```

## License

MIT. The recorded node answers in `tests/recorded/execution-apis/` are from
ethereum/execution-apis, released under CC0 1.0.
