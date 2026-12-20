<p align="center">
  <img src="docs/assets/banner.svg" alt="indexer-lab: blocks from your own nodes, checked before they are stored, into a local index" width="100%">
</p>

<p align="center">
  <a href="https://github.com/simomistralii/indexer-lab/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/simomistralii/indexer-lab/actions/workflows/ci.yml/badge.svg"></a>
  <a href="https://github.com/simomistralii/indexer-lab/actions/workflows/codeql.yml"><img alt="CodeQL" src="https://github.com/simomistralii/indexer-lab/actions/workflows/codeql.yml/badge.svg"></a>
  <img alt="Python 3.10 to 3.14" src="https://img.shields.io/badge/python-3.10%20%E2%80%93%203.14-3776ab">
  <img alt="Explorers and hosted APIs: none" src="https://img.shields.io/badge/explorers%20%26%20hosted%20APIs-none-fb7185">
  <img alt="Chains: EVM, Bitcoin, Litecoin, Dogecoin, Solana" src="https://img.shields.io/badge/chains-EVM%20%C2%B7%20BTC%20%C2%B7%20LTC%20%C2%B7%20DOGE%20%C2%B7%20SOL-34d399">
  <img alt="Typed: mypy clean" src="https://img.shields.io/badge/typing-mypy%20clean-2a6db2">
  <a href="LICENSE"><img alt="License: MIT" src="https://img.shields.io/badge/license-MIT-blue"></a>
</p>

<p align="center">
  <a href="#quick-start">Quick start</a> ·
  <a href="#what-gets-indexed">What gets indexed</a> ·
  <a href="#bitcoin-litecoin-and-dogecoin">Bitcoin family</a> ·
  <a href="#solana">Solana</a> ·
  <a href="#what-is-checked-before-anything-is-stored">Checks</a> ·
  <a href="#lying-nodes">Lying nodes</a> ·
  <a href="#reorgs">Reorgs</a> ·
  <a href="#querying">Querying</a> ·
  <a href="#honest-limits">Limits</a>
</p>

# indexer-lab

A node can tell you an address's balance, but not its history. `eth_getLogs`
finds token transfers, yet it cannot see ether moved inside a contract call;
Bitcoin Core has no address index at all; a Solana node keeps signatures per
address only as far back as it was configured to. An explorer that can answer
is someone else's database. **indexer-lab** builds that history itself, from
nodes you run: it reads every block, checks it against the hashes and
signatures that commit to it, pulls out what moved and between whom, and keeps
it in a SQLite file you can query by address. It follows the chain, rolls back
reorgs, and picks up where it stopped.

It indexes **EVM chains** (Ethereum and the chains that follow its rules),
**Bitcoin, Litecoin and Dogecoin** from a Core-style node, and **Solana** from
your own validator or RPC node. One index file holds one chain.

It is the indexing layer of the [lab repos](https://github.com/simomistralii).
It reaches nodes through [rpc-mesh](https://github.com/simomistralii/rpc-mesh)
(fallback, health checks, chain identity, hosted providers refused) and takes
chain identity and token ABIs from [registry-lab](https://github.com/simomistralii/registry-lab).

| | |
| --- | --- |
| **Indexes (EVM)** | transactions; native, internal, ERC-20, ERC-721 and ERC-1155 transfers; beacon withdrawals; block rewards where traces report them |
| **Indexes (Bitcoin, Litecoin, Dogecoin)** | every transaction's outputs by address, and every spend of them |
| **Indexes (Solana)** | transactions by fee payer; SOL, fee, SPL token and reward balance changes by account and owner |
| **Checks** | EVM: headers, transaction hashes and senders, trie roots. Bitcoin family: header hash, proof of work (scrypt for Litecoin and Dogecoin), txids, merkle root. Solana: every Ed25519 signature |
| **Several nodes** | a node that fails a check is quarantined and the batch refetched; the tip of each batch must win a majority vote; traces can be voted on too |
| **Reorgs** | rolled back to the last block the nodes agree on, recorded, with a depth limit |
| **Resumes** | each batch is one SQLite transaction; a crash leaves the index at the last whole batch |
| **Gives you** | a Python API, a CLI, and a read-only local HTTP API for [explorerlab](https://github.com/simomistralii/explorerlab) |
| **Depends on** | registry-lab and rpc-mesh; [pycryptodome, coincurve and PyNaCl](#speed) optional, for speed |
| **Tested by** | 235 tests: recorded answers from a real geth node, Bitcoin Core's and Dogecoin Core's own test vectors, RFC 8032, and fake nodes for every family that lie, fork and fall behind on purpose |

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
(or Solana slot) and writes nothing.

## Bitcoin, Litecoin and Dogecoin

```json
{"chain": "bitcoin", "endpoints": ["http://127.0.0.1:8332"], "mesh": {"cookie_file": "~/.bitcoin/.cookie"}}
```

The node is Bitcoin Core, Litecoin Core or Dogecoin Core (or another node with
the same JSON-RPC). indexer-lab reads each block with `getblock <hash> 2`; on
Dogecoin Core, which only takes `true` or `false` there, it reads the block's
txid list and fetches each raw transaction with `getrawtransaction`, which needs
`txindex=1`. Before a block is stored:

1. **Header**: the six header fields hash (double SHA-256) to the block hash,
   and the previous hash is the block stored before it.
2. **Work**: the header hash, or its scrypt hash on Litecoin and Dogecoin, is at
   or below the target its `bits` state. That the target is the right one for
   its height is not checked (that needs the difficulty rules of each chain).
3. **Transactions**: each raw transaction hashes to its txid (witness data left
   out, as Bitcoin does), the coinbase comes first and alone, and the txids
   hash up to the merkle root in the header.

Then every output is stored with its address and amount, and every input as a
spend of the output it names. An address's history is the outputs paid to it
(`received`) and the inputs that spent them (`spent`). Addresses come from the
script: P2PKH and P2SH in base58, P2WPKH, P2WSH and P2TR in bech32 or bech32m,
with each chain's prefixes taken from registry-lab. A bare public key (P2PK,
as in Bitcoin's first blocks) is shown as the P2PKH address of that key.
`OP_RETURN` and other scripts with no address are stored without one.

The address encoders are tested against Bitcoin Core's `key_io_valid.json`
(mainnet, testnet, signet, regtest) and Dogecoin Core's `base58_keys_valid.json`;
block parsing, txids, merkle roots and proof of work against the real
testnet blocks in Bitcoin Core's `blockfilters.json`, segwit included; scrypt
against Litecoin's and Dogecoin's genesis headers.

## Solana

```json
{"chain": "solana", "endpoints": ["http://127.0.0.1:8899"], "content_quorum": true}
```

indexer-lab reads finalized blocks only (`getBlock` with `commitment:
finalized`), base64-encoded, so it parses each transaction itself. Skipped
slots are expected and left out; each block must name the one stored before it
as its parent (`parentSlot` and `previousBlockhash`). Before a block is stored,
**every signature of every transaction is verified** (Ed25519, legacy and v0
messages), so no node can invent a transaction or change what one says.

What a transaction did is another matter. Its fee, its error and the balances
before and after (`meta`) are the node's report: no hash or signature commits
to them. indexer-lab turns those balances into changes (`sol`, `fee`, `spl` for
token accounts, recorded under their owner too, and `reward`), but a node could
report other numbers and nothing in the block would show it. `content_quorum:
true` asks every node for each block and stores it only if a majority reports
the same results; the node that served something else is quarantined. Without
it, every block row says `traces: meta`, meaning that one node's report was
taken as told. The last row of this figure is that case:

<p align="center"><img src="docs/assets/families.svg" alt="One run per chain family, each with a lying node: what caught it" width="100%"></p>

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

The same calls work for every family; what an entry holds follows the chain:

| Family | History `kinds` | `token=` | `summary` |
| --- | --- | --- | --- |
| EVM | `transaction`, `native`, `internal`, `withdrawal`, `reward`, `erc20`, `erc721`, `erc1155` | a token contract | transactions, transfers by kind, tokens touched |
| Bitcoin family | `received`, `spent` | none | outputs received and spent, value received, value still unspent among indexed outputs |
| Solana | `transaction`, `sol`, `fee`, `spl`, `reward` | a mint | transactions paid for, changes by kind, net lamport and token changes |

`indexer-lab serve` puts the same queries on a read-only local HTTP API
(`/v1/address/<a>/history`, `/v1/address/<a>/summary`, `/v1/tx/<h>`,
`/v1/block/<n>`, `/v1/coverage`, `/v1/health`). It opens the file read-only, so
it runs beside `sync`. It answers only to `localhost`-style `Host` headers;
`--allow-host NAME` adds one, for a container that other containers reach by name. Every history page carries the indexed block range, so a
client can say "no transfers between blocks X and Y" rather than "no transfers".
[docs/explorerlab.md](docs/explorerlab.md) lists what explorerlab would use.

Amounts are exact integers (stored as decimal text, since uint256 does not fit
SQLite's integers). Token symbols and decimals are not stored; registry-lab has
them for the tokens it lists.

## Config

| Key | Default | |
| --- | --- | --- |
| `chain` | required | a registry-lab key (`ethereum`, `base`, `bitcoin`, `litecoin`, `dogecoin`, `solana`, `bitcoin-regtest`, `solana-devnet`, ...), or `anvil` |
| `chain_info` | | for an EVM chain neither knows: `{"family": "evm", "chain_id": 1337}` (a Bitcoin-family chain must be one registry-lab lists, for its address prefixes) |
| `endpoints` | required | your nodes; `INDEXERLAB_ENDPOINTS` overrides |
| `mesh` | `{}` | rpc-mesh's per-chain settings, unchanged: `allow_nonlocal`, `strategy`, `max_lag`, `timeout`, `username`, `password_env`, `cookie_file`, ... |
| `database` | `<chain>.sqlite` | next to the config file |
| `start_block` | `0` | the first block, or Solana slot; history before it is not indexed, and `coverage` and `summary` say so |
| `confirmations` | `0` | stay this many blocks behind the head |
| `batch_size` | `10` | blocks per request and per transaction |
| `verify` | `full` | `best` stores what it cannot fully check (an unknown transaction type, say) and records what was left unchecked; `off` checks nothing |
| `senders` | `true` | EVM: recover each sender from its signature |
| `anchor` | `auto` | the majority vote on each batch's tip, when there are two or more nodes |
| `internal` | `auto` | EVM: `require` stops if no node traces; `off` skips traces |
| `trace_quorum` | `false` | EVM: store only traces a majority of tracing nodes agree on |
| `content_quorum` | `false` | Solana: store a block only if a majority of nodes report the same transaction results |
| `max_reorg_depth` | `64` | |

## Speed

Keccak, secp256k1 and Ed25519 are not in Python's standard library. Without the
`fast` extra, indexer-lab uses registry-lab's pure-Python Keccak and its own
pure-Python key recovery and Ed25519: the same results (CI runs the checks both
ways), but slow. A busy Ethereum block takes seconds; a Solana signature takes
about 3 ms, and a mainnet block can hold thousands. With `pip install
"indexer-lab[fast]"`, pycryptodome, coincurve and PyNaCl are used instead.
`senders: false` skips the EVM signature recovery, and `verify: "off"` the
Solana signatures. SHA-256, scrypt and RIPEMD-160 come from `hashlib` (with a
pure-Python RIPEMD-160 where OpenSSL leaves it out).

## Where it sits

```text
your nodes ──► rpc-mesh ──► indexer-lab ──► SQLite ──► local API ──► explorerlab
                 ▲               ▲
   registry-lab: chain IDs, genesis hashes, address prefixes, token ABIs
```

## Honest limits

* **Traces and Solana results are taken on trust** unless voted on. EVM call
  traces need `trace_quorum`, Solana transaction results `content_quorum`, and
  either needs at least two honest nodes.
* **A majority of your nodes is trusted.** If most of them serve the same forged
  chain, anchoring believes them.
* **Some EVM chains do not fully check.** OP-stack deposit transactions (type `0x7e`)
  and other chain-specific types have encodings this version does not know;
  `verify: "full"` stops on them and `best` stores them with the gap recorded.
  Chains that change the header layout fail the header check the same way.
* **No balances.** Fees, blob fees and history before `start_block` are not all
  in the index, so it does not claim a balance; ask the node for that. On the
  Bitcoin family, a spend of an output created before `start_block` cannot be
  tied to an address; `coverage` counts them (`spends_of_unindexed_outputs`).
* **Proof of work is checked against the block's own `bits`**, not against the
  difficulty the chain required at that height. A node could serve a valid but
  too-easy header; anchoring on a majority is what stands against that.
* **Dogecoin merge-mined blocks**: the work is in the parent chain's block
  (AuxPoW), which `getblock` does not return, so their work is not checked and
  the block row says so. Dogecoin also needs `txindex=1`.
* **Litecoin MWEB**: MimbleWimble data is private. A transaction that carries
  MWEB data is indexed for its ordinary inputs and outputs only (the block row
  says so); an MWEB-only transaction, or one inside a raw block, stops sync
  rather than leave a hole. This was built from Litecoin's serialization rules
  and tested on constructed transactions, not on a recorded mainnet block.
* **Bitcoin's duplicate txids** (two coinbases repeated in 2010, the reason for
  BIP 30) are stored twice, as they appear; Bitcoin counts each pair once, so the
  two addresses they pay show 50 BTC more received than Bitcoin itself credits.
* **Solana**: finalized blocks only. A message version other than legacy and
  v0 is refused, which stops sync. Programs are not run and instructions are
  not decoded, so what you get is the balance changes the node reports, not
  "a swap" or "a stake". indexer-lab can only index slots your node still
  keeps: set `start_block` at or after its first available block
  (`getFirstAvailableBlock`) unless it keeps the whole ledger.
* **Uncles are not indexed**, and block rewards only appear where the node's
  `trace_block` reports them.
* **The fake chains run nothing.** Their blocks, signatures, hashes, roots and
  proof of work are real; EVM receipts and traces and Solana transaction results
  are written to a script, not executed.

## Development

```console
$ pip install -e ".[dev]"
$ python -m pytest                 # connections beyond 127.0.0.1 fail the suite
$ ruff check src tests tools && mypy
$ python tools/figures.py          # redraw the figures and the demo block
$ python tools/fakechain.py --port 8545 --blocks 40    # a fake EVM node to point the CLI at
$ python tools/fakeutxo.py --chain litecoin --port 9332  # a fake Core-style node
$ python tools/fakesol.py --port 8899                    # a fake Solana RPC node
```

## License

MIT. The recorded node answers in `tests/recorded/execution-apis/` are from
ethereum/execution-apis, released under CC0 1.0. The vectors in
`tests/recorded/bitcoin-core/` and `tests/recorded/dogecoin-core/` are from
Bitcoin Core and Dogecoin Core, under the MIT license; see the NOTICE files.
