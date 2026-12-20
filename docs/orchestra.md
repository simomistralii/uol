# Driving the stack orchestra-lab starts

[orchestra-lab](https://github.com/simomistralii/orchestra-lab) starts Bitcoin
Core (regtest), geth (`--dev`), a Solana test validator, rpc-mesh in front of all
three and indexer-lab indexing geth, with one command. That is the same job the
UOL docs used to spell out as five separate commands, so it is the recommended
way to bring up a demo.

```console
$ git clone https://github.com/simomistralii/orchestra-lab && cd orchestra-lab
$ ./orchestra demo          # build, start, wait for health, seed and check
```

It publishes two ports on 127.0.0.1 and nothing else: the mesh on `8645`, one
path per chain, and the indexer's API on `8700`. UOL talks to the mesh:

```console
$ uol run examples/orchestra.uol
btc-regtest bcrt1q... 1.23456789 BTC regtest/finalized
eth-gethdev 0x9858... 9.49 ETH devnet/unfinalized
sol-local HAgk... 4.02 SOL devnet/finalized
```

The names, on both sides, checked against orchestra-lab at `a92f78e` (the
commit where rpc-mesh takes its chains from registry-lab's exported bundle):

| UOL chain key | orchestra-lab / registry-lab key | what it is |
| --- | --- | --- |
| `btc-regtest` | `bitcoin-regtest` | the same chain, already in registry-lab |
| `eth-gethdev` | `geth-dev` | geth `--dev`, chain ID 1337 |
| `sol-local` | `solana-local` | the validator's own ledger |

UOL cannot adopt `geth-dev` or `solana-local` as chain keys: its grammar is a
family plus a network, and `geth` and `solana` are not families in it. So the
mapping lives in `sidecar/uol_mesh.py`, the identity is registry-lab's in both
cases, and `eth-gethdev` has an overlay entry (`sidecar/registry-overlay/`) for
the same reason orchestra-lab has one: nothing upstream can cite a devnet. The
two names are not two chains; they are one chain seen through two key grammars,
and this table is the only place the translation is written down.

Index history through the same stack:

```console
$ UOL_INDEXER_DB=/path/to/orchestra/index/geth-dev.sqlite uol run examples/history.uol
```

orchestra-lab writes that file inside the indexer's volume; copy it out with
`docker compose cp indexer:/index/geth-dev.sqlite ./geth-dev.sqlite`.

## What has been run, and what has not

This document is honest about which half of it was executed:

* **Run and asserted**: everything UOL does against local nodes of its own —
  `bitcoind` regtest, `anvil`, `solana-test-validator`, the mock nodes, and the
  identity checks in `tests/test_sidecar.py`.
* **Not run here**: the orchestra-lab stack itself. The machine that wrote this
  has no Docker, so `./orchestra demo` was never executed against UOL, and the
  `examples/orchestra.uol` output above is the shape of the answer, not a
  captured transcript.
* **Proven there, not here**: orchestra-lab's own CI runs the whole stack on
  Compose and on a kind cluster, with 12 of 12 checks green, and its bootstrap
  verifies each node's identity against registry-lab before anything talks to it.
  That proves the stack, not UOL against the stack. Nobody has run UOL against
  that stack yet, and this page will say so until someone does.
* **What that means**: the chain keys, the mesh paths and the identity checks
  are tested; the one-command flow is documented, not proven end to end. Run it
  before believing the sample output.
