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
btc-regtest bc1q... 1.23456789 BTC regtest/rooted
eth-gethdev 0x9858... 9.49 ETH devnet/unfinalized
sol-local HAgk... 4.02 SOL devnet/finalized
```

The chain keys are UOL's, and they are the ones in `docs/PROVENANCE.md`:
`btc-regtest` is the same chain on both sides, `eth-gethdev` is geth's `--dev`
chain (chain ID 1337), and `sol-local` is the validator. UOL names them in its
own registry overlay (`sidecar/registry-overlay/`) rather than asking
orchestra-lab to change its chain IDs: the side that can learn a name should
learn it.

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
  captured transcript. orchestra-lab's own CI runs the stack and its demo on
  GitHub; UOL's CI does not run it.
* **What that means**: the chain keys, the mesh paths and the identity checks
  are tested; the one-command flow is documented, not proven end to end. Run it
  before believing the sample output.
