# What runs what, and what proves it

Two tables. The first says, for every chain UOL accepts, who decides what that
chain *is* and who carries its bytes. The second says which component owns which
job and at what commit. Everything here is generated from the code and the
registry, so it cannot drift from them without the tests failing.

The chain list itself comes from `explorerlab` at `210993c1`
(`src/explorerlab/chains.py`, `DEFAULT_NETWORKS`): bitcoin, litecoin, dogecoin,
ethereum, bnb, polygon, arbitrum, optimism, base, avalanche, solana.

## Chains

| chain | family | network | identity checked by | transport | proven against |
| --- | --- | --- | --- | --- | --- |
| `arbitrum-mainnet` | evm | mainnet | chain ID (EIP-155); hash of block 0 | rpc-mesh | refused (mainnet guard) |
| `arbitrum-testnet` | evm | testnet | chain ID (EIP-155) | rpc-mesh | stub only |
| `avalanche-fuji` | evm | fuji | chain ID (EIP-155); hash of block 0 | rpc-mesh | stub only |
| `avalanche-mainnet` | evm | mainnet | chain ID (EIP-155); hash of block 0 | rpc-mesh | refused (mainnet guard) |
| `avalanche-testnet` | evm | testnet | chain ID (EIP-155); hash of block 0 | rpc-mesh | stub only |
| `base-mainnet` | evm | mainnet | chain ID (EIP-155); hash of block 0 | rpc-mesh | refused (mainnet guard) |
| `base-testnet` | evm | testnet | chain ID (EIP-155) | rpc-mesh | stub only |
| `bnb-mainnet` | evm | mainnet | chain ID (EIP-155); hash of block 0 | rpc-mesh | refused (mainnet guard) |
| `bnb-testnet` | evm | testnet | chain ID (EIP-155); hash of block 0 | rpc-mesh | stub only |
| `btc-mainnet` | bitcoin | mainnet | genesis block hash; network name | rpc-mesh | refused (mainnet guard) |
| `btc-regtest` | bitcoin | regtest | genesis block hash; network name | rpc-mesh | real node |
| `btc-testnet` | bitcoin | testnet | genesis block hash; network name | rpc-mesh | stub only |
| `btc-regtest-None` | bitcoin | None | genesis block hash; network name | rpc-mesh | stub only |
| `btc-testnet-None` | bitcoin | None | genesis block hash; network name | rpc-mesh | stub only |
| `doge-mainnet` | bitcoin | mainnet | genesis block hash; network name | rpc-mesh | refused (mainnet guard) |
| `doge-testnet` | bitcoin | testnet | genesis block hash; network name | rpc-mesh | stub only |
| `eth-devnet` | evm | devnet | chain ID (EIP-155) | rpc-mesh | real node |
| `eth-gethdev` | evm | gethdev | chain ID (EIP-155) | rpc-mesh | stub only |
| `eth-holesky` | evm | holesky | chain ID (EIP-155); hash of block 0 | rpc-mesh | stub only |
| `eth-mainnet` | evm | mainnet | chain ID (EIP-155); hash of block 0 | rpc-mesh | refused (mainnet guard) |
| `eth-testnet` | evm | testnet | chain ID (EIP-155); hash of block 0 | rpc-mesh | stub only |
| `ltc-mainnet` | bitcoin | mainnet | genesis block hash; network name | rpc-mesh | refused (mainnet guard) |
| `ltc-testnet` | bitcoin | testnet | genesis block hash; network name | rpc-mesh | stub only |
| `optimism-mainnet` | evm | mainnet | chain ID (EIP-155); hash of block 0 | rpc-mesh | refused (mainnet guard) |
| `optimism-testnet` | evm | testnet | chain ID (EIP-155) | rpc-mesh | stub only |
| `polygon-amoy` | evm | amoy | chain ID (EIP-155); hash of block 0 | rpc-mesh | stub only |
| `polygon-mainnet` | evm | mainnet | chain ID (EIP-155); hash of block 0 | rpc-mesh | refused (mainnet guard) |
| `polygon-testnet` | evm | testnet | chain ID (EIP-155); hash of block 0 | rpc-mesh | stub only |
| `sol-devnet` | solana | devnet | genesis hash | rpc-mesh | real node |
| `sol-local` | solana | local | genesis hash | rpc-mesh | stub only |
| `sol-mainnet` | solana | mainnet | genesis hash | rpc-mesh | refused (mainnet guard) |
| `sol-testnet` | solana | testnet | genesis hash | rpc-mesh | stub only |

Notes:

* **Identity** is checked before the first read or write: a Bitcoin-family node
  by its genesis hash and its `chain` name, an EVM node by chain ID (and, where
  the registry records one, its block-0 hash), a Solana node by genesis hash.
  Solana is the one family where the check is UOL's own, because a local
  validator has a genesis no registry can pin (deviations 28).
* **Transport** is rpc-mesh's for every chain: fallback, health, breaker and the
  send that never re-sends. UOL owns the egress rule and the wording.
* **Proven against** is the honest column. "Real node" means a real
  `bitcoind`, `anvil` or `solana-test-validator` accepted the operation and the
  test asserts it. "Stub only" means the code path and the identity check are
  exercised against a stub that answers its own identity, which is not the same
  claim and is not written as one.

## Components

| component | role | pinned at | license |
| --- | --- | --- | --- |
| `rpc-mesh` | node transport: fallback, rotation, health, circuit breaker, quorum, safe send; and `from_registrylab`, the adapter that reads registry-lab's data | `138f90498bc146569890b5ecb8268ab19f7a78eb` | MIT |
| `registry-lab` | chain identity: genesis hashes, chain IDs, network names, each with a pinned citation | `18df3e9e` | MIT |
| `indexer-lab` | history reads: address history and coverage from a local index, for the EVM chains, the Bitcoin family and Solana | `ecd789c33b032fc768613e7c9c405c04be936ec6` | MIT |

What stays UOL's own, and is not delegated: the language and its compiler, the
egress rule, the mode system, the mainnet refusal, the sidecar's method surface,
the provenance shape printed to a program, and the wording of every refusal.

Where each component is asked something, it is asked through its own API: the
mesh through `Mesh.call`/`Mesh.send`/`Mesh.quorum`, the registry through
`Registry.chain`/`by_chain_id`/`chains`, the indexer through `Store.history`/
`Store.coverage`/`Store.meta`. No component's storage format is read directly.
