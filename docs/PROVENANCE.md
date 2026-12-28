# What runs what, and what proves it

Two tables. The first says, for every chain UOL accepts, who decides what that
chain *is*, who carries its bytes, which test proves what is claimed, and whether
that test runs on every push. The second says which component owns which job and
at what commit.

Nothing in the first table is taken on trust: `tests/test_provenance.py` requires
every row to name a test that exists in this repository, and requires a row that
says "no" in the last column to name a binary the suite really skips on. A row
claiming a proof the suite cannot point at fails the build, which is the only way
this page stays worth reading.

**What this page got wrong until 2026-12-20, and now says.** Three rows used to
read "real node" with nothing to say when: `btc-regtest`, `eth-devnet` and
`sol-devnet`. Those proofs exist as tests, but they need `bitcoind`, `anvil` and
`solana-test-validator`, none of which is installed on the machine that runs CI,
so the tests skip and the claim was last established by hand. The table says so in
its own column now. It also carried two rows labelled `btc-regtest-None` and
`btc-testnet-None`, which were an artifact of an alias in the chain map rather
than two more chains; they are folded into the rows they belong to.

The chain list itself comes from `explorerlab` at `210993c1`
(`src/explorerlab/chains.py`, `DEFAULT_NETWORKS`): bitcoin, litecoin, dogecoin,
ethereum, bnb, polygon, arbitrum, optimism, base, avalanche, solana.

## Chains

| chain | family | network | identity checked by | transport | proven by | in CI |
| --- | --- | --- | --- | --- | --- | --- |
| `arbitrum-mainnet` | evm | mainnet | chain ID (EIP-155); hash of block 0 | rpc-mesh | refused before any socket: `test_tx.Guards.test_mainnet_is_refused_before_any_socket` | yes |
| `arbitrum-testnet` | evm | testnet | chain ID (EIP-155) | rpc-mesh | stub answers its own identity: `test_e2e.EndToEnd.test_demo_derives_five_addresses_and_reads_five_balances` | yes |
| `avalanche-fuji` | evm | fuji | chain ID (EIP-155); hash of block 0 | rpc-mesh | stub answers its own identity: `test_e2e.EndToEnd.test_demo_derives_five_addresses_and_reads_five_balances` | yes |
| `avalanche-mainnet` | evm | mainnet | chain ID (EIP-155); hash of block 0 | rpc-mesh | refused before any socket: `test_tx.Guards.test_mainnet_is_refused_before_any_socket` | yes |
| `avalanche-testnet` | evm | testnet | chain ID (EIP-155); hash of block 0 | rpc-mesh | stub answers its own identity: `test_e2e.EndToEnd.test_demo_derives_five_addresses_and_reads_five_balances` | yes |
| `base-mainnet` | evm | mainnet | chain ID (EIP-155); hash of block 0 | rpc-mesh | refused before any socket: `test_tx.Guards.test_mainnet_is_refused_before_any_socket` | yes |
| `base-testnet` | evm | testnet | chain ID (EIP-155) | rpc-mesh | stub answers its own identity: `test_e2e.EndToEnd.test_demo_derives_five_addresses_and_reads_five_balances` | yes |
| `bnb-mainnet` | evm | mainnet | chain ID (EIP-155); hash of block 0 | rpc-mesh | refused before any socket: `test_tx.Guards.test_mainnet_is_refused_before_any_socket` | yes |
| `bnb-testnet` | evm | testnet | chain ID (EIP-155); hash of block 0 | rpc-mesh | stub answers its own identity: `test_e2e.EndToEnd.test_demo_derives_five_addresses_and_reads_five_balances` | yes |
| `btc-mainnet` | bitcoin | mainnet | genesis block hash; network name | rpc-mesh | refused before any socket: `test_tx.Guards.test_mainnet_is_refused_before_any_socket` | yes |
| `btc-regtest` | bitcoin | regtest | genesis block hash; network name | rpc-mesh | real node accepted and mined it: `test_tx.Regtest.test_transaction_is_accepted_and_mined` | nightly (`nodes.yml`) |
| `btc-testnet` | bitcoin | testnet | genesis block hash; network name | rpc-mesh | stub answers its own identity: `test_e2e.EndToEnd.test_demo_derives_five_addresses_and_reads_five_balances` | yes |
| `doge-mainnet` | bitcoin | mainnet | genesis block hash; network name | rpc-mesh | refused before any socket: `test_tx.Guards.test_mainnet_is_refused_before_any_socket` | yes |
| `doge-testnet` | bitcoin | testnet | genesis block hash; network name | rpc-mesh | stub answers its own identity: `test_e2e.EndToEnd.test_demo_derives_five_addresses_and_reads_five_balances` | yes |
| `eth-devnet` | evm | devnet | chain ID (EIP-155) | rpc-mesh | real node accepted and mined it: `test_tx.Devnet.test_signed_transaction_is_accepted_and_mined` | nightly (`nodes.yml`) |
| `eth-gethdev` | evm | gethdev | chain ID (EIP-155) | rpc-mesh | stub answers its own identity: `test_e2e.EndToEnd.test_demo_derives_five_addresses_and_reads_five_balances` | yes |
| `eth-holesky` | evm | holesky | chain ID (EIP-155); hash of block 0 | rpc-mesh | stub answers its own identity: `test_e2e.EndToEnd.test_demo_derives_five_addresses_and_reads_five_balances` | yes |
| `eth-mainnet` | evm | mainnet | chain ID (EIP-155); hash of block 0 | rpc-mesh | refused before any socket: `test_tx.Guards.test_mainnet_is_refused_before_any_socket` | yes |
| `eth-testnet` | evm | testnet | chain ID (EIP-155); hash of block 0 | rpc-mesh | stub answers its own identity: `test_e2e.EndToEnd.test_demo_derives_five_addresses_and_reads_five_balances` | yes |
| `ltc-mainnet` | bitcoin | mainnet | genesis block hash; network name | rpc-mesh | refused before any socket: `test_tx.Guards.test_mainnet_is_refused_before_any_socket` | yes |
| `ltc-testnet` | bitcoin | testnet | genesis block hash; network name | rpc-mesh | stub answers its own identity: `test_e2e.EndToEnd.test_demo_derives_five_addresses_and_reads_five_balances` | yes |
| `optimism-mainnet` | evm | mainnet | chain ID (EIP-155); hash of block 0 | rpc-mesh | refused before any socket: `test_tx.Guards.test_mainnet_is_refused_before_any_socket` | yes |
| `optimism-testnet` | evm | testnet | chain ID (EIP-155) | rpc-mesh | stub answers its own identity: `test_e2e.EndToEnd.test_demo_derives_five_addresses_and_reads_five_balances` | yes |
| `polygon-amoy` | evm | amoy | chain ID (EIP-155); hash of block 0 | rpc-mesh | stub answers its own identity: `test_e2e.EndToEnd.test_demo_derives_five_addresses_and_reads_five_balances` | yes |
| `polygon-mainnet` | evm | mainnet | chain ID (EIP-155); hash of block 0 | rpc-mesh | refused before any socket: `test_tx.Guards.test_mainnet_is_refused_before_any_socket` | yes |
| `polygon-testnet` | evm | testnet | chain ID (EIP-155); hash of block 0 | rpc-mesh | stub answers its own identity: `test_e2e.EndToEnd.test_demo_derives_five_addresses_and_reads_five_balances` | yes |
| `sol-devnet` | solana | devnet | genesis hash | rpc-mesh | real node accepted and confirmed it: `test_sol.Validator.test_transfer_is_accepted_and_the_recipient_is_credited` | weekly (`nodes.yml`) |
| `sol-local` | solana | local | genesis hash | rpc-mesh | stub answers its own identity: `test_e2e.EndToEnd.test_demo_derives_five_addresses_and_reads_five_balances` | yes |
| `sol-mainnet` | solana | mainnet | genesis hash | rpc-mesh | refused before any socket: `test_tx.Guards.test_mainnet_is_refused_before_any_socket` | yes |
| `sol-testnet` | solana | testnet | genesis hash | rpc-mesh | stub answers its own identity: `test_e2e.EndToEnd.test_demo_derives_five_addresses_and_reads_five_balances` | yes |

Notes:

* **Identity** is checked before the first read or write: a Bitcoin-family node
  by its genesis hash and its `chain` name, an EVM node by chain ID (and, where
  the registry records one, its block-0 hash), a Solana node by genesis hash.
  Solana is the one family where the check is UOL's own, because a local
  validator has a genesis no registry can pin (deviations 28).
* **Transport** is rpc-mesh's for every chain: fallback, health, breaker and the
  send that never re-sends. UOL owns the egress rule and the wording.
* **Proven by** names the test. "Real node" means a real `bitcoind`, `anvil` or
  `solana-test-validator` accepted the operation and the test asserts it; "stub"
  means the code path and the identity check are exercised against a stub that
  answers its own identity, which is not the same claim and is not written as one;
  "refused before any socket" means the mainnet guard is asserted with a node that
  would record a connection.
* **In CI** is the column that makes the rest checkable. "yes" means the test runs
  on every push. "nightly" and "weekly" mean it runs on that schedule in
  [`nodes.yml`](https://github.com/simomistralii/uol/blob/main/.github/workflows/nodes.yml), which installs `bitcoind`,
  `anvil` or `solana-test-validator` and runs the named test: a proof on a clock
  rather than a proof that depends on one afternoon when somebody had the binaries.
  "no: needs X" would mean the claim was established by hand and is not re-checked
  at all, and no row says that today. All three jobs have now run and passed on
  2026-12-20: the `bitcoind` and `anvil` proofs in
  [run 50630573563](https://github.com/simomistralii/uol/actions/runs/50630573563)
  and the Solana proof in
  [run 50631163235](https://github.com/simomistralii/uol/actions/runs/50631163235).
  The first Solana run failed, and the test was what was wrong: it reused another
  test's mnemonic as its "unfunded" payer, so the account had lamports when the
  tests ran in order. That is in `tests/test_sol.py` with the reason. Every chain whose row says "stub" has never
  been exercised end to end against a real node of its own family, and the row says
  that rather than leaving it to be inferred from a green table.

## Components

| component | role | pinned at | license |
| --- | --- | --- | --- |
| `rpc-mesh` | node transport: fallback, rotation, health, circuit breaker, quorum, safe send; and `from_registrylab`, the adapter that reads registry-lab's data | `138f90498bc146569890b5ecb8268ab19f7a78eb` | MIT |
| `registry-lab` | chain identity: genesis hashes, chain IDs, network names, each with a pinned citation | `18df3e9e` | MIT |
| `indexer-lab` | history reads: address history and coverage from a local index, for the EVM chains, the Bitcoin family and Solana | `ecd789c33b032fc768613e7c9c405c04be936ec6` | MIT |
| `curvecheck` | curve audit: the thirteen SafeCurves criteria, the X9.62 seed derivation and the cost of the best known attack, run beside `audit(curve)`'s own checks, which must agree with it | `6d75c8cb86bb3250ed8f22be2732ca7ce760fe6a` | MIT |

What stays UOL's own, and is not delegated: the language and its compiler, the
egress rule, the mode system, the mainnet refusal, the sidecar's method surface,
the provenance shape printed to a program, and the wording of every refusal.

Where each component is asked something, it is asked through its own API: the
mesh through `Mesh.call`/`Mesh.send`/`Mesh.quorum`, the registry through
`Registry.chain`/`by_chain_id`/`chains`, the indexer through `Store.history`/
`Store.coverage`/`Store.meta`, curvecheck through `resolve` and `verdict.build`. No component's storage format is read directly.
## Zero-knowledge data and vectors

| data | what it is | from | license | read by |
| --- | --- | --- | --- | --- |
| `tests/vectors/kzg/mainnet-setup.json` | [tau]G2 of Ethereum's mainnet KZG ceremony, a setup a program may declare for `kzg_verify`; never built in | ethereum/consensus-specs `b7568632`, `presets/mainnet/trusted_setups/trusted_setup_4096.json`, `g2_monomial[1]` | CC0 1.0 | `examples/kzg.uol`, the KZG tests |
| `tests/vectors/kzg/verify_kzg_proof.json` | the 122 `verify_kzg_proof` cases, unchanged | ethereum/consensus-spec-tests `bc5c1a7f` (v1.6.0-beta.0 tests), generated by consensus-specs (CC0) | MIT (`tests/vectors/kzg/LICENSE.consensus-spec-tests`) | `crates/uol-core/tests/zk.rs`, `tests/test_zk_bls.py` |
| `tests/vectors/groth16-bls12-381/cubic.json` | a Groth16 key and proof on BLS12-381 in snarkjs's format, made by UOL's own test prover, not by snarkjs | `crates/uol-core/tests/zk.rs`, regenerated and compared by that test | Apache-2.0 (this repository) | `crates/uol-core/tests/zk.rs`, `tests/test_zk_bls.py`, `examples/zk_bls.uol` |

What was checked against what is in `docs/deviations.md` section 138.
