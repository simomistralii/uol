# UOL: Universal One Language

One source file, readable by a person and executable by a machine, for wallets,
nodes and chains. Written in English, French, Arabic or any mix of them, it
parses to **one canonical AST** and runs the same way.

If you want the short version - what it does, what it refuses, what is measured,
what a scheduled machine proves and what is not started - read
[`docs/status.md`](docs/status.md). It is one page.

This is **v0.2.0**. Measured against the original specification, which has seven
phases (0 to 6) and 27 requirements, about **65 %** is implemented and
tested: the language core, the three modes, the security refusals, and signed
writes on three chain families, on test networks only. [`docs/progress.md`](docs/progress.md)
gives the figure phase by phase and requirement by requirement, and counts
nothing that exists only as a documented refusal.

What is here: a Rust lexer, parser, canonical AST, semantic checker and
interpreter; every address decoded in full before it is signed or read; real raw
transactions on regtest, anvil and a Solana validator; PCC certificates for the
arithmetic fragment; zero-knowledge verifiers (Groth16 on BN254 and BLS12-381, EIP-4844's KZG point evaluation under a setup the program declares); agents in a sandbox that keep a memory and propose plans the
program decides to act (`plan`, `act`), that message each other and run in rounds (`send`, `receive`, `schedule`), and the specification's seven crypto agents, written in UOL (`watch`,
`audit_curve`, `detect_attack`, `propose_patch`, `reorg_guardian`,
`scam_detector`, `pqc_migrator`); and the `fmt`/`dbg`/`dap`/`pkg`/`lsp` tooling, with a Python sidecar for every socket and a Rust signer (`k256`,
`ed25519-dalek`) for every secret. Every block the `uol` process frees is wiped
first; on Linux it writes no core file, no other process can read it, and the seeds and shares the signer keeps are in locked memory, out of swap.
Every gap is written down: [`docs/deviations.md`](docs/deviations.md) one decision
at a time, [`docs/limits.md`](docs/limits.md) as a list. Nothing here claims
mainnet readiness: mainnet is refused by chain ID, network name and genesis hash,
and no external audit has been done; constant time is measured by a dudect-style
test (`uol-ct`) and traced under Valgrind's memcheck (`uol-ctgrind`), not proven.

```
$ uol run examples/wallet.en.uol --nodes nodes.toml
UOL wallet demo: one mnemonic, five chains
btc-regtest bcrt1q6rz28mcfaxtmd6v789l9rrlrusdprr9pz3cppk m/84'/1'/0'/0/0
eth-devnet 0x9858EfFD232B4033E47d90003D41EC34EcaEda94 m/44'/60'/0'/0/0
bnb-testnet 0x9858EfFD232B4033E47d90003D41EC34EcaEda94 m/44'/60'/0'/0/0
polygon-amoy 0x9858EfFD232B4033E47d90003D41EC34EcaEda94 m/44'/60'/0'/0/0
sol-devnet HAgk14JpMQLgt6rVgv7cBQFJWFto5Dqxi472uT3DKpqk m/44'/501'/0'/0'
btc-regtest 3.45763863 BTC regtest/finalized via http://127.0.0.1:8332
eth-devnet 9.494146505859544889 ETH devnet/unfinalized via http://127.0.0.1:8545
bnb-testnet 9.494146505859544889 BNB testnet/unfinalized via http://127.0.0.1:8547
polygon-amoy 9.494146505859544889 POL testnet/unfinalized via http://127.0.0.1:8548
sol-devnet 4.02964449 SOL devnet/finalized via http://127.0.0.1:8899
```

The same program in French (`examples/wallet.fr.uol`) and Arabic
(`examples/wallet.ar.uol`) prints exactly the same lines, and `uol ast` prints
byte-identical JSON for all three. A test asserts both.

## Start here

```console
$ cargo build --release
$ ./target/release/uol run examples/wallet.en.uol --nodes nodes.toml
```

A module can also be called from another language in process, with the same
checks and the same error codes: `import uol; uol.load("examples/bindings.uol").add(2, 3)`
returns `5` in Python, `module.Call("add", 2, 3)` returns `int64(5)` in Go, and `uol build
examples/bindings.uol --target js --exports` gives Node an ES module whose `add(2, 3)` is also `5`. See
[`docs/bindings.md`](docs/bindings.md).

A program with no chain, no key and no network can also be compiled instead of run: `--target js`
emits an ES module, `--target wasm` a WebAssembly module for numbers, `--target c` a C11 translation
unit (`examples/c.uol`), `--target rust` one Rust file for `rustc`, `--target java` one Java file for
`javac` (the JVM; it is not Kotlin), `--target oci` a reproducible OCI image of a static Linux
executable. Every target is run in CI and diffed against the interpreter; a construct a target cannot
compile is refused with a code rather than dropped. See [`docs/deviations.md`](docs/deviations.md) sections 30, 31, 124, 139 and 140.

The nodes are local: `bitcoind` in regtest, `anvil`, `solana-test-validator`. No
hosted RPC provider is accepted (`SEC-001`). To bring the whole stack up with one
command, [orchestra-lab](https://github.com/simomistralii/orchestra-lab) starts
Bitcoin Core, geth, a Solana validator, rpc-mesh and indexer-lab; see
[`docs/orchestra.md`](docs/orchestra.md).

## The eleven chains, and what that is worth

Bitcoin (regtest), Litecoin, Dogecoin, Ethereum, BNB, Polygon, Arbitrum,
Optimism, Base, Avalanche, Solana. Every node's identity is checked before the
first read: genesis hash, chain ID or network name, from `registry-lab`, with a
pinned citation for each.

What that proves, exactly: three families have been run against a real node
(`bitcoind` regtest, `anvil`, `solana-test-validator`); the rest are exercised
against stub nodes that answer their own identity. [`docs/PROVENANCE.md`](docs/PROVENANCE.md)
says which is which, line by line. Nothing here claims mainnet readiness: mainnet
is refused by chain ID, by network name, by genesis hash, and for history.

## Read further

| document | what it holds |
| --- | --- |
| [`docs/spec-v1.1.md`](docs/spec-v1.1.md) | the owner's specification with its corrections applied, and the order of work |
| [`docs/progress.md`](docs/progress.md) | how much of the specification is built, measured, and what the specification itself needs corrected |
| [`docs/guide.md`](docs/guide.md) | build, every command, the language today, architecture |
| [`docs/limits.md`](docs/limits.md) | what does not work yet, and what the tests prove |
| [`docs/SPEC.md`](docs/SPEC.md) | the specification and its addenda |
| [`docs/deviations.md`](docs/deviations.md) | every deviation, and why |
| [`docs/PROVENANCE.md`](docs/PROVENANCE.md) | who decides each chain's identity, who carries it, what was proven |
| [`docs/refusals.md`](docs/refusals.md) | all 356 refusal codes, generated from the code |
| [`docs/orchestra.md`](docs/orchestra.md) | the demo stack in one command |
| [`docs/fr/index.md`](docs/fr/index.md) · [`docs/ar/index.md`](docs/ar/index.md) | the essentials in French and Arabic |
| [`docs/changes.md`](docs/changes.md) | how changes are decided, which need review, and the RFC process |
| [`docs/roadmap.md`](docs/roadmap.md) | the decided next pieces of work, with reasons |
| [`docs/benchmarks.md`](docs/benchmarks.md) | the 2x performance claim, measured, with the source |
| [`SECURITY.md`](SECURITY.md) | how to report a vulnerability, and what is in scope |
| [`CHANGELOG.md`](CHANGELOG.md) | what changed in each release |

## License

Apache-2.0, as the specification asks for the compiler and its tooling: the
compiler, the CLI, the runtime and sidecar, `uol-signer`, the bindings, the tools
and the documentation. See [`LICENSE`](LICENSE) and [`NOTICE`](NOTICE).

The standard library stays MIT, as the specification asks: its backends are the
lab repositories vendored under [`vendor/`](vendor/VENDOR.md), each with its own
MIT licence. Releases up to and including 0.2.0 were MIT and stay so.
