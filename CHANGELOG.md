# Changelog

## 0.2.0 (20 December 2026)

Everything below landed after v0.1.0, which was Phases 0 and 1 only. v0.1.0 had
no packages, no chain-family rule, no vendored labs and no history read; this
release has all four, plus Phases 2 to 5.

### Added

- **Real raw transactions.** EVM EIP-1559, Bitcoin PSBT-style P2WPKH and Solana
  transfers, signed locally, proven by a real node accepting and mining them:
  `bitcoind` regtest, `anvil`, `solana-test-validator`. Writes are refused by name
  (`UOL-CHAIN-002`) on every chain where no real node ran.
- **The chain-family rule.** A chain key is a family plus a network (`btc-regtest`,
  `polygon-amoy`). A bare family name is refused (`UOL-CHAIN-005`) because
  "bitcoin" with no network is how someone signs on mainnet by accident.
- **Vendored labs, read through their own APIs.** `rpc-mesh` for node transport
  (fallback, health, breaker, quorum, a send that never re-sends), `registry-lab`
  for chain identity (genesis hash, chain ID, network name, each with a pinned
  citation), `indexer-lab` for address history. UOL does not read their storage
  formats and does not keep a second copy of their data.
- **Every chain identity is checked** before the first read or write, against the
  vendored registry: eleven chains, six of them with a testnet identity that was
  added to registry-lab for this release.
- **PCC** (`uol certify`, `uol verify`, `--require-proof`, loop `invariant` and
  `variant`, pure-call inlining).
- **Agents**: `agent` and `spawn`, with a real sandbox (own scope, own output,
  step budget, mode ceiling, no secrets from outside, no nesting).
- **`uol fmt`**: comment-preserving and language-preserving; it refuses to write
  if a comment would be lost.
- **`uol dbg`**: a trace of a run.
- **`uol pkg`**: Ed25519 verification, a signed manifest, and a caller-supplied
  trust file.
- **`raw_rpc`**, the escape hatch, and **`history`**, the indexer read, as
  language builtins in all three shipped languages.
- `docs/PROVENANCE.md`: two tables, one per chain and one per component, with
  what each was actually proven against.

### Changed

- The sidecar's own fallback loop is gone; every node call goes through rpc-mesh.
  Broadcasts use its safe send.
- The mainnet guard reads registry-lab instead of a hand-kept set of chain IDs.
  The old set stopped at 1, 56 and 137, so arbitrum, optimism, base and avalanche
  were never in it.
- `registry-lab` is pinned at `18df3e9e` (five testnet identities added for UOL,
  plus the Python 3.14 closed-pipe fix), `indexer-lab` at `7f336e7` (the Bitcoin
  family and Solana beside the EVM chains).

### Refused, by design and by code

Mainnet, in every direction: by chain ID, by the node's own network name, by
genesis hash, and for history. A chain key the registry cannot identify
(`UOL-CHAIN-004`), a node whose identity contradicts the key (`UOL-NET-004`), a
node call with no chain (`UOL-RPC-011`), a hosted RPC endpoint (`SEC-001`/`002`),
`raw_rpc` in audit mode (`UOL-MODE-003`), a package with no trusted key
(`UOL-PKG-*`), and every unimplemented type (`UOL-TYPE-002`).

### Not started

A registry for `uol pkg` (no fetch, no dependency resolution, no version solver),
code generation for Kotlin, Swift, Rust or OCI (they refuse by name; JS,
WebAssembly and C emit code, which landed after this release), a debugger with
breakpoints, a scheduler or persistence for agents, and a registry of chain
identities that UOL maintains itself. `uol lsp` exists and speaks the protocol;
it has no completion, rename or code actions.

## 0.1.0

Phases 0 and 1: lexer, parser, one canonical AST across English, French and
Arabic, semantic checker, interpreter, the mode system, `@secret`, declared
entropy, and derivation that matches the published BIP-39/BIP-84/SLIP-0010
vectors. 73 tests.
