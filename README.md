# UOL: Universal One Language

One source file, readable by a person and executable by a machine, for wallets,
nodes and chains. Written in English, French, Arabic or any mix of them, it
parses to **one canonical AST** and runs the same way.

This is **v0.2.0**. All five phases of the specification are implemented to the
depth [`docs/deviations.md`](docs/deviations.md) records, which is where the gaps
are written down one by one: a Rust lexer, parser, canonical AST, semantic
checker and interpreter, real raw transactions on regtest, anvil and a Solana
validator, PCC certificates, agents, and the `fmt`/`dbg`/`pkg` tooling, with a
Python sidecar for everything that touches a key or a socket. What is *not* built
is listed in [What does not work yet](#what-does-not-work-yet), and nothing here
claims mainnet readiness: mainnet is refused by chain ID, network name and
genesis hash.

```
$ uol run examples/wallet.en.uol --nodes nodes.toml
UOL wallet demo: one mnemonic, five chains
btc bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu m/84'/0'/0'/0/0
eth 0x9858EfFD232B4033E47d90003D41EC34EcaEda94 m/44'/60'/0'/0/0
bnb 0x9858EfFD232B4033E47d90003D41EC34EcaEda94 m/44'/60'/0'/0/0
polygon 0x9858EfFD232B4033E47d90003D41EC34EcaEda94 m/44'/60'/0'/0/0
sol HAgk14JpMQLgt6rVgv7cBQFJWFto5Dqxi472uT3DKpqk m/44'/501'/0'/0'
btc 4.8003945 BTC regtest/rooted via http://127.0.0.1:8332
eth 9.494146505859544889 ETH devnet/unfinalized via http://127.0.0.1:8545
bnb 9.494146505859544889 BNB devnet/unfinalized via http://127.0.0.1:8547
polygon 9.494146505859544889 POL devnet/unfinalized via http://127.0.0.1:8548
sol 4.02964449 SOL devnet/finalized via http://127.0.0.1:8899
```

The same program in French (`examples/wallet.fr.uol`) and Arabic
(`examples/wallet.ar.uol`) prints exactly the same lines, and `uol ast` prints
byte-identical JSON for all three. A test asserts both.

## What runs what, and what proves it

`docs/PROVENANCE.md` has two tables: for every chain, who decides what it is and
who carries its bytes; and for every vendored component, its job and its pinned
commit. The "proven against" column says "stub only" where a stub is all that
ran.

## Execution modes

Every program declares what it is allowed to do, and the compiler enforces it:

```
mode read    // may read the network; may not sign, may not broadcast
mode sign    // may read, sign and broadcast
mode audit   // no network, no signing: runnable on an air-gapped machine
```

`UOL-MODE-001` (no mode declared), `UOL-MODE-002` (unknown mode) and
`UOL-MODE-003` (a builtin outside the mode) are refusals, not warnings. The
addendum requirements, including the owner's own wording, are in
[`docs/SPEC.md`](docs/SPEC.md); the phase plan is in [`ROADMAP.md`](ROADMAP.md).

## The idea

Three things make this more than a parser exercise.

**The language is one language.** Keywords and builtin names are localized
through a table (`LET` is `let`, `soit`, `ليكن`), and the table is global, so a
single file can switch languages mid-block. Nothing downstream sees the
difference: the AST is canonical, and `uol tokens` shows French keywords
arriving as `Kw("NODE")`.

**Refusals are part of the language.** Three checks are not warnings:

- `UOL-SEC-001`: a hosted RPC provider (Infura, Alchemy, Etherscan, QuickNode,
  Blockstream, Solscan and friends) or any host that is not loopback or private
  is refused at check time. A node is something you run.
- `UOL-SEC-002`: `broadcast` refuses a value that was not signed locally by
  `sign(...)` in this same program.
- `UOL-SEC-003`: `mnemonic`, `sign` and `watch` are refused outside a
  `secure { ... }` block.

```
$ uol run examples/refused/third-party-endpoint.uol
2:1: UOL-SEC-001: string "https://mainnet.infura.io/v3/..." names the hosted provider "infura", which UOL refuses
  hint: point the program at your own node, e.g. rpc("http://127.0.0.1:8545")
```

**Provenance is printed, not implied.** Every balance carries the endpoint that
answered and the endpoints that failed before it, and the fallback order is in
the output rather than in a log file you will never read.

## Build and run

Requires Rust (1.75+) and Python 3.10+. No third-party Python package.

```bash
cargo build --release

# a stub that answers the exact RPC methods UOL calls, so the demo is
# reproducible without Bitcoin Core, Geth or a Solana validator
python3 scripts/mocknode.py &

./target/release/uol run examples/wallet.en.uol --nodes nodes.toml
./target/release/uol run examples/wallet.fr.uol --nodes nodes.toml
./target/release/uol run examples/wallet.ar.uol --nodes nodes.toml
```

Against real nodes, edit `nodes.toml` (the ports are already the standard ones)
and run the same command. Nothing in the language or the sidecar knows whether
the endpoint is a mock or a real node.

```bash
cargo test                                   # 17 core tests
python3 -m unittest discover -s tests        # 165 sidecar, crypto, pcc, pkg, indexer, tx and end-to-end tests
python3 -m pip install -r requirements.lock  # optional: the published labs
```

## Commands

| command | what it does |
| --- | --- |
| `uol run <file>` | check and execute; `--json` for machine-readable output |
| `uol check <file>` | parse and run the semantic checks, execute nothing |
| `uol ast <file>` | print the canonical AST as JSON |
| `uol describe <file>` | the program as a machine-readable description (language, nodes, functions, AST) |
| `uol tokens <file>` | the token stream, which is how you see the lexer is language-blind |
| `uol keywords` | the keyword table in every supported language |
| `uol doctor --nodes nodes.toml` | ask each configured node what it is |
| `uol audit verify <file>` | recompute a hash-chained audit log written by `--audit-log` |
| `uol certify <file>` | translate the program into `pcc-lab` and write `<file>.proof.json` |
| `uol verify <proof.json>` | re-check a certificate against its source, independently of the run |
| `uol fmt <file>` | print the program in canonical form, in the language it was written in; `--check` reports, `--write` rewrites, `--lang en` translates |
| `uol dbg <file>` | run and print every binding with its line, then the program's output |
| `uol pkg sign <dir>` | hash every file into a manifest and sign it with Ed25519 |
| `uol pkg verify <dir> --trust <keys>` | check the signature against a key you trust, then every file hash |
| `uol pkg install <dir> --trust <keys> --store <dir>` | verify first, then copy; there is no flag that skips verification |
| `uol run <file> --require-proof` | refuse to run a program that has no certificate next to it |

A loop that is meant to be certified carries its induction hypothesis and its
decreasing measure, and the interpreter checks both while it runs:

```
while i < 3 invariant total == i * 2 and i <= 3 variant 3 - i do
  i = i + 1
  total = total + 2
end
```

`agent` declares a sandboxed body and `spawn` runs it:

```
mode read

agent double(n: int) budget 20
  let d = n + n
  print(d)
  return d
end

let report = spawn double(21)   // {agent, steps, output, value}
print(report["value"])          // 42
```

## What the language has

Variables with optional type annotations, `if`/`then`/`else`, `while`, `for ...
in`, functions with `return`, lists, maps, string concatenation, comparison and
boolean operators, `assert`, and `secure { ... }` blocks.

Builtins: `mnemonic`, `derive`, `sign`, `broadcast`, `balance`, `watch`,
`audit`, `address`, `len`, `str`, `int`, `range`, `keys`, `type`.

```
secure {
  let phrase = mnemonic(12)
  let acct = derive(phrase, "eth")
  print(acct["address"])
  let sig = sign(phrase, "eth", "deadbeef")
  let out = broadcast(eth, sig)
  print(out["broadcast"])      // false: see below
}
```

## Chains

Eleven, matching the explorerlab set: `btc`, `ltc`, `doge`, `eth`, `bnb`,
`polygon`, `arbitrum`, `optimism`, `base`, `avalanche`, `sol`. Reads work for
all of them. Writes are proven for three families only (Ethereum on anvil,
Bitcoin on regtest, Solana on a local validator); every other chain refuses a
write with `UOL-CHAIN-002` and says which chains are proven. The per-chain
table, including what was actually run, is in
[`docs/deviations.md`](docs/deviations.md) section 19.

## Architecture

```
  source (.uol, any language)
        |
        v
  [ uol-core: lexer -> parser -> canonical AST -> semantic checks -> interpreter ]
        |                                                   |
        |  no key material, no sockets                      | JSON-RPC over stdio
        v                                                   v
  [ uol-cli ]                                   [ sidecar: crypto + node client ]
                                                            |
                                                            v
                                                  [ your nodes: 127.0.0.1 ]
```

The split is deliberate. The compiler core can be audited without ever seeing a
private key, and the node policy lives in one place (`sidecar/uol_rpc.py`), where
it is enforced again on every call, not only at compile time.

| path | what it is |
| --- | --- |
| `crates/uol-core` | lexer, parser, AST, semantic checks, interpreter |
| `crates/uol-cli` | the `uol` binary |
| `sidecar/uol_crypto.py` | BIP-39/32/44/84, SLIP-0010, secp256k1, ed25519, keccak-256, RIPEMD-160, base58, bech32, EIP-55 |
| `sidecar/uol_rpc.py` | node client: egress allowlist, sequential fallback, provenance |
| `sidecar/uol_audit.py` | the `audit(curve)` report: parameters, primality, embedding degree, rho cost |
| `sidecar/uol_tx.py` | RLP, EIP-1559 construction, local signing, broadcast with the mainnet guard |
| `sidecar/uol_btc.py` | Bitcoin P2WPKH construction, BIP-143 signatures, regtest broadcast |
| `sidecar/uol_labs.py` | adapters to the published labs, with the disagreement check |
| `sidecar/uol_sidecar.py` | JSON-RPC server over stdio (also `--http 127.0.0.1:PORT`) |
| `scripts/mocknode.py` | deterministic stub nodes for the demo and the tests |
| `docs/phase0-spec.md` | the canonical specification: grammar, types, chain and node model, agents, certificates |
| `docs/deviations.md` | every place this build departs from the specification, and why |

## What does not work yet

Read this before believing anything above.

- **History comes from a local indexer.** `UOL_INDEXER_DB` points at the SQLite
  file indexer-lab wrote from your own nodes; UOL reads it, read-only, and never
  runs a sync. It covers the EVM chains, the Bitcoin family and Solana; a family
  indexer-lab does not index is refused with `UOL-HIST-001` naming the ones it
  does, an index bound to a different chain or family is `UOL-HIST-003`, and
  mainnet history is refused like everything else. "No transactions" and "not
  indexed" never look the same.
- **`uol pkg` has no registry.** It signs, verifies and installs from a local
  directory into a local store. There is no fetch, no dependency resolution and
  no version solver: those are refused with `UOL-PKG-011/012`, not silently
  skipped. A signature is only accepted from a key listed in the trust file you
  pass; a key carried inside the package proves nothing and is refused.
- **The tooling is thin.** `uol fmt`, `uol dbg` and `uol pkg` exist. `uol dbg` is a
  trace, not a debugger: no breakpoints, no stepping, no pause. There is no LSP
  or package manager, and no WASM/JS, Kotlin, Swift, C or OCI codegen.
- **The formatter keeps your language, and your comments.** Comments are kept
  (the lexer carries them as trivia and the printer puts each one back: a comment
  on its own line above the next statement, a trailing comment at the end of its
  line, a header block at the top), and `uol fmt` refuses to write if a comment
  would be lost (`UOL-FMT-003`). Each construct is printed with the keyword its
  author wrote, so a French file formats as French, an Arabic file as Arabic, and
  a file that mixes all three keeps every construct in the language it was
  written in. The canonical AST stays language-free, so `uol ast` still prints
  the same JSON for all three. `--lang en` is there when you want to translate a
  file to the English surface on purpose.
- **Agents are one construct, not a runtime.** `agent` + `spawn` give a real
  sandbox (own scope, own output buffer, step budget, mode ceiling, no secrets
  from outside, no nesting) but there is no scheduling, no persistence, no
  inter-agent messaging and no self-modification. The lifecycle the
  specification describes (`plan`, `act`, `memory`) is not implemented.
- **PCC is demonstration-grade.** `certify` proves the arithmetic fragment
  (integers, comparisons, assignments, `if`/`else`, `assert`, `print` of an
  integer, calls to functions whose body is a pure computation, and loops with
  an `invariant` and a `variant`) with Farkas certificates from `pcc-lab`. It is
  not Coq and not Lean. Strings, collections, the builtins that touch keys or
  the network, `node`/`secure`/`entropy` declarations and a loop missing its
  invariant or variant are refused with `UOL-PROOF-002` and the line, never
  silently dropped from the proof. `docs/deviations.md` section 22 lists every
  construct with its status: proved, or refused by name.
- **Transaction assembly covers EVM and Bitcoin.** `sign` with a transaction map
  builds and signs a real EIP-1559 transaction, and `broadcast` sends it: a test
  starts anvil, sends the transaction and requires a mined receipt. Bitcoin
  P2WPKH spends are built with BIP-143 signatures and proven the same way
  against `bitcoind -regtest`: the node accepts the transaction, mines it, and
  the locally computed txid matches the node's. Solana is a single-signer
  transfer, proven on `solana-test-validator` (accepted, confirmed, recipient
  balance checked). Mainnet is refused by chain id (EVM), by the node's own
  `chain` field (Bitcoin) and by genesis hash (Solana) inside the sidecar.
- **No real chain has been touched by this repository's tests.** The end-to-end
  demo runs against `scripts/mocknode.py`. The RPC methods are the ones real
  nodes serve (`eth_getBalance`, `scantxoutset`, `getBalance`), so pointing at a
  real node is a config change, but it is unproven here and the README will not
  pretend otherwise.
- **The sidecar's crypto is pure Python.** It is correct against published
  vectors and it is not constant-time. Do not sign real funds with it.
- **The labs are wired through the index, not vendored.** `requirements.lock`
  pins `hd-wallet-lab`, `chainlab`, `watchlab`, `np-hard-lab`, `ecdlp-lab` and
  `pcc-lab`. Derivation runs through `hd-wallet-lab` and, when it is installed,
  the built-in implementation runs too: a disagreement between them is an error,
  never a tie-break. `curvecheck` is **not published on PyPI**, so the curve
  audit stays local. Without the packages installed the sidecar still works and
  reports `backend: "uol builtin"`.

## Tests, and what they prove

- 56 Rust tests: the AST equality across the three languages, code-switching in
  one file, bidi control characters, every refusal, arithmetic, loops,
  recursion, string and list behaviour, and that the canonical AST carries no
  source-language traces.
- 40 crypto tests: BIP-39 Trezor vector, BIP-32 vector 1 (five paths), BIP-84
  address vector, SLIP-0010 vector 1, RFC 8032 ed25519 vector 1, ECDSA
  signatures verified against their own public key, RFC 6979 determinism and
  low-s normalisation, keccak-256 and RIPEMD-160 known answers.
- 21 sidecar tests: the JSON-RPC protocol, bad input survival, egress refusals,
  fallback ordering, and that a derived private key never crosses the boundary.
- 25 end-to-end tests: the demo in three languages, the chain table, the
  fallback visible in output, every refusal, the audit log, `--airgap`, and
  `--require-proof` both refusing an uncertified program and running a
  certified one.
- 12 transaction tests and 5 Solana tests: RLP encoding, the mainnet refusal,
  the "not implemented" refusal for chains without a proven writer, and real
  devnet runs that require anvil, `bitcoind -regtest` and
  `solana-test-validator` to accept and mine the signed transactions.
- 21 PCC tests: the translation, the certificate, verification, a tampered
  certificate, a false assertion that must not certify, loops with a correct
  invariant (certifies), a wrong one (fails and names the verification
  condition) and none at all (refused with the syntax to add), pure-call
  inlining, and each refusal.

The addresses in the demo are checked against published vectors: the Bitcoin
address is the BIP-84 test vector for that mnemonic, and the Ethereum address is
the well-known first account of the `test ... junk` mnemonic.

## License

MIT. See [LICENSE](LICENSE).
