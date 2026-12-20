# Guide

How to build UOL, what every command does, what the language has today, and how the pieces fit.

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

## Chains

Eleven, matching the explorerlab set: `btc`, `ltc`, `doge`, `eth`, `bnb`,
`polygon`, `arbitrum`, `optimism`, `base`, `avalanche`, `sol`. Reads work for
all of them. Writes are proven for three families only (Ethereum on anvil,
Bitcoin on regtest, Solana on a local validator); every other chain refuses a
write with `UOL-CHAIN-002` and says which chains are proven. The per-chain
table, including what was actually run, is in
[`docs/deviations.md`](docs/deviations.md) section 19.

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
