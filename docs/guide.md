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
- `UOL-SEC-003`: `mnemonic`, `sign` and `watch` with a mnemonic are refused
  outside a `secure { ... }` block. `watch` with an address is a read and needs
  none.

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
`UOL-MODE-003` (a builtin outside the mode) are refusals, not warnings.

A sign program can also cap what it signs away on a chain in one run:

```
budget "eth-devnet" 3000000000000000   // wei: value and the most it can pay in fees
```

A signature that would pass it is refused with `UOL-SPEND-001` before the
program sees it, and the run stops (`examples/budget.uol`, deviations section
112). The
addendum requirements, including the owner's own wording, are in
[`SPEC.md`](SPEC.md); the phase plan is in [`ROADMAP.md`](../ROADMAP.md).

### Capabilities, per function and per agent

A function or an agent can say what it may do, below what its mode allows:

```
@capability(net.read)
fn funds(address)
  return balance(eth, address)
end

@capability()                    // no effect at all
fn enough(wei, floor)
  return wei >= floor
end

@zone(secure) @capability(entropy, key.derive)
fn fresh_account()               // a secure zone: called only from one
  @secret let phrase = mnemonic(12)
  return derive(phrase, "eth-devnet")
end
```

There are nine capabilities: `net.read`, `net.write`, `wallet.sign`,
`key.derive`, `key.material`, `entropy`, `model`, `agent.spawn` and `fs`; each
builtin needs the ones in the table of `docs/deviations.md` section 134, which
is also the mode table. The checker follows every call and spawn: a function
that needs what it did not list is refused (`UOL-CAP-003`, naming the builtin
and the calls that reach it), and what only the run decides, such as a
computed `raw_rpc` method or the steps of an agent's plan, is refused as it runs
(`UOL-CAP-004`). A capability its mode does not allow is `UOL-CAP-001`. A
function with no `@capability` is bounded by the mode, as before. A
`@zone(secure)` function's body is a secure zone, and it is called only from
`secure { }` or another such function (`UOL-CAP-005`). `uol describe` lists
what each function and agent declares and needs (`examples/capabilities.uol`).

## Chains

Eleven, matching the explorerlab set: `btc`, `ltc`, `doge`, `eth`, `bnb`,
`polygon`, `arbitrum`, `optimism`, `base`, `avalanche`, `sol`. Reads work for
all of them. Writes are proven for three families only (Ethereum on anvil,
Bitcoin on regtest, Solana on a local validator); every other chain refuses a
write with `UOL-CHAIN-002` and says which chains are proven. The per-chain
table, including what was actually run, is in
[`deviations.md`](deviations.md) section 19.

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
| `uol run <file>` | check and execute; `--json` gives one JSON object, including on failure and including the agent lifecycle |
| `uol check <file>` | parse and run the semantic checks, execute nothing; `--json` reports a refusal as JSON too |
| `uol ast <file>` | print the canonical AST as JSON |
| `uol describe <file>` | the program as a machine-readable description (language, nodes, functions, AST) |
| `uol explorer <file> [--out <path>]` | an explorerlab configuration that reads exactly the nodes the program declares; then `explorerlab serve --config <path>` |
| `uol tokens <file>` | the token stream, which is how you see the lexer is language-blind |
| `uol keywords` | the keyword table in every supported language |
| `uol doctor --nodes nodes.toml` | say whether the seeds and shares the signer keeps are in locked memory (out of swap), then ask each configured node what it is |
| `uol audit verify <file>` | recompute a hash-chained audit log written by `--audit-log` |
| `uol sbom <path>` | write a deterministic software bill of materials for the tree |
| `uol certify <file>` | translate the program into `pcc-lab` and write `<file>.proof.json` |
| `uol verify <proof.json>` | re-check a certificate against its source, independently of the run |
| `uol fmt <file>` | print the program in canonical form, in the language it was written in; `--check` reports, `--write` rewrites, `--lang en` translates |
| `uol dbg <file>` | run and print every binding with its line, the program's output, then the agent lifecycle record |
| `uol dbg <file> --break N` | stop before line N (repeat `--break` for more) and take commands: `c`ontinue, `s`tep, `n`ext, `p`rint NAME, `l`ocals, `w`here, `b`reak N, `d`elete N, `q`uit |
| `uol build <file> --target js` | compile a program with no chain to an ES module that runs under `node` |
| `uol build <file> --target wasm --out <path>` | compile the numeric subset to a WebAssembly module |
| `uol build <file> --target c --out <path>` | compile to one C11 translation unit, which you build with `cc` |
| `uol build <file> --target rust --out <path>` | compile to one Rust file with no dependency, which you build with `rustc --edition 2021 -O` |
| `uol build <file> --target java --out <path>` | compile to one Java file (class `UolProgram`, the JDK alone), which you build with `javac` and run with `java`; a JVM target, not Kotlin |
| `uol build <file> --target oci --out <dir>` | build it with the local `rustc` into a static Linux executable and write a reproducible OCI image layout around it (`--out <file>.tar` for one tar that `docker load` reads) |
| `uol build <module> --target js --exports` | compile a module whose functions a host imports (the JavaScript binding) |
| `uol lsp` | the language server, over stdio |
| `uol dap` | the debugger of `uol dbg --break`, driven by an editor over the Debug Adapter Protocol on stdio: breakpoints, stepping, pause, the stack, the names in sight, secrets scrubbed (below) |
| `uol agents --record <file>` | read back the agent runs a previous `uol run --agent-record <file>` wrote |
| `uol run <file> --agent-steps <n>` | cap the steps every agent in the run may use together; a spawn past it is `skipped` with a code |
| `uol run <file> --require-locked-memory` | refuse a `mode sign` program unless the signer's seeds and shares can be kept in locked memory (`UOL-KEY-017`; also `UOL_REQUIRE_MLOCK=1`, see `docs/deviations.md` 129) |
| `uol run <file> --read-only` | refuse every builtin, agent and RPC method that is not a read (see `docs/deviations.md` 34) |
| `uol pkg sign <dir>` | hash every file into a manifest and sign it with Ed25519 and ML-DSA-65; prints the trust line to give users |
| `uol pkg verify <dir> --trust <keys>` | check both signatures against keys you trust, then every file hash; `--strict-pqc` demands the ML-DSA key |
| `uol attest sign <file> --key-file <seed>` | sign an audit log or an SBOM with Ed25519 and ML-DSA-65, into `<file>.sig` |
| `uol attest verify <file> --trust <keys>` | check that file and its `.sig` against keys you trust; `--strict-pqc` demands the ML-DSA key |
| `uol frost deal --chain btc-regtest --threshold K --count N --dir DIR` | a new K-of-N Taproot key (FROST): one secret share file per signer and a public `group.json` with the address |
| `uol frost dkg begin`, then `round2`, then `finish` | the same key with no dealer: each participant runs the three steps on their own machine and compares the printed fingerprint |
| `uol psbt combine <a.psbt> <b.psbt> ... --out PATH` | merge copies of one PSBT signed in parallel; a MuSig2 spend is finished once every partial signature is in |
| `uol frost finalize <group.json> <tx.psbt>` | finish a FROST spend whose shares were combined |
| `uol frost check <share.json>` | check a share against the group's commitment before trusting it |
| `uol frost nonce <share.json> <tx.psbt>` then `uol frost sign <share.json> <tx.psbt>` | one signer's two rounds on a PSBT built with `"frost": group_key`; the last signer finalises it |
| `uol pkg install <dir> --trust <keys> --store <dir>` | verify first, then copy; there is no flag that skips verification |
| `uol run <file> --require-proof` | refuse to run a program that has no certificate next to it |

`uol dap` takes no arguments: the editor sends the program in its launch
request, with `stopOnEntry`, `noDebug` and `nodes` (a `nodes.toml` path) if
wanted. No extension is shipped; an editor that can start a debug adapter as a
program runs it. For VS Code, with any extension that registers a debugger
type for `uol dap` (VS Code itself needs one per type), the launch
configuration is:

```json
{
  "version": "0.2.0",
  "configurations": [
    {
      "type": "uol",
      "request": "launch",
      "name": "Debug this UOL program",
      "program": "${file}",
      "stopOnEntry": false
    }
  ]
}
```

and the debugger type declares `"program": "uol", "args": ["dap"]` as its
adapter. Editors that take a command directly (Neovim's nvim-dap, Emacs's
dape, Helix) set the adapter to `uol dap` and the same launch arguments. A
line with no statement is answered unverified; a refusal stops with reason
`exception`, its code in the description, then the run ends. Values are shown
as `uol dbg` shows them: a secret is `[secret]`, a key handle `KeyHandle`, and
`evaluate` reads one name in sight, never an expression (`docs/deviations.md`
section 137). The protocol is tested by driving the binary (`tests/test_dap.py`);
no editor runs in the tests.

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

let report = spawn double(21)   // {agent, status, steps, output, value, error}
print(report["status"])         // "finished"
print(report["value"])          // 42
```

An agent ends `finished` or `failed`, and a failure is a value rather than an end
to the program: a runaway agent stops at its `budget` with `UOL-AGENT-001`, an
assertion inside the body reports `UOL-RUN-001`, and the caller branches on
`report["status"]`. `uol dbg` prints one line per run, and
`uol run file.uol --agent-record agents.jsonl` appends one JSON object per run -
name, status, steps, code, message, what it printed and what it returned - which
`uol agents --record agents.jsonl` reads back. That is a record, not resumption:
nothing continues a half-finished agent.

An agent can also propose instead of doing: `plan` runs it to hear the steps it
would take, and the program decides whether `act` runs them.

```
mode audit

fn note(line: str) -> int
  print(line)
  return len(line)
end

agent triage(findings: int) mode audit budget 20
  return [{"action": "note", "args": [str(findings) + " finding(s)"]}]
end

let p = plan(spawn triage(2))   // {plan, agent, mode, budget, status, steps, digest, ...}
if p["status"] == "proposed" and len(p["steps"]) <= 3 then
  let r = act(p)                // {plan, agent, status, done, steps, results, output, error}
end
```

A step is an action, one of the program's functions or a builtin that reads,
and its arguments. A proposing agent reads and does not write its memory. `act`
refuses a plan changed after it was proposed (`UOL-AGENT-016`), and a step that
signs or is above the agent's mode (`UOL-AGENT-017`), before the first step
runs; it acts a plan once, runs the steps in order within the agent's budget
(`UOL-AGENT-019` stops it, and nothing after that step runs), and the record has
one entry per step. In French `planifier`/`agir`, in Arabic `خطط`/`نفّذ`
(`docs/deviations.md` section 127).

Agents can talk to each other, and run together in rounds:

```
mode audit

agent counter(start: int) mode audit budget 30
  let n = start
  for m in receive() do        // every message waiting, {from, value}, in order
    n = m["value"]
  end
  send("echo", n + 1)          // to another agent, or to "program"
  return n
end

agent echo() mode audit budget 30
  for m in receive() do
    send("program", m["value"])
  end
  return 0
end

let s = schedule([spawn counter(1), spawn echo()], 3)  // {rounds, messages, agents}
print(s["agents"]["counter"]["status"])                 // finished, stopped, failed, skipped
print(receive())                                        // what the agents sent the program
```

Each round, every agent still running gets one turn, in the order written; what
a round sent is delivered when it ends, so it is read in the next. A message is
a plain value: never a secret, a key handle or a stream (`UOL-AGENT-022`). It
costs its sender one step, a mailbox holds 16 (`UOL-AGENT-024`), and every
message is in the record. An agent's budget covers all its turns: one that runs
out stops (`UOL-AGENT-001`) and the others go on. Agents in mode `sign` take no
part (`UOL-AGENT-025`). There is no clock: to run a schedule every ten minutes,
run the program from cron or a timer. In French `envoyer`/`recevoir`/
`ordonnancer`, in Arabic `أرسل`/`استقبل`/`جدول` (`docs/deviations.md` section 128,
`examples/agent_messages.uol`).

## What the language has

Variables with optional type annotations, `if`/`then`/`else`, `while`, `for ...
in`, functions with `return`, lists, maps, string concatenation, comparison and
boolean operators, `assert`, `secure { ... }` blocks, and `try ... catch err ...
end` (`essayer ... attraper`, `حاول ... التقط`), which binds a refusal to `err`
as a map of `code`, `message` and `line` so the run goes on
(`examples/errors.uol`). A broken rule is never caught: security, mode, secret,
key, capability, entropy, loop invariant and proof refusals go through, and
`try` and `secure` do not mix.

Builtins: `mnemonic`, `derive`, `sign`, `broadcast`, `balance`, `watch`, `quorum`,
`audit`, `address`, `len`, `str`, `int`, `range`, `keys`, `type`, and for
contracts `read_contract`, `events` and `calldata`, which take the function or
event as its Solidity signature, or by name in an ABI (`erc20:balanceOf`, or
`out/Token.json:transfer` for a JSON ABI file), and encode and decode it locally
(`examples/contract.uol`).

Zero-knowledge proofs made elsewhere are verified, offline and in every mode.
`zk_verify(vk, proof, public)` (`vérifier_zk`) takes snarkjs's
`verification_key.json`, `proof.json` and `public.json` as values, on BN254
(`"curve": "bn128"`) or BLS12-381 (`"bls12381"`); any other curve is
`UOL-ZK-003` (`examples/zk.uol`, `examples/zk_bls.uol`).
`kzg_verify(setup, commitment, z, y, proof[, versioned_hash])` (`vérifier_kzg`)
is EIP-4844's point evaluation, in its byte formats (48-byte compressed G1
points, 32-byte big-endian field elements, all `0x` hex). KZG rests on a
trusted setup, and the program declares it as its first argument, like a
verifying key: `{"protocol": "kzg", "tau_g2": "0x..."}`. UOL builds none in, and
`uol check` refuses a call that names none (`UOL-ZK-005`). The mainnet
ceremony's value is `tests/vectors/kzg/mainnet-setup.json`, with its source
(`examples/kzg.uol`, deviations section 138).

The specification's dotted constructors are accepted as sugar: `Node.rpc(url)`
(after `node eth =` or `let eth =`), `EntropySource.hardware()` (and
`seed_file`, `deterministic`) on a line of its own, `Wallet.from_mnemonic(phrase,
chain)` and `KeyHandle.software_export(handle)` are read as `node eth =
rpc(url)`, `entropy hardware`, `derive(phrase, chain)` and
`software_export(handle)`, in French (`Nœud`, `SourceEntropie`,
`Portefeuille.depuis_mnémonique`) and Arabic (`عقدة`, `مصدر_العشوائية`,
`محفظة.من_عبارة`) too. `uol ast` cannot tell the spellings apart and `uol fmt`
prints the canonical one (`examples/dotted.uol`). Any other `x.f(...)` is
refused: UOL has no method calls.

Besides `Int`, `Float`, `Str`, `Bool`, `List`, `Map` and `Node`, five declared
types are checked with their contents: `Hash` and `GenesisHash` (32 bytes of
hex), `Finality` (`pending`, `confirmed(n)`, `safe`, `finalized`,
`unfinalized`, `rooted`), `Network` (`mainnet`, `testnet`, `regtest`, `devnet`
or a network a chain names, such as `amoy`) and `Amount` (an Int that is not
negative, or digits with at most one point; never a Float). A wrong value is
`UOL-TYPE-003` (`examples/typed_values.uol`).

Four more carry a decision each (deviations section 136). `ChainId` is a chain
key a node may name (`"btc-regtest"`, never the EVM number). `Signature` is the
map `sign` returns: a signed transaction or PSBT, or a message signature whose
`signature` has its `scheme`'s form. `FeeRate` is a value with its unit,
`{"value": "12.5", "unit": "sat/vB"}`, with `sat/vB`, `gwei/gas`, `wei/gas`,
`microlamports/cu` or `lamports/signature`; a bare number is refused. And an
address can be bound to a chain, checked by the rules every builtin applies to
an address:

```
fn pay(to: Address[eth-sepolia]) -> Str
  return "paying " + to
end
let change: Address[btc-regtest] = "bcrt1qcr8te4kr609gcawutmrza0j4xv80jy8zeqchgx"
```

A Bitcoin regtest address given to `Address[btc-mainnet]`, or an EVM address
with a wrong EIP-55 checksum, is `UOL-TYPE-003` with the address check's own
code in the message (`examples/typed_addresses.uol`). Such a program runs in
the interpreter only: the compiled targets refuse it (`UOL-CODEGEN-036`).

A node may declare what a program is allowed to ask it, and a run may be
read-only:

```
node eth = rpc("http://127.0.0.1:8545") chain "eth" network "devnet" allow "eth_getBalance", "eth_call"
```

Both halves are opt-in while RFC 0001 is in Discussion: a node with no `allow`
clause behaves as it always has, and `--read-only` is off unless asked for.

## Other ways to run the same program

| what | how |
| --- | --- |
| interpreted | `uol run program.uol` |
| native | `uol build program.uol --target c --out program.c && cc -O2 -o program program.c` |
| JavaScript | `uol build program.uol --target js --out program.mjs && node program.mjs` |
| Rust | `uol build program.uol --target rust --out program.rs && rustc --edition 2021 -O program.rs` |
| Java (the JVM) | `uol build program.uol --target java --out program.java && javac -d classes program.java && java -cp classes UolProgram` |
| a container (OCI) | `uol build program.uol --target oci --out program.tar && docker load -i program.tar && docker run --rm --network none uol-program` |
| WebAssembly (numbers) | `uol build program.uol --target wasm --out program.wasm`, instantiated by your host |
| from Python | `import uol; uol.load("program.uol").my_fn(2, 3)` (see `docs/bindings.md`) |
| from JavaScript | `uol build module.uol --target js --exports --out module.mjs`, then `import { my_fn }` |

Each compiled target is executed in CI and diffed against the interpreter, and the
2x performance claim is measured in [`benchmarks.md`](benchmarks.md).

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

A text payload is a message, signed the way the chain's own wallets sign and
check one: EIP-191 `personal_sign` on EVM chains, BIP-137 on Bitcoin, the
Solana SDK's off-chain message format on Solana. It is never signed as a bare
digest, which could be a transaction's hash.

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
| `sidecar/uol_audit.py` | the `audit(curve)` report: parameters, primality, embedding degree, rho cost, checked against the vendored curvecheck, whose SafeCurves criteria it adds |
| `sidecar/uol_tx.py` | RLP, EIP-1559 construction, local signing, broadcast with the mainnet guard |
| `sidecar/uol_btc.py` | Bitcoin P2WPKH construction, BIP-143 signatures, regtest broadcast |
| `sidecar/uol_labs.py` | adapters to the published labs, with the disagreement check |
| `sidecar/uol_sidecar.py` | JSON-RPC server over stdio (also `--http 127.0.0.1:PORT`) |
| `scripts/mocknode.py` | deterministic stub nodes for the demo and the tests |
| `docs/phase0-spec.md` | the canonical specification: grammar, types, chain and node model, agents, certificates |
| `docs/deviations.md` | every place this build departs from the specification, and why |
