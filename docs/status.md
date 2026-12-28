# UOL in one page

A stranger deciding whether to trust this project should not have to read a
specification, a roadmap, a limits page, a deviations log, a provenance table, a
benchmark report and a refusal index to find out what it does. This page is that
answer, short, and it says which page holds the evidence for each claim.

## What it is

UOL is a small language with three human surfaces - English, French and Arabic -
one canonical AST, and a compiler that runs a program the same way whether it is
interpreted or built for JavaScript, WebAssembly, C, Rust or Java, or packed as an OCI image. It exists to make one kind
of program readable and safe to write: the kind that holds a key and talks to a
chain. Programs are written in a mode - `read`, `sign` or `audit` - and the
compiler enforces the mode rather than trusting the program.

## What it does today

| you can | how |
| --- | --- |
| run a program | `uol run file.uol` - interpreter, with the mode system, `@secret`, declared entropy, agents with budgets that propose plans the program decides to act (`plan`, `act`), send each other messages and run together in rounds (`send`, `receive`, `schedule`) |
| build one | `uol build file.uol --target js\|wasm\|c\|rust\|java\|oci` - Rust and Java cover the whole fragment with no chain and JavaScript nearly all of it; C covers numbers, strings, lists, loops and printing; WebAssembly covers integers, booleans and functions of them; `oci` links the Rust target into a static Linux executable in a reproducible container image |
| call it from another language | Python, JavaScript and Go bindings over the C ABI |
| read a chain | eleven chains across three families, each identity checked against a pinned registry before the first read |
| browse what it reads | `uol explorer file.uol` - an explorerlab configuration that reads exactly the nodes the program declares, with no key and no credential in it |
| sign and send | EVM EIP-1559, Bitcoin P2WPKH, Solana transfer - each proven by a real node accepting the transaction |
| trust an address | every address decoded in full before it is signed or read: checksum, network, type (`UOL-ADDR-*`) |
| prove a program | `uol certify` / `uol verify` over the arithmetic fragment, with Farkas certificates |
| hold a key | seeds and FROST shares stay in `uol-signer` behind a handle, in locked memory on Linux (out of swap and core files; `uol doctor` says whether it could be locked, `--require-locked-memory` refuses to sign without it); every freed block is wiped |
| keep an audit trail | a hash-chained log of every key access, sign, broadcast and node call, with an independent verifier |
| work on it | `uol fmt`, `uol dbg` (a trace, or breakpoints and stepping with `--break`), `uol dap` (the same debugger in an editor, over the Debug Adapter Protocol), `uol pkg` (signed local packages), `uol lsp` (diagnostics, formatting, hover, in the document's language), `uol agents` (read back an agent record) |

Every one of those is tested on every push. The suite is 179 Rust tests, 8 ABI
tests and 937 Python tests; `python tools/counts.py --check` compares that
sentence with the tests that exist.

## What it refuses, and why

Refusals are the design, not the gaps. There are 356 of them, each with a code
and a message, and [`docs/refusals.md`](refusals.md) is generated from the code
so the list cannot drift.

- **Mainnet, in every direction.** By chain id, by the node's own network name,
  by genesis hash, and for history. A bare family name (`bitcoin`, not
  `btc-regtest`) is refused because that is how someone signs on mainnet by
  accident. No claim of mainnet readiness is made anywhere, and none is planned
  until the owner asks.
- **Writes on a chain no real node proved.** A write is refused by name on any
  chain where a node has not accepted a transaction in CI.
- **Programs the targets cannot express.** A map in C, an invariant loop in
  WebAssembly, Kotlin and Swift, an unknown target: each is refused at build with
  a code, never compiled into something that behaves differently.
- **Anything that would make output depend on how you ran it.** The interpreter's
  runtime refusals - division by zero, an index outside a list, a loop invariant
  that breaks, a variant that does not decrease - are emitted by the compiled
  targets with the same codes. A test runs the smallest program for each code
  through the interpreter, the C binary and node and compares exit status, code
  and output.
- **What it has not built.** No registry for `uol pkg`, no conditional
  breakpoints or watchpoints in the debugger, no scheduler for agents (a run
  leaves a terminal record you can read back, but nothing resumes an unfinished
  agent), no Kotlin or Swift codegen, no mainnet, no claim that PCC is a real
  verifier.

## What is measured

- **Speed.** The specification promises a compiled program stays within 2x of
  hand-written code. Measured, the worst case is **1.07x**
  ([`docs/benchmarks.md`](benchmarks.md), with the programs and the numbers).
- **Reproducible builds.** Two builds of the same commit hash identically, and
  the SBOM is deterministic; CI diffs it.
- **Test counts, refusal counts, the target table and the provenance rows** are
  each compared with the code by a test, so a hand-typed number cannot drift.
- **Target parity.** A generated program, run through the interpreter and the
  C, JavaScript, Rust and Java targets, has to behave identically: same exit status, same code, same
  output. 40 cases on every push, 1500 a week, and a divergence is shrunk to a
  permanent case ([`fuzz.md`](fuzz.md)).
- **Constant time, measured and traced, not proven.** A dudect-style timing
  test of every secret operation runs weekly (`uol-ct`); a ctgrind-style check
  runs on every push (`tools/ctgrind.py`): under Valgrind's memcheck, with the
  secret marked undefined, `uol-signer`'s own code takes no branch and reads no
  memory at an index that depends on a secret, and two leaky controls prove the
  check sees one. The branches it finds in `k256`'s ECDSA and BIP-340 signing,
  on whether a nonce is valid and on the published signature, are judged and
  suppressed line by line; it cannot see instructions whose time depends on
  their operands ([`deviations.md`](deviations.md) sections 63 and 130).
- **Parsers do not crash.** Every reader of outside bytes (PSBT, transactions,
  merkle blocks, RLP, trie nodes, bytecode, addresses, mnemonics) reads an input
  or refuses it. 250 mutated and generated inputs per parser on every push,
  20 000 a week ([`fuzz.md`](fuzz.md)).
- **Coverage-guided fuzzing, without a fuzzing library.** UOL's Rust readers of
  untrusted input (the lexer and parser, `uol fmt`, the language server, the C
  ABI, addresses, `nodes.toml`, the signer's protocol and texts, SLIP-39,
  post-quantum boxes, the light client's JSON) are fuzzed with LLVM's
  coverage counters on stable rustc and a loop of UOL's own, four minutes per
  target a week. It found an abort in the language server and four ways `uol fmt`
  printed a different program than it read, all fixed with tests; it has no
  sanitizer (ASan needs nightly) ([`deviations.md`](deviations.md) section 131).

## What a scheduled machine proves

Three things cannot be proven on a laptop, so a scheduled workflow proves them
and the table says so ([`docs/PROVENANCE.md`](PROVENANCE.md)):

| proof | when it runs | what it shows |
| --- | --- | --- |
| `anvil` (EVM) | nightly | a signed EIP-1559 transaction is accepted, mined, and its receipt read back |
| `bitcoind -regtest` | nightly | a signed P2WPKH transaction is accepted, mined, and its txid matches the node's |
| `solana-test-validator` | weekly | a signed transfer lands and the recipient balance changes |

A row that says nightly or weekly is a run that exists; before the workflow
existed those rows said "no" and three of them were claiming proofs their tests
were skipping.

## How much of the specification that is

About 65 %, measured requirement by requirement in
[`progress.md`](progress.md), which also lists what the specification itself
needs corrected.

## What is not started

Mainnet. A registry for `uol pkg`. Conditional breakpoints and watchpoints
(`uol dbg --break` and `uol dap` have line breakpoints and stepping). A clock,
concurrency or durable queues for agents (`schedule` runs agents in rounds, in
one process, with messages between rounds; a timer is the host's). Code generation for Kotlin or
Swift (OCI images are built, of the Rust target, for the host's Linux architecture only). ZK circuits are recognised as a type name and refused, not implemented;
only proofs made elsewhere are verified (Groth16 on BN254 and BLS12-381, KZG
point evaluation under a declared setup)
(MuSig2, FROST, with a dealer or a distributed key generation, and Shamir
backups are built). Post-quantum signatures sign
packages, audit logs and SBOMs only (ML-DSA-65 beside Ed25519); no chain UOL
talks to accepts one for a transaction.

## How to check any of this yourself

```sh
cargo test                                  # the Rust core and the ABI
python3 -m unittest discover -s tests       # the language, the targets, the chains
python3 tools/refusals.py --check           # the refusal index matches the code
python3 tools/counts.py --check             # the numbers on the pages match the tests
python3 tools/targets.py --check            # the target table matches `uol build`
python3 tools/ctgrind.py                    # no branch or index on a secret (needs valgrind)
python3 fuzz/run.py --cases 40              # the differential sweep, small and seeded
python3 fuzz/parsers.py --cases 300         # every parser reads or refuses, seeded
python3 tools/covfuzz.py --seconds 30       # coverage-guided, every Rust reader (needs no nightly)
```

The pages behind this one, in the order a sceptic should read them:
[`limits.md`](limits.md) (what does not work), [`PROVENANCE.md`](PROVENANCE.md)
(what was proven against what), [`deviations.md`](deviations.md) (every decision,
with its alternatives), [`benchmarks.md`](benchmarks.md) (the speed claim),
[`refusals.md`](refusals.md) (every way it says no), [`../ROADMAP.md`](../ROADMAP.md)
(what is next, and why).
