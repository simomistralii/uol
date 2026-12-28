# Roadmap

What is done, what is next, and what has deliberately not been started. For the
short version of all of it, see [`docs/status.md`](docs/status.md).
Last updated with the addendum of 20 December 2026.

## Done

- **Phase 0**: canonical specification (`docs/phase0-spec.md`): EBNF, the
  EN/FR/AR keyword table, the type model, per-chain derivation, the
  direct-to-node model, the security model, and the agent and certificate models
  as design.
- **Phase 1**: Rust core (lexer, parser, canonical AST, semantic checks,
  interpreter) and the Python sidecar over JSON-RPC. The same program in
  English, French and Arabic produces a byte-identical AST and identical output.
  Refusals `UOL-SEC-001/002/003` enforced with tests.
- **Labs**: `hd-wallet-lab`, `chainlab`, `watchlab`, `np-hard-lab`, `ecdlp-lab`
  and `pcc-lab` wired through `requirements.lock`; derivation runs through
  `hd-wallet-lab` with a built-in cross-check that treats disagreement as an
  error. `curvecheck` is vendored, and the curve audit runs through it beside
  the built-in checks, a disagreement being `UOL-AUDIT-001`.
- **Phase 2, EVM**: EIP-1559 construction and broadcast, proven against anvil
  (accepted, mined, receipt read back). Mainnet refused by chain id.
- **Phase 2, Solana**: single-signer transfer, proven on a real validator.
- **Phase 2, Bitcoin**: P2WPKH construction with BIP-143 signatures, proven
  against `bitcoind -regtest` (accepted, mined, txid matches the node's).
- **Phase 3**: PCC integration through `pcc-lab` 0.2.0. `uol certify` translates
  a program into `pcc-lab`'s language, proves the arithmetic verification
  conditions with Farkas certificates and writes `<file>.proof.json`; `uol
  verify` re-checks that certificate against the source by sha256; `uol run
  --require-proof` refuses a program with no certificate and refuses one whose
  source changed after certification. The certifiable fragment and every
  refusal are listed in `docs/deviations.md` section 20.
- **Phase 4**: agents. `agent name(params) mode M budget N ... end` declares a
  sandboxed body; `spawn name(args)` runs it and returns `{agent, steps, output,
  value}`. Enforced: a fresh scope (no caller variables), no access to the
  caller's `@secret` values (`UOL-AGENT-006`), a step budget (`UOL-AGENT-001`),
  a mode ceiling (`UOL-AGENT-002`), no nested agents and no spawning from an
  agent (`UOL-AGENT-003`), unknown agent (`UOL-AGENT-004`), arity
  (`UOL-AGENT-005`), and the agent's own prints captured instead of written to
  the program's output. `plan(spawn ...)` and `act(plan)` add the lifecycle's
  propose, decide, act (`UOL-AGENT-013` to `-021`, `docs/deviations.md` section
  127). `send`, `receive` and `schedule([spawn ...], rounds)` add messages
  between agents and a bounded, deterministic schedule in rounds
  (`UOL-AGENT-022` to `-026`, section 128). Not implemented: a clock (the
  host's job), concurrency, self-modification.
- **Loops you can prove**: `while cond invariant <expr> variant <expr> do ...
  end`. The invariant is the induction hypothesis, the variant the decreasing
  measure; `pcc-lab` needs both and now gets both. The interpreter also checks
  them at runtime (`UOL-LOOP-001/002/003`), so an invariant is a claim the
  program has to keep, not a comment. A loop with a correct invariant certifies;
  a wrong one fails with the verification condition named
  (`invariant-preserved`, `variant-nonneg`); a loop with none is refused with
  the syntax to add. Pure functions are inlined at the call site so an `assert`
  that depends on what a function computes is provable. `len` of a literal list
  and `int(x)` are proved; every other builtin is refused by name.
- **Addendum, increment 7**: reproducible build (verified by hashing two builds)
  and a deterministic SBOM.
- **Addendum, increment 6**: hash-chained audit log with an independent verifier.
- **Addendum, increment 5**: `KeyHandle` as an opaque type with named refusals.
- **Addendum, increment 4**: network and finality on every node read, with the
  mainnet refusal and the mismatch check.
- **Addendum, increment 2**: `@secret` with the branch and index rules, plus
  `UOL-CAP-001` for a capability outside its mode.
- **Addendum, increment 3**: declared entropy sources, no implicit randomness.
- **Addendum, increment 1**: execution modes `read | sign | audit`, enforced by
  the compiler; every example declares one; spec-only type names recognised and
  refused with `UOL-TYPE-002`.
- **Compiled targets and bindings**, after 0.2.0: `uol build --target js|wasm|c`
  emitting programs whose output is compared with the interpreter's on every
  push, C strings, lists, `for`, `int()`, floats and mixed-number widening, named
  refusals for Kotlin and Swift, and Python and JavaScript bindings over the C
  ABI. Maps and heterogeneous lists stay refused in C with `UOL-CODEGEN-022`/`029`.
- **Agents with a lifecycle**: declared, running, finished, failed, with the
  terminal state readable as a value and the budget still enforced. A run can
  write its terminal records to a file and read them back; there is no scheduler
  and nothing resumes a half-finished agent, and the docs say so.
- **Real-node proofs in CI**: a scheduled workflow runs the anvil, bitcoind
  regtest and solana-test-validator proofs nightly and weekly, so those rows in
  `docs/PROVENANCE.md` say nightly or weekly instead of "no".
- **Documents that check themselves**: the refusal index, the test counts on
  `docs/limits.md`, the guide's command list and the PROVENANCE rows are each
  compared with the code by a test, so a hand-typed number cannot drift.

## Next, in order

The ordering below is the project's earlier plan. [`docs/progress.md`](docs/progress.md)
measures what is built against the specification and lists the amendments the
specification needs; the next pieces, by risk, are: crypto for the signing path
in Rust (constant time), simulation before broadcast with fee and amount caps,
PSBT and Taproot, a read-only `watch(address, nodes)` without a mnemonic, the
quorum exposed to programs (issue #4), and localised messages.

1. Addendum increment 2: `@secret` with the two dependency rules, and an honest
   statement in docs of what is enforced statically and what is not.
2. ~~Increment 3: explicit `EntropySource`~~ done: `entropy hardware |
   seed_file | @test-only deterministic`, refused at check time without one.
3. ~~Increment 4: `Finality` and `Network`~~ done for node reads: every balance
   carries `network` and `finality`, mainnet is refused at runtime, a network
   mismatch is refused. Blocks, headers and transactions come with Phase 2
   readers.
4. ~~Increment 5: `KeyHandle`~~ done as a type: opaque, non-printable,
   non-exportable, and signing through it refuses with `UOL-KEY-001` until a
   device adapter exists.
5. ~~Increment 6: hash-chained audit log~~ done: sign, broadcast, key access
   and RPC are chained, `--audit-log` writes as it goes, `uol audit verify`
   checks it independently.
6. ~~Increment 7: reproducible build and SBOM~~ done: two builds hash
   identically, `uol sbom` is deterministic and CI diffs it.
7. ~~Phase 2 remainder: Solana construction~~ done: proven on
   solana-test-validator 4.4.2, recipient balance verified.
8. ~~Phase 3: PCC integration through `pcc-lab`~~ done: `certify`, `verify` and
   a `--require-proof` that refuses an uncertified program, with the fragment
   and its refusals documented and tested.
9. ~~Phase 4: agents, sandboxed~~ done as one construct: `agent` + `spawn` with
   a real sandbox. A runtime (scheduling, memory, inter-agent messages) is not
   built and is not claimed.
10. Phase 5: tooling. `uol fmt` exists: canonical printer, meaning-preserving,
    comment-preserving and language-preserving (each construct keeps the keyword
    its author wrote, mixed files included), all three checked on every run. `uol dbg` exists as a trace, and with
    `--break` as a debugger (breakpoints, stepping, the names in sight);
    `uol dap` drives the same debugger from an editor over the Debug Adapter
    Protocol (no conditional breakpoints, no watchpoints, no extension shipped). `uol pkg` signs, verifies and installs local
    packages with Ed25519, an exact version and a caller-supplied trust file;
    a registry client, dependency resolution and transitive trust are
    documented refusals. `uol lsp` exists and speaks the protocol over stdio
    (diagnostics, formatting, hover), tested against the real binary; it is not a
    separate crate and it does not do completion, rename or code actions.

- **Chain set**: all eleven explorerlab chains, each with an identity the vendored
  registry-lab pins and the mesh checks (`btc-regtest`, `ltc-testnet`,
  `doge-testnet`, `eth-devnet`, `bnb-testnet`, `polygon-amoy`, `arbitrum-testnet`,
  `optimism-testnet`, `base-testnet`, `avalanche-fuji`, `sol-devnet`). Three families for
  writes (Ethereum on anvil, Bitcoin on regtest, Solana on a local validator).
  Per-chain table in `docs/deviations.md` section 19.

## Deliberately not started

- **Mainnet support.** Refused at runtime by chain id and by the node's own
  chain field. Not a roadmap item until the owner asks for it explicitly.
- **PCC as a real verifier.** Phase 3 is demonstration-grade: it proves linear
  arithmetic verification conditions, not arbitrary theorems. It is not Coq and
  it is not Lean, and the docs keep saying so. Interprocedural reasoning and
  loop invariants are outside it, and are refused rather than approximated.
- **Code generation** for Kotlin and Swift, which refuse by name with their own
  codes. The table
  below is generated by asking the binary rather than by keeping a list. JavaScript, WebAssembly (integers, booleans and their functions), C, Rust and Java do emit code; what
  each can compile is in [`docs/limits.md`](docs/limits.md). Java is the first
  JVM target, run with the JDK in CI; it is not Kotlin, which still needs a
  Kotlin toolchain to be built and run here. OCI emits an image: the Rust
  target linked by the local `rustc` into a static executable, packed alone in
  a reproducible image layout for the host's Linux architecture; a
  multi-platform image would need cross toolchains that are not here.

<!-- targets:begin (generated by python tools/targets.py) -->

| target | what `uol build` does | what it says |
| --- | --- | --- |
| `--target js` | emits code |  |
| `--target wasm` | emits code |  |
| `--target c` | emits code |  |
| `--target kotlin` | refuses | UOL-CODEGEN-030: --target kotlin is not implemented: there is no Kotlin toolchain in this environment, so a Kotlin backend could not be run here and would be a claim rather than |
| `--target swift` | refuses | UOL-CODEGEN-031: --target swift is not implemented: there is no Swift toolchain in this environment, so a Swift backend could not be run here and would be a claim rather than a  |
| `--target oci` | emits code |  |
| `--target rust` | emits code |  |
| `--target java` | emits code |  |

The question this answers is only whether a target exists and, if it does not,
whether it says so by name. What each target can actually compile is in
[`docs/limits.md`](docs/limits.md).

<!-- targets:end -->
- **MuSig2, FROST, Shamir, ZK circuits** (`threshold`, `circuit`). The names are
  recognised as types and refused with `UOL-TYPE-002`; no implementation is
  claimed. Zero-knowledge proofs made elsewhere are verified (`zk_verify`,
  Groth16 on BN254 and BLS12-381, and `kzg_verify`, EIP-4844's point evaluation
  under a setup the program declares: deviations 89 and 138); a circuit, a
  witness and a prover are not started.
- **Post-quantum** (`--strict-pqc`). The flag is documented as not implemented.
