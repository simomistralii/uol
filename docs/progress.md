# Progress against the specification, measured

This page answers one question: how much of the original UOL specification is
built? It is measured, not estimated, and it is strict about what counts.

**How it is counted.** A requirement counts only for what is implemented *and*
tested in this repository. A type name the compiler recognises and refuses with
`UOL-TYPE-002`, a flag that answers "not implemented", or a design paragraph in
`phase0-spec.md` counts zero. Where a requirement is partly built, the figure is
the share of its listed items that exist. Figures are rounded to 5 %.

Measured on 22 December 2026, at v0.2.0 plus address validation, simulation and fee bounds before sending, `watch` by address, `quorum` in the language, `--locale` explanations, every secret operation in Rust (`uol-signer`), PSBT for the air-gapped workflow, Taproot (BIP-86), `tip`/`reorg`/`health`, look-alike address detection, contract code inspection, the finality of specification v1.1, SPV for Bitcoin, EIP-1186 proofs, refusals explained code by code in French and Arabic, parser fuzzing, MuSig2 (BIP-327), post-quantum package signatures (ML-DSA-65), Shamir backup of a phrase (SLIP-39), post-quantum attestations on the audit log and the SBOM, contract calls and events decoded with a local ABI, from a signature or an ABI file, `try ... catch`, a dudect-style constant-time test, MuSig2 across machines (BIP-373), and FROST k-of-n signing (RFC 9591) on a Taproot key path, with a dealer or a distributed key generation, a PSBT combiner for signing in parallel, `wait_tx`, a bounded wait for a transaction, private keys and seeds kept inside `uol-signer` behind a handle, key rotation with a proof signed by both keys, streams of new blocks and events over several nodes, air-gapped EVM signing in the QR format of ERC-4527, social recovery among groups of guardians, token discovery from the node's own logs, approvals listed, revocable and checked before signing, the phrase kept in uol, with the signer in the same process, so the Python sidecar sees only a seed handle, what a transaction will move read from a trace before it is signed, a security checkup of an address in one call, air-gapped Solana signing in Keystone's QR format, a local language model declared like a node, freed memory wiped, with no core file and no other process reading the live memory, animated QR codes for the air-gapped steps (BCR-2020-005), messages signed in each chain's own format, EIP-712 typed data, with permits refused unless the program asks, BIP-322 message proofs for Taproot addresses, MuSig2 secret nonces sealed inside `uol-signer`, which signs with each once, FROST shares read by `uol-signer` alone, with their nonces sealed, and Bitcoin headers checked from a checkpoint by the consensus rules, on the chain with the most work among a node's endpoints, Groth16 proofs on BN254 verified locally (`zk_verify`), sealed nonces authenticated with ChaCha20-Poly1305, backups sealed to a hybrid post-quantum vault key (ML-KEM-768 with secp256k1), and Ethereum's consensus light client (sync committee BLS signatures, Altair to Fulu) in the language, with `account_proof` anchored on the block it verifies, EVM transactions and their receipts proven from their block's roots, Solana transactions proven by their signatures, with the slot and the outcome labelled as the endpoints' word, and an agent memory kept between runs, with the specification's seven crypto agents, shipped in UOL: `watch`, `audit_curve`, `detect_attack`, `propose_patch`, `reorg_guardian`, `scam_detector` and `pqc_migrator`, a spending budget per chain (`budget`), a language server that speaks the document's language, Go bindings, integers refused rather than wrapped past 64 bits on every target, deep programs refused with a code, functions in the WebAssembly target, a debugger with breakpoints and stepping, `try` in the JavaScript target, and a Rust target, and the explorer of a program, explorerlab pointed by `uol explorer` at exactly the nodes the program declares, and the agent lifecycle's `plan` and `act`: an agent proposes, the program decides, then the steps run under the agent's mode and budget, and messages between agents with a bounded, deterministic schedule in rounds (`send`, `receive`, `schedule`), never a secret in a message and never an agent in mode `sign`, and the seeds and shares the signer keeps held in locked memory, out of swap and out of core files, or reported as not locked and refused under `--require-locked-memory`, and a ctgrind-style check under Valgrind's memcheck that no secret operation of the signer branches on a secret or indexes memory with it, with a leaky control that must be reported, run on every push, and coverage-guided fuzzing of UOL's thirteen Rust readers of untrusted input, with LLVM's coverage counters on stable rustc and a loop of UOL's own, which found an abort in the language server and four sources `uol fmt` printed as other programs, all fixed, and the specification's dotted constructors (`Node.rpc`, `EntropySource.hardware()`, `Wallet.from_mnemonic`, `KeyHandle.software_export`) read as sugar for the canonical spellings in English, French and Arabic, with `uol fmt` printing the canonical one, and `Hash`, `GenesisHash`, `Finality`, `Network` and `Amount` as declared types whose contents are checked in the interpreter, JavaScript and Rust, and `audit(curve)` run through the owner's curvecheck, vendored at a pinned commit, whose SafeCurves verdict must agree with UOL's own checks on every property both compute (`UOL-AUDIT-001` when it does not), and capabilities per function and per agent, `@capability(...)` from nine names that are also the mode table, checked through every call and spawn before the program runs and, for what only the run decides (a computed `raw_rpc` method or `watch` phrase, a plan's steps), as it runs, with `@zone(secure)` making a function a secure zone that only a secure zone may call, and four more declared types checked with their contents: `Address[chain]` by the address rules of its chain, `Signature` as the map `sign` returns, `ChainId` as a chain key a node may name and `FeeRate` as a value with its unit, and `uol dap`, the debugger of `uol dbg` driven by an editor over the Debug Adapter Protocol, with the same scrubbing of secrets, and Groth16 proofs on BLS12-381 verified in Rust, with EIP-4844's KZG point evaluation (`kzg_verify`) under a trusted setup the program declares, and a Java target, the first on the JVM, which is not yet the specification's Kotlin, and an OCI target, the Rust target's static executable in a reproducible container image.

## The answer

About **65 %**: 65 % as the plain average of the 27 requirements, 66 % over
the seven phases weighted by how much work each phase is. The core is strong
(the language, the modes, the refusals, signed writes on three families of test
networks, and five compiled targets: JavaScript, WebAssembly, C, Rust and Java,
for programs with no chain, with OCI images of the Rust target's executable); what is missing is the heavy part (native mobile and embedded targets,
light clients, threshold ECDSA, ZK, post-quantum, an agent that writes code,
production hardening). Coverage-guided fuzzing (LLVM's SanitizerCoverage on
stable rustc, a loop of UOL's own, twelve Rust targets, four minutes each a
week) raised phase 6 from 40 % to 45 % and requirement 7 from 50 % to 55 %, as
parser fuzzing did when it came: it is one of the three things phase 6 listed
as missing, and it found and fixed real bugs (an abort in the language server,
four programs `uol fmt` could not print back). It is not more than that: it has
no sanitizer (ASan and MSan need a nightly compiler), it does not instrument
the dependencies, and its gain over blind mutation from the repository's own
samples is measured in tens to hundreds of edges per target
(`deviations.md` section 131). The external audit and SLSA 3 are still missing.
The plain average went from 63.3 % to 63.5 %, still 63 %; the weighted one from
64.25 % to 65.25 %, now 65 %. Then the dotted constructors became sugar for
the canonical spellings (the contradiction of issue #6 is resolved: both
spellings parse to one AST, and the canonical one is printed), and five
declared types check their contents (`Hash`, `GenesisHash`, `Finality`,
`Network`, `Amount`, `deviations.md` section 132): requirement 3 went from 50 %
to 55 %. Most of its type names are still documented refusals, and `Address`
is still checked by the builtins rather than as a value, so it is not more.
No phase moves by a step of 5 %: the plain average went from 63.5 % to 63.7 %,
still 63 %, and the weighted one stays 65.25 %, 65 %. Then `audit(curve)` began
to run through curvecheck, vendored at a pinned commit (`deviations.md` section
133): its thirteen SafeCurves criteria, its seed derivation and its cost model
run beside UOL's own checks, and a disagreement on a property both compute is
refused, not settled. "A real curvecheck call" was one of the five things phase
3 listed as missing, so phase 3 goes from 60 % to 65 %, and requirement 7 from
55 % to 60 %. It is not more: curvecheck audits parameters, not the code that
signs with them, and it does not carry BN254 or BLS12-381, which UOL verifies
proofs and signatures on and which nothing audits. The plain average went from
63.7 % to 63.9 %, still 63 %; the weighted one from 65.25 % to 66.0 %, now 66 %.
Then capabilities became per function and per agent, as the specification
writes them (`deviations.md` section 134): `@capability(...)` lists what a
function or an agent may do, the checker follows every call and spawn and
refuses what was not listed, the run refuses what only it can see, a plan does
no more than its agent, and `@zone(secure)`, which did not parse before, is
enforced. Requirement 18 goes from 60 % to 80 %. It is not more: the checks
are the interpreter's, with no operating-system wall behind them; `Capability`
and `SecureZone` are still refused as types, so a capability cannot be passed
or narrowed as a value; and a capability names no node and no path. No phase
moves, because no phase listed capabilities among what it was missing: the
plain average went from 63.9 % to 64.6 %, now 64 %, and the weighted one stays
66.0 %, 66 %. Then four more declared types began to check their contents
(`deviations.md` section 136): `Address[chain]`, an address bound to a chain
and checked by the same rules every builtin applies to an address (section
40); `Signature`, the map `sign` returns, by its shape; `ChainId`, a chain key
a node may name; and `FeeRate`, a value with one of five units, never a bare
number. The reason section 132 gave for not moving further, that an address
was checked only by the builtins, no longer holds, so requirement 3 goes from
55 % to 60 %. It is not more: the compiled targets refuse `Address[chain]`
rather than carry the address rules, a `Signature` is checked by its shape and
not verified against a key, more than thirty of the owner's type names are
still `UOL-TYPE-002`, and there are still no crypto operators. No phase moves:
the plain average went from 64.6 % to 64.8 %, still 64 %, and the weighted one
stays 66.0 %, 66 %.
Then the debugger reached the editor: `uol dap` speaks the Debug Adapter
Protocol on stdio and drives the same engine as `uol dbg` (`deviations.md`
section 137): line breakpoints verified against the lines that hold a
statement, continue, next, step in, step out, pause, the stack of functions
with the line of each call, the names in sight as locals and globals,
`evaluate` of a name, a refusal shown as an exception stop with its code, and
every secret `[secret]` as in `uol dbg`. "A debugger inside the editor (DAP)"
was one of the two things phase 5 listed as missing, so phase 5 goes from
65 % to 70 %. It is not more: there are no conditional breakpoints and no
watchpoints, values do not expand, `evaluate` reads a name and runs no
expression, output reaches the editor at each stop rather than as it is
printed, and no editor extension is shipped (VS Code needs one to name the
debugger type; `docs/guide.md` gives the `launch.json`). The adapter is also
the thirteenth target of the coverage-guided fuzzer. No requirement names a
debugger, so no row moves: the plain average stays 64.8 %, 64 %, and the
weighted one goes from 66.0 % to 66.5 %, still 66 %.
Then zero knowledge went past one curve (`deviations.md` section 138): Groth16
proofs on BLS12-381, in snarkjs's format, are verified in Rust with
every point checked on its curve and in its subgroup, and `kzg_verify` is
EIP-4844's point evaluation, agreeing with the consensus specification's 122
cases, under a trusted setup the program must declare, as specification 1.1,
section 12, asks (`uol check` refuses one that names none, `UOL-ZK-005`); the
mainnet ceremony's `[tau]G2` is shipped as data with its source, never built
in. Requirement 12 goes from 10 % to 20 %. It is not more: these are still
verifiers of proofs made elsewhere. There are no circuits in the language (the
`circuit` DSL and the `ZKProof`, `Circuit`, `Witness`, `Prover` and
`VerifyingKey` types are still refusals), no prover, no PLONK and no STARKs,
no blob-level KZG, and the BLS12-381 Groth16 proof the tests use was made by
UOL's own test prover, not by snarkjs. No phase lists a verifier among what it
is missing, so no phase moves: the plain average goes from 64.8 % to 65.1 %,
now 65 %, and the weighted one stays 66.5 %, 66 %.
Then the compiled targets reached the JVM (`deviations.md` section 139):
`--target java` writes one Java file that `javac` builds and `java` runs with
the JDK alone, the Rust target's prelude carried over, with what Java's library
does otherwise (a Float's shortest digits, characters as Unicode scalar values,
Rust's `int()`, Rust's quoting of a text) done by the prelude, stderr compared
with `uol run` byte for byte, and the differential sweep and the conformance
tables running it. Requirement 6 stays at 25 %: the specification lists Kotlin,
not Java, and Kotlin still has no toolchain here and no backend, so the item
still counts zero. What the Java target settles is the half of a Kotlin backend
that is the same on the JVM (the values, their formatting, the limits), not the
backend itself. No row and no phase moves: the plain average stays 65.1 %,
65 %, and the weighted one 66.5 %, 66 %.
Then the compiled targets reached a container (`deviations.md` section 140):
`--target oci` links the Rust target with the local `rustc` into a static Linux
executable, checked to need no loader, and writes an OCI image layout whose
one layer holds it alone, with the same digests for the same program and the
same `rustc` from any directory, and the executable run from the layer, in an
empty root and in Docker with no network agrees with `uol run`. OCI is one of
the targets requirement 6 lists, so the requirement goes from 25 % to 30 %. It
is not more: the image is the Rust target in a box, for the host's
architecture only (x86_64 built and run here, aarch64 accepted and untested),
with no multi-platform index and nothing that touches a chain, and Kotlin,
Swift and the mobile and embedded targets still count zero. No phase lists OCI
among what it is missing, so no phase moves: the plain average goes from 65.1 %
to 65.3 %, still 65 %, and the weighted one stays 66.5 %, 66 %.

## By phase

| phase | weight | covered | what exists | what is missing |
| --- | --- | --- | --- | --- |
| 0. Specification | 5 % | 85 % | `phase0-spec.md`, `SPEC.md`, the EN/FR/AR keyword table, the security model | the corrections below; no PQC, ZK or threshold model |
| 1. MVP | 15 % | 95 % | lexer, parser, AST, interpreter, identical AST in three languages, modes, declared entropy, five-chain demo, address validation, PSBT (BIP-174) built online and signed offline | `--locale` explains each code of the money groups and each other group, not the generated detail |
| 2. Multi-chain and UI | 25 % | 55 % | logged fallback through rpc-mesh, EIP-1559, P2WPKH, Taproot and Solana transfers proven on real nodes, each simulated before it is sent, with bounded fees; reorgs measured on regtest; SPV and EIP-1186 proofs checked locally; contract calls and events decoded with a local ABI, which an explorer is built from; the explorer of a program, explorerlab configured by `uol explorer` from the nodes the program declares, read-only | a wallet UI generated from `.uol`, and explorer pages that UOL generates rather than explorerlab's own |
| 3. Verification | 15 % | 65 % | `certify`/`verify` (linear arithmetic), `--require-proof`, reproducible build and SBOM, the `@secret` rules, secrets handled by `k256` and `ed25519-dalek`, a dudect-style timing test of every secret operation, a ctgrind-style check under Valgrind's memcheck that no secret operation branches on a secret or reads memory at a secret index (beyond the judged branches of `k256`'s ECDSA and BIP-340 signing on whether a nonce is valid and on the published signature, and ML-DSA's rejection sampling), private keys kept inside `uol-signer` behind a seed handle, the phrase kept in uol, out of the Python sidecar, and every freed block wiped, with no core file and no other process reading the live memory, and the seeds and shares the signer keeps in locked memory on Linux, out of swap, or reported as not locked (`--require-locked-memory` refuses then), and the curve audit run through curvecheck (vendored), which must agree with the built-in checks (`UOL-AUDIT-001`) | Z3/CVC5, TLA+, a check of instructions whose time depends on their operands (which memcheck does not see), locked memory for the working copies of one operation and for the phrase the program holds |
| 4. Agents | 10 % | 85 % | `agent` + `spawn` in a sandbox, budgets, a run record, `plan` and `act`: an agent proposes steps without writing anything, the program decides, and the steps run in order under the agent's mode and budget, once, a changed plan, a step above the mode and any signature refused before the first step runs, each step recorded, messages between agents and the program (`send`, `receive`): plain values, never a secret, a key handle or a stream, bounded, paid for from the sender's budget, recorded, never to or from an agent in mode `sign`, and a bounded, deterministic schedule (`schedule`): agents in rounds, in a fixed order, messages delivered between rounds, each agent within its own budget, one stopped without stopping the others, the look-alike check a `scam_detector` would run, and its checks of one address in one call (`checkup`), an agent memory kept between runs, and the seven crypto agents, shipped in UOL: `propose_patch`, repairs proposed and checked, never applied, `watch`, one wake per balance change, `audit_curve`, a continuous audit of the curves, `detect_attack`, a reused ECDSA nonce, a missing chain id or a high s in an account's own transactions, `reorg_guardian`, alerting on a 3-block reorg on regtest, `scam_detector`, naming a look-alike address, and `pqc_migrator`, finding the addresses whose public key is already public | concurrency, and a queue that outlives the process (a clock is the host's, by design: cron or a service), an agent that writes code beyond the three repairs |
| 5. Tooling | 10 % | 70 % | `fmt`, `dbg` (a trace, or a debugger with breakpoints, stepping and the names in sight, secrets scrubbed), `dap`, the same debugger inside the editor over the Debug Adapter Protocol (breakpoints, stepping, pause, the stack, the names in sight, a refusal as an exception stop, secrets scrubbed), `pkg` (signed, local), `lsp` that explains refusals and hovers in the document's language (EN, FR, AR), Python, JS and Go bindings | a package registry, conditional breakpoints and watchpoints |
| 6. Hardening | 20 % | 45 % | the differential fuzz of the compiled targets, a mutation fuzz of every parser of outside bytes, an 11-block reorg on regtest, an offline-signed PSBT accepted by bitcoind, a MuSig2 spend accepted by bitcoind, in one process and across machines in a PSBT (BIP-373), FROST 2-of-3 spends accepted and mined by bitcoind, from a dealer's key and from a key no one ever held, packages, the audit log and the SBOM signed with ML-DSA-65 beside Ed25519 (`--strict-pqc`), coverage-guided fuzzing of the thirteen Rust readers of untrusted input on stable rustc with no fuzzing library (the parser, `uol fmt`'s round trip, the language server, the debug adapter, the C ABI, addresses, `nodes.toml`, the signer's protocol, SLIP-39, post-quantum boxes, the light client's JSON) | an external audit, SLSA 3, sanitizers (ASan, MSan) under the fuzzer, which need a nightly compiler |

## By requirement

| § | requirement | covered |
| --- | --- | --- |
| 1 | multilingual syntax | 85 % |
| 2 | human and AI execution | 30 % |
| 3 | crypto types and operators | 60 % |
| 4 | native multi-chain | 70 % |
| 5 | direct-to-node | 90 % |
| 6 | multi-target | 30 % |
| 7 | formal verification and audit | 60 % |
| 8 | declarative and imperative | 50 % |
| 9 | AI-native agents | 80 % |
| 10 | post-quantum | 48 % |
| 11 | threshold and multisig | 60 % |
| 12 | zero knowledge | 20 % |
| 13 | constant time | 80 % |
| 14 | entropy | 85 % |
| 15 | hardware wallets, HSM | 15 % |
| 16 | light clients | 87 % |
| 17 | contracts without an explorer | 65 % |
| 18 | capabilities | 80 % |
| 19 | air-gapped workflow | 80 % |
| 20 | audit log | 95 % |
| 21 | supply chain | 55 % |
| 22 | scam detection | 90 % |
| 23 | bindings | 55 % |
| 24 | async, streaming, errors | 65 % |
| 25 | execution modes | 100 % |
| 26 | recovery and rotation | 70 % |
| 27 | governance and licence | 60 % |

## What the specification itself needs corrected

Building against the specification surfaced places where it is wrong or cannot
be built as written. The owner approved these corrections on 20 December 2026;
they are applied in [`spec-v1.1.md`](spec-v1.1.md), with the order of work that
follows from them. The licence was decided on the same day: Apache-2.0 for the
compiler and its tooling, MIT for the standard library's backends, as the
specification asks (`LICENSE`, `NOTICE`, `docs/deviations.md` section 56).

**Technically wrong**

- Solana has no `sendRawTransaction`; the method is `sendTransaction`, with a
  base64-encoded transaction.
- Solana has no header-verifying light client; the honest substitute is a node of
  your own plus a quorum of nodes. `inclusion` on Solana does that: it proves
  the transaction's signatures and content and asks every endpoint for the
  rest, labelled as their word (`deviations.md` section 98).
- `eth_getProof` (EIP-1186) proves an account against a state root, which still
  needs a trusted header, and so a consensus light client (Ethereum's sync
  committee). BNB and Polygon have no standard equivalent.
- An ABI cannot be recovered from `eth_getCode`: bytecode carries 4-byte
  selectors, not names or types. ABIs come from local files (registry-lab has
  them) or from recompiling verified source.
- EIP-4844 blobs rest on the KZG ceremony, which is a trusted setup; that
  contradicts "no hidden trusted setup" unless it is stated.
- `rooted` is Solana's word; Bitcoin finality is probabilistic. In v1.1:
  `Finality = pending | confirmed(n) | safe | finalized`, reported today as
  `finality_detail` beside the old field (deviations section 51).
- MuSig2 (BIP-327) and FROST (RFC 9591) are Schnorr schemes; EVM chains need a
  contract multisig or threshold ECDSA. Shamir sharing (SLIP-39) reassembles a
  key and is not a threshold signature.
- No supported chain verifies ML-DSA or SLH-DSA today; post-quantum primitives
  belong off chain (package signatures, the audit log, ML-KEM for backups) and in
  migration planning.
- "The same hash on any machine" holds only for the same target and the same
  pinned toolchain.
- Signing needs no entropy source: ECDSA nonces are deterministic (RFC 6979) and
  BIP-340 uses auxiliary randomness. The declared-entropy rule is about key
  generation.
- An all-lowercase EVM address is valid under EIP-55 (it carries no checksum).
  This build requires the checksum on the destination of a signature and accepts
  either case for a read.
- A Solana address has no checksum, so no validator can catch a typo that still
  decodes to 32 bytes.

**Contradicts itself**

- The multilingual example `signer(tx)` / `diffuser(tx)` passes no key and no
  node, against `sign(key, tx)` and `broadcast(node, tx)` in section 3.
- "Static linking" of the labs, which are Python, alongside a Rust host and a
  required FFI to k256, ed25519-dalek, bitcoin and solana-sdk. In v1.1: the labs
  are test oracles and references; production crypto comes from audited crates.
- Dotted constructors (`Node.rpc`, `EntropySource.hardware()`,
  `Wallet.from_mnemonic`) against the grammar, which has no method calls
  (issue #6). *Resolved:* both spellings are accepted, in English, French and
  Arabic; the parser reads the dotted one as sugar for the canonical one
  (`node n = rpc(url)`, `entropy hardware`, `derive(phrase, chain)`), `uol ast`
  cannot tell them apart, and `uol fmt` prints the canonical spelling
  (`deviations.md` section 132).
- `watch(address, chains)` is read-only in the specification; this build took a
  mnemonic inside `secure` until it gained `watch(address, nodes)` as a read
  (deviations section 42). Both forms now exist.
- Constant time "by construction" cannot hold on JIT targets (JavaScript, JVM).
  In v1.1: constant time inside the native crypto primitives, and `@secret`
  values usable only through them.

**Not realistic, or unsafe, as written**

- "Any human language": each language needs its own keyword table and adds
  collisions; Arabic attaches the conjunction و to the next word, and وقّع
  (sign) starts with the same letter. In v1.1: a closed set (EN, FR, AR),
  extended by RFC.
- LLM, vision, audio and video primitives "without an external library" need a
  model runtime, and a hosted model breaks "no third-party API". In v1.1: a
  local model declared like a node.
- Agents in `sign` mode. In v1.1: agents limited to `read` and `audit`; any
  signature needs a human confirmation outside the agent.
- Generated hardware-wallet firmware. Ledger and Trezor run only their own
  signed apps; the host speaks their protocol (APDU over HID, WebUSB).
- ECDLP attacks by agents work on toy curves only.
- A remote node over plain HTTP sends credentials in clear; plain HTTP should be
  loopback or a private network only, TLS with pinning otherwise.
- An EVM transaction without `to` creates a contract. This build refuses it
  unless the program says `"create": true` (`UOL-ADDR-006`).

**Missing or dated**

- EIP-7702 (type-4 transactions, May 2025): code delegation is a phishing vector
  the scam detector must cover.
- Polygon's token is POL and its testnet is Amoy.
- Simulation before broadcast (`eth_call`, `testmempoolaccept`,
  `simulateTransaction`) and fee caps; this build now does both (deviations
  section 41). A program can now cap what it signs away on a chain in one run
  with `budget` (deviations section 112).
- Taproot derivation (BIP-86), testnet coin type `1'` (SLIP-44), FN-DSA (FIPS 206).
- The np-lab row of the integration table is cut off (`solve(sat`), and no lab
  exposes the primitive names the table gives: np-lab has `cdcl`, `dpll`,
  `knapsack_dp`; ecdlp-lab has `Curve`, `Point`, `bsgs`, `pollard_rho`; pcc-lab
  has `build_certificate`, `check_certificate`; hd-wallet-lab has `Wallet`.
- The specification names five chains and seven labs; the project reads eleven
  chains and also relies on rpc-mesh, registry-lab, indexer-lab and orchestra-lab,
  with walletlab and explorerlab as the Phase 2 interfaces.
