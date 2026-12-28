# Changelog

## Unreleased

### Changed

- **The signer marks what it publishes from a secret.** Whether a key, share
  or nonce is a valid scalar, a public key or commitment before it is encoded,
  and an ECDSA signature once made are passed through `ctgrind::declassify`
  (a few instructions that do nothing outside Valgrind), and the range checks
  of BIP-32, FROST, MuSig2, Taproot and the share loader now go through one
  constant-time `secret_scalar`, so the ctgrind-style check sees no branch on a
  secret in the signer's own code. `sign_ecdsa` and `sign_schnorr` no longer
  branch on the key inside `elliptic-curve` when they parse it. Answers and
  errors are unchanged.
- **Test networks use SLIP-44's coin type `1'`.** On Bitcoin, Litecoin and
  Dogecoin testnet and regtest, `derive` with no path now uses
  `m/84'/1'/0'/0/0` (Dogecoin `m/44'/1'/0'/0/0`), as Bitcoin Core's wallet
  does, so a test key is never the same key as a mainnet one. **Addresses
  derived on those networks change**: the demo's regtest address is now
  `bcrt1q6rz28mcfaxtmd6v789l9rrlrusdprr9pz3cppk`, the published testnet vector
  for its phrase. An address made before stays reachable by passing its old
  path, `m/84'/0'/0'/0/0`, to `derive` (`docs/deviations.md` section 125).
- **A chain written in the program is checked before it runs.** `derive`,
  `sign`, `rotate` and `musig_key` with a chain given as text are refused by
  `uol check` when it names no network (`UOL-CHAIN-005`) or no chain
  (`UOL-NODE-003`), as a node declaration already was; before, the refusal
  came only when the call ran. `examples/send.evm.uol` named `eth` and now
  names `eth-devnet`, and every example is checked by the tests, those that
  need a node run on anvil, bitcoind or the Solana validator.
- **The phrase stays in uol.** The signer (`uol-signer`) now runs inside the
  `uol` process. A BIP-39 phrase the program holds is turned into a seed there,
  and the Python sidecar receives only the handle of that seed; it asks uol for
  each signer operation on the same pipe. New phrases (`mnemonic(...)`) are
  made in uol from the declared entropy source, byte for byte as before, and so
  are Shamir backups (`shamir_split`, `guardians`, `shamir_combine`). A
  phrase with a wrong checksum is refused before anything is sent
  (`docs/deviations.md` section 76). `UOL_SIGNER=python` keeps the reference
  path, which sees the phrase.
- **Licence: Apache-2.0 for the compiler and its tooling**, as the
  specification asks; the standard library's backends (the vendored labs) stay
  MIT. Releases up to and including 0.2.0 stay MIT (`NOTICE`,
  `docs/deviations.md` section 56).

### Fixed

- The C target's refusal of a function's result type named the function twice
  (`fn "Amount" returns "Amount"`); it names the function and its type.
- **Found by the coverage-guided fuzzer: the language server trusted
  `Content-Length`.** `uol lsp` allocated the length a client sent before
  reading the body, so `Content-Length: 461168601842738790` aborted it. It now
  reads at most what arrives, and a length over 32 MB ends the session.
- **Found by the coverage-guided fuzzer: `uol fmt` printed another program.**
  It refused to write each time (its round-trip check is why the files were
  safe), but these sources could not be formatted: a field access `m.k` printed
  as `m["k"]`, which is an error where `m.k` is null; `(1 == 1) > l` printed as
  `1 == 1 > l`, as if equality and ordering bound alike; a string with a line
  break swallowed the statement's trailing comment; and an annotation's string
  was kept in Rust's `{:?}` form (`\u{3}`, also for Arabic vowel signs), which
  UOL's lexer reads differently. Fixed with them, before the fuzzer reached
  them: parentheses around an operand of `-`, `not`, `[...]` and `.` that binds
  less tightly, floats written with a point and no exponent (`1e16` read back
  as `1` and a name), and the quotes and line breaks in the strings of `budget`,
  `node`, `model` and `entropy`. Annotation strings in `uol ast` now use the
  lexer's escapes, which differ from before only for control characters and
  combining marks.
- **A storage slot of an account with no storage is proven zero.** The
  EIP-1186 check refused the empty trie's proof (no node, or its one node, the
  empty string), so `account_proof` failed for any slot of an ordinary
  account; `examples/account_proof.uol` now runs on anvil in the tests.
- **`examples/send.sol.uol` signs on `sol-local`.** It named the chain `sol`,
  which names no network and has been refused since chains carry one, and a
  devnet node, which a local validator is not; it now runs on the validator in
  the real-node tests.
- **An EVM address that EIP-55 leaves as it is now counts as checksummed.**
  An address with no letter to raise (all digits, or letters whose hash keeps
  them lowercase) is its own checksum, and it was refused as a destination
  with advice to write the same address again (`UOL-ADDR-003`).
- The C target compiles a function returning `str` or `bool` whose `return`
  statements are all inside branches: the default return it adds at the end
  had a list's type, and the C compiler refused it. The arity refusal also
  names the highest count again ("takes 3 to 4 argument(s)").
- **A runtime refusal says its line.** One raised without a position took
  line 1; it now takes the line of the statement that raised it.
- **The sidecar no longer prints a refusal on its own**, which printed it twice,
  and printed refusals a program had caught (`UOL_SIDECAR_DEBUG=1` shows it).
- **`--locale` explains the sidecar's own refusal**, not the `UOL-RPC-007`
  that wraps it: a MuSig2, Shamir or ABI refusal is explained by its own code.
- **Found by the parser fuzz.** A PSBT summary showed a negative fee and
  amounts above 21 million BTC when a PSBT claimed them (`UOL-PSBT-009`, now in
  `sign` too); deeply nested RLP overflowed the decoder's stack, and
  non-canonical RLP was read; a trie node of the wrong shape raised `TypeError`
  instead of `UOL-PROOF-102` (`docs/deviations.md` section 55).
- **`balance` and `history` run under `--read-only`.** Both are reads, but the
  read-only allowlist of builtins had never been told so, and refused them with
  `UOL-RPC-022`.
- **Bitcoin addresses are decoded in full before anything is paid.** The Bech32
  checksum was never verified, the address's network was never compared with the
  chain's, and every Base58 address was paid with a P2PKH script, which burns
  funds sent to a P2SH address. A typo could become a valid-looking output. The
  output script is now derived from the decoded address type (P2PKH, P2SH,
  P2WPKH, P2WSH, P2TR). `examples/send.btc.uol` carried an address with a bad
  checksum; it is corrected.
- **An EVM transaction without `to` is no longer a contract creation by
  accident** (`UOL-ADDR-006`); creation needs `"create": true` and init code.
- **Bitcoin finality is judged by the outputs read**, six confirmations each,
  not by the height of the chain, and it says `finalized` rather than Solana's
  `rooted`.
- **Dogecoin testnet and regtest addresses** use their own version bytes.
- **The hd-wallet-lab cross-check runs again.** It had silently stopped when chain
  keys became a family plus a network.
- `docs/status.md` quoted 149 refusals and 262 Python tests; the checks that
  should have caught it could not see a sentence that wraps. Both tools now check it.
- `docs/phase0-spec.md` had a section dropped into the middle of the keyword
  table; `docs/deviations.md` sections 2, 3, 4 and 30 described the past as the
  present. Both are corrected, and the stale sections say what replaced them.

### Added

- **An OCI target (`uol build --target oci`): a container image of the
  program.** A program with no chain is compiled with the Rust target, linked
  by the local `rustc` into a static Linux executable (glibc's static library,
  `+crt-static`, checked to need no loader), and written as an OCI image
  layout (image-spec v1.1) whose one gzip'd tar layer holds the executable
  alone at `/uol-program`, run as user 65534; `--out FILE.tar` writes it as
  one tar that `docker load` reads, as `uol-program:latest`. The image is
  reproducible: times 0 or `SOURCE_DATE_EPOCH`, owners 0, sorted entries and
  JSON keys, no path or symbol in the executable, so the same program and
  `rustc` give the same digests from any directory; the manifest names the UOL
  version, the program's SHA-256 and the `rustc`. The tar and gzip writers are
  UOL's own (stored deflate blocks), with no new dependency. It refuses what
  the Rust target refuses, by the same codes, and with the new
  `UOL-CODEGEN-038` what the machine cannot do: no `rustc`, a host other than
  x86_64 or aarch64 Linux, a failing link, a non-static executable, a
  non-empty `--out`. Tested by running the executable from the layer, in an
  empty root and, where a daemon answers, in Docker with no network, against
  `uol run` (`docs/deviations.md` section 140).
- **A Java target (`uol build --target java`), the first on the JVM.** A
  program with no chain compiles to one Java file, `final class UolProgram`,
  that needs the JDK alone and builds with `javac -Xlint:all` without a
  warning. It is the Rust target carried over: the interpreter's dynamic
  values, 64-bit Ints refused past their range (`UOL-RUN-015`), declared and
  checked types with the interpreter's messages (`UOL-TYPE-003`), `try` with
  the uncatchable groups going through, the call limit on a 1 GiB stack, and a
  run-time refusal printed on stderr byte for byte as `uol run` prints it.
  What Java's library does otherwise is done by the prelude: a Float prints
  Rust's shortest digits with no exponent (`1e21` is
  `1000000000000000000000`, `-0`, `NaN`, `inf`), a Str is counted, indexed and
  compared by Unicode scalar value, `int()` trims Rust's whitespace and reads
  ASCII digits only, and a text quoted in a message is escaped by a table
  taken from Rust's own `{:?}`. It refuses what the Rust target refuses, by
  the same codes, and, by the new `UOL-CODEGEN-037`, what the JVM cannot hold
  (a method over 64 KiB, a constant pool over 65,535 entries, blocks nested
  more than 200 deep). The differential sweep, the runtime conformance tables
  and `tests/test_java_target.py` run it beside the other targets wherever a
  JDK is installed. Java is not Kotlin: `--target kotlin` and `--target swift`
  are still refused by name (`docs/deviations.md` section 139).
- **Zero knowledge on BLS12-381, and KZG under a declared setup.**
  `zk_verify(vk, proof, public)` now verifies Groth16 proofs on BLS12-381 in
  snarkjs's format (`"curve": "bls12381"`), in Rust (`uol-core`) with the
  `bls12_381` crate the light client already uses, which `uol-signer`
  re-exports: every coordinate below
  p, every point on its curve and in its subgroup, every input below r, IC
  checked against the inputs. BN254 is unchanged; any other curve is refused
  with `UOL-ZK-003`. `kzg_verify(setup, commitment, z, y, proof[,
  versioned_hash])` (`vérifier_kzg`, `تحقق_من_إثبات_الالتزام`) is EIP-4844's
  point evaluation in its byte formats, with the versioned hash
  `0x01 || sha256(C)[1:]` checked when given. As specification 1.1, section
  12, asks, the trusted setup's `[tau]G2` is declared by the program, like a
  verifying key, and never built in: `uol check` refuses a call that names
  none (`UOL-ZK-005`, a new code). The mainnet ceremony's `[tau]G2` is
  `tests/vectors/kzg/mainnet-setup.json`, from ethereum/consensus-specs
  (CC0). Tested on the consensus specification's 122 `verify_kzg_proof` cases
  (ethereum/consensus-spec-tests, MIT) and, for Groth16, on a proof made by a
  setup and prover written in uol-core's tests (no snarkjs code was run),
  with tampered and malformed variants. `examples/zk_bls.uol`,
  `examples/kzg.uol`; requirement 12 from 10 % to 20 %, plain average 64.8 %
  to 65.1 % (now 65 %), weighted unchanged at 66.5 % (`docs/deviations.md`
  section 138).
- **`uol dap`: the debugger inside the editor.** A Debug Adapter Protocol
  server on stdio that drives the engine of `uol dbg --break`, with no second
  interpreter path: line breakpoints (a line with no statement is answered
  unverified), continue, next, step in, step out, pause, the stack of user
  functions with the line of each call, locals and globals, `evaluate` of one
  name in sight (never an expression), `stopOnEntry` and `noDebug`. A refusal
  is a stop with reason `exception`, `CODE: message` in its description, then
  the end of the run (`exited` 1); it is explained in French or Arabic as the
  language server explains it. Every secret is `[secret]` and a key handle
  `KeyHandle` in variables, evaluate, output and refusals, the same scrubbing
  as `uol dbg`. Messages are read by the language server's hardened reader;
  malformed framing, bodies that are not JSON, unknown and early requests are
  answered or skipped, never a crash. The adapter is a new target of the
  coverage-guided fuzzer (`dap`). No editor extension is shipped;
  `docs/guide.md` gives a VS Code `launch.json` (`docs/deviations.md` section
  137).
- **Four more declared types check their contents.** `Address[chain]` binds an
  address to a chain key (`Address[btc-regtest]`, `Address[eth-sepolia]`) and
  checks it by the rules every builtin applies to an address, its code in the
  message; an unknown chain in the brackets is refused by `uol check`
  (`UOL-CHAIN-005`, `UOL-NODE-003`, and `UOL-TYPE-004` for a chain with no
  addresses). `Signature` is the map `sign` returns, checked by its shape;
  `ChainId` is a chain key a node may name; `FeeRate` is a value with one of
  five units, never a bare number. A wrong value is `UOL-TYPE-003`, in the
  interpreter, the JavaScript target and the Rust target with the same
  messages; the compiled targets refuse `Address[chain]` (`UOL-CODEGEN-036`),
  and WebAssembly now refuses a `let` declaring any checked type, which it used
  to compile as if undeclared. `ChainId` and `FeeRate` were `UOL-TYPE-002`
  (deviations section 136, `examples/typed_values.uol`,
  `examples/typed_addresses.uol`).
- **`audit` covers BN254 and BLS12-381**, the pairing curves UOL verifies with,
  computed from each family's seed, with their embedding degree 12 reported as by
  design and their pairing security as a published estimate (deviations section
  135).

- **Capabilities per function and per agent, and the secure zone.**
  `@capability(net.read, wallet.sign)` before a `fn` or an `agent` lists what it
  may do, from nine capabilities (`net.read`, `net.write`, `wallet.sign`,
  `key.derive`, `key.material`, `entropy`, `model`, `agent.spawn`, `fs`);
  `@capability()` declares none. The checker infers what each function and
  agent needs through every call and spawn and refuses what was not declared
  (`UOL-CAP-003`, naming the builtin and the calls), and the interpreter
  refuses what only the run decides, a computed `raw_rpc` method, a computed
  `watch` phrase, or a step of an agent's plan (`UOL-CAP-004`). `UOL-CAP-001`
  now covers every capability above the program's or the agent's mode, and an
  unknown name is `UOL-CAP-002`. `@zone(secure)`, which did not even parse,
  makes a function's body a secure zone that only a secure zone may call
  (`UOL-CAP-005`; a zone elsewhere is `UOL-CAP-006`); the compiled targets and
  the bindings refuse it as they refuse a secure block. The mode table is now
  derived from the capability table, with every reason unchanged.
  `uol describe` and `uol check --json` list what each unit declares and needs.
  An annotated `fn` now takes `-> Type` as a plain one does
  (`examples/capabilities.uol`, `docs/deviations.md` section 134).
- **The curve audit runs through curvecheck.** The owner's `curvecheck` is
  vendored under `vendor/curvecheck` at `6d75c8c` (0.1.1), and `audit(curve)`
  runs its verdict beside the built-in checks for every curve it carries
  (secp256k1, P-256, Ed25519, and `curve25519` in its Montgomery shape). The
  parameters, the primality of the field and of the order, a small embedding
  degree and the generic security in bits must agree; a disagreement is
  `UOL-AUDIT-001`, in a new `AUDIT` group explained in French and Arabic, never
  a tie-break. The result names its backend (`"curvecheck 0.1.1 @ 6d75c8c"`)
  and adds what only curvecheck checks under `curvecheck`: all thirteen
  SafeCurves criteria, the seed derivation, its cost model and its conclusion.
  `audit_curve` is unchanged and runs through it. `uol sbom` now lists the four
  vendored labs as components at their pinned commits. BN254 and BLS12-381 are
  still not audited: curvecheck does not carry them (`docs/deviations.md`
  section 133).
- **Dotted constructors, as sugar (issue #6).** `Node.rpc(url)` after `node eth
  =` or `let eth =`, `EntropySource.hardware()`, `.seed_file(path)` and
  `.deterministic(seed)` on a line of their own (or after `entropy`),
  `Wallet.from_mnemonic(phrase, chain)` and `KeyHandle.software_export(handle)`
  are read as `node eth = rpc(url)`, `entropy hardware`, `derive(phrase,
  chain)` and `software_export(handle)`. The AST is byte for byte the
  canonical one, in English, French (`Nœud`, `SourceEntropie`,
  `Portefeuille.depuis_mnémonique`, `PorteClé`) and Arabic (`عقدة`,
  `مصدر_العشوائية`, `محفظة.من_عبارة`, `مقبض_مفتاح`), and `uol fmt` prints the
  canonical spelling. A dotted type with a method it does not have, or a
  constructor where its canonical form cannot stand, is `UOL-PARSE-014`; any
  other `x.f(...)` is still `UOL-PARSE-007`, now with a hint naming the
  constructors. `uol keywords` lists the dotted names
  (`docs/deviations.md` section 132, `examples/dotted.uol`).
- **Five declared types check their contents.** `Hash` and `GenesisHash` (64
  hex digits, `0x` optional), `Finality` (`pending`, `confirmed(n)`, `safe`,
  `finalized`, `unfinalized`, `rooted`), `Network` (`mainnet`, `testnet`,
  `regtest`, `devnet`, or a chain's own name for one) and `Amount` (an Int that
  is not negative, or digits with at most one point, never a Float) are
  refused with `UOL-TYPE-003` when a value of the wrong kind or shape is bound,
  in the interpreter, the JavaScript target and the Rust target, with the same
  messages; C and WebAssembly refuse a program that declares one. `Finality`,
  `Network` and `GenesisHash` were `UOL-TYPE-002`, `Hash` and `Amount` unknown
  (`examples/typed_values.uol`).
- **Coverage-guided fuzzing, on stable Rust, with no new dependency.**
  `tools/covfuzz.py` builds `crates/uol-covfuzz` into `target/covfuzz` with
  LLVM's SanitizerCoverage (`-C passes=sancov-module`, 8-bit edge counters and
  comparison tracing, added by a rustc wrapper to UOL's own crates only) and
  runs a loop of its own, libFuzzer's idea without libFuzzer: a corpus, a havoc
  mutator, the grammar's tokens and the constants the code compared, and a
  forked child watched for panics, aborts, stack overflows, allocations over
  512 MB, 2 GB of memory and inputs over 3 seconds, each minimised into
  `fuzz/crashes/`. Twelve targets: the parser, the checks, `uol fmt`'s round
  trip, the language server, the C ABI, addresses, `nodes.toml`, the signer's
  texts, SLIP-39, its request protocol, post-quantum boxes and the light
  client's JSON. Every push runs the fast checks of `tests/test_covfuzz.py`;
  the weekly fuzz workflow builds it and fuzzes each target for four minutes
  (`docs/fuzz.md`, `docs/deviations.md` section 131).
- **A ctgrind-style check of every secret operation.** `uol-ctgrind` marks
  each secret undefined for Valgrind's memcheck (client requests issued with
  `asm!`, no new dependency), runs one secret operation and marks the result
  public; memcheck then reports every branch and every memory index on the
  secret. `tools/ctgrind.py` runs its 17 targets (ECDSA, BIP-340, the Taproot
  tweak, Ed25519, BIP-32, SLIP-10, ML-DSA-65, FROST, MuSig2, ML-KEM-768
  decapsulation, the ChaCha20-Poly1305 seal, the locked pool, and an early-exit
  compare and a secret-indexed table read that must be reported) and runs on
  every push in the `ctgrind` CI job. `uol-signer`'s own code reports nothing;
  the branches of `k256`'s ECDSA and BIP-340 signing on whether a nonce is valid
  and on the published signature are suppressed one source line at a time in
  `tools/ctgrind.supp`; ML-DSA's rejection sampling is reported inside its crate
  only (`docs/deviations.md` section 130).
- **The seeds and shares the signer keeps are in locked memory.** On Linux,
  each open seed and each FROST signing share now lives in one 40 KiB pool
  that is mapped on its own, locked with `mlock` (never written to swap) and
  marked `MADV_DONTDUMP` (left out of core files); a slot is wiped before it is
  given back. Where `RLIMIT_MEMLOCK` is too small, or off Linux, the pool is
  reported as not locked, never claimed: one warning on stderr, a first line in
  `uol doctor`, `locked_memory` in `uol run --json` and in the signer's
  `version`. `uol run --require-locked-memory` or `UOL_REQUIRE_MLOCK=1`
  refuses to sign without it (`UOL-KEY-017`). The working copies made during
  one operation and the phrase in the program are still not locked
  (`docs/deviations.md` section 129).
- **Messages between agents, and a bounded, deterministic schedule.**
  `send(agent, value)` (`envoyer`, `أرسل`) puts a plain value in another
  agent's mailbox, or the program's (`"program"`), and `receive()`
  (`recevoir`, `استقبل`) takes every message waiting, in the order sent. A
  message never carries a secret, a key handle or a stream (`UOL-AGENT-022`),
  goes to an agent of the program (`UOL-AGENT-023`), costs its sender one
  step, waits in a mailbox of at most 16 messages of at most 4096 bytes
  (`UOL-AGENT-024`), is delivered when its sender's turn ends, and is in the run
  record (phase `message`). `schedule([spawn a(...), spawn b(...)], rounds)`
  (`ordonnancer`, `جدول`) runs up to 16 agents for up to 100 rounds, in the
  order written, one turn each per round, delivering a round's messages when it
  ends; each agent's budget covers all its turns, and one that runs out or
  fails stops without stopping the others (`UOL-AGENT-026`, phase `schedule`
  in the record). No message reaches or leaves an agent in mode `sign`, which
  joins no schedule (`UOL-AGENT-025`); a proposing agent neither sends nor
  receives (`UOL-AGENT-020`), and an act step may. No clock and no thread:
  a timer is the host's (`examples/agent_messages.uol`, `docs/deviations.md`
  section 128). No compiled target emits them (`UOL-CODEGEN-003`).

- **`plan` and `act`: an agent proposes, the program decides, then it acts.**
  `plan(spawn name(args))` (`planifier`, `خطط`) runs an agent to hear the
  steps it would take, each an action (one of the program's functions, or a
  builtin that reads) and its arguments; a proposing agent reads and does not
  write its memory. The plan comes back with a digest, and the interpreter
  keeps its own copy. `act(plan)` (`agir`, `نفّذ`) runs those steps in order,
  in the agent's sandbox, under its mode and within its budget, once, and
  records each one (`phase` and `action` in `--agent-record`, `uol agents`,
  `uol dbg` and `--json`). A plan changed after it was proposed, a step above
  the agent's mode, and any step that signs, broadcasts or touches key
  material are refused before the first step runs; a budget that runs out
  stops the plan at that step, and nothing after it runs
  (`UOL-AGENT-013` to `-021`, `examples/agent_plan.uol`,
  `docs/deviations.md` section 127). No compiled target emits them
  (`UOL-CODEGEN-003`).

- **A local language model, declared like a node.** `model m =
  local("http://127.0.0.1:11434")` (`modèle`, `نموذج`) names a model served on
  this machine through the OpenAI-style chat completions API (Ollama,
  llama.cpp's server, vLLM, LM Studio), and `ask(m, prompt[, options])`
  (`demander`, `اسأل`) returns its answer as text marked untrusted. Only this
  machine is accepted, and `ask` is refused in sign and audit programs, so a
  model's answer never decides what is signed (`UOL-MODEL-001` to `-004`,
  `examples/model.uol`, `docs/deviations.md` section 80).
- **Air-gapped Solana signing** in Keystone's QR format: `sign_request`,
  `sign` with `{"request": ...}` and `attach_signature` take a
  `sol-sign-request` and a `sol-signature` for a SOL transfer, the request
  read from the validator with no key, the signature made with no node
  (`examples/airgap.sol.uol`, `docs/deviations.md` section 79). Proven on
  solana-test-validator.
- **`checkup(node, address[, options])`** (`bilan`, `فحص_أمني`): the scam
  detector's checks of one EVM address in one call, from the program's own
  node: an EIP-7702 delegation of the account itself, approvals still in force
  (to an address with no code, to a delegated account, to a contract that can
  destroy itself or be replaced, unlimited), and tokens sent unasked, above all
  those named like a token it really holds. Each finding has a severity, what
  and why, and for an approval the transaction that revokes it
  (`UOL-CHECKUP-001`, `examples/checkup.uol`, `docs/deviations.md`
  section 78).
- **What an EVM transaction will move, before it is signed.** A transaction
  with calldata is traced on the node (`debug_traceCall`, call tracer with
  logs); the signed result carries `effects`: every token transfer, marked
  `out` when it leaves the account, every approval, and native value between
  contracts. An approval granted through another contract is held to the same
  rules as one in the calldata. A trace of more than 2,000 calls is refused
  (`UOL-SIM-004`, `docs/deviations.md` section 77). Proven on anvil.
- **`approvals(node, address[, options])`** (`autorisations`, `أذونات`): who
  may move an address's tokens. The node's own logs give every ERC-20 and
  ERC-721 `Approval` and every `ApprovalForAll` the address emitted; those still
  in force are listed with the amount, whether it is unlimited, whether the
  spender is a contract or a plain address, and the transaction that revokes
  it. On Solana, a token account's delegate. Before an EVM transaction is
  signed, an unlimited approval, an approval of a whole collection, or one to
  an address with no code is refused unless the transaction says so
  (`UOL-APPROVE-001` to `-006`, `examples/approvals.uol`,
  `docs/deviations.md` section 75). Proven on anvil.
- **`tokens(node, address[, options])`** (`jetons`, `رموز`): the tokens an
  address holds, found from the node's own logs, never an explorer or a token
  list. On EVM chains, every ERC-20, ERC-721 and ERC-1155 transfer to or from
  the address in a window of blocks, then each contract's balance, decimals and
  symbol; `unsolicited` marks a token the address only ever received, as
  airdropped scam tokens are. On Solana, the SPL token accounts
  (`UOL-TOKEN-001` to `-003`, `examples/tokens.uol`, `docs/deviations.md`
  section 74). Proven on anvil.
- **`guardians(phrase, plan[, passphrase])`** (`gardiens`, `أوصياء`): social
  recovery. The phrase is split among named groups of guardians (SLIP-39
  groups), and `threshold` members of any `need` groups give it back with
  `shamir_combine`; the smallest recovery is read back before the shares are
  handed out (`UOL-SHARE-004`, `examples/guardians.uol`, `docs/deviations.md`
  section 73).
- **Air-gapped EVM signing, in the QR format hardware wallets read.**
  `sign_request(node, from, tx)` (`demande_signature`, `طلب_توقيع`) builds an
  ERC-4527 `eth-sign-request` online with no key; `sign(key, chain, {"request":
  ...})` checks and signs it offline with no node, returning an
  `eth-signature`; `attach_signature(request, signature)` (`joindre_signature`,
  `أرفق_التوقيع`) checks who signed and gives the transaction to broadcast.
  Uniform Resources (CBOR, Bytewords) are held to Blockchain Commons' published
  examples (`UOL-UR-001` to `-005`, `examples/airgap.evm.uol`,
  `docs/deviations.md` section 72). Proven on anvil.
- **`stream(nodes, "blocks" | "events"[, options])`** (`flux`, `تدفق`): new
  blocks (EVM, Bitcoin-family, Solana) or decoded contract events (EVM) from
  one node or several, read by a `for` loop that asks again only when it has
  used what it holds. Bounded by a count and a time; a block whose parent
  changed says `reorg: true` (`UOL-STREAM-001` to `-003`,
  `examples/stream.uol`, `docs/deviations.md` section 71). Proven on bitcoind
  and anvil.
- **`rotate(old, new, chain[, options])`** (`changer_clé`, `بدّل_المفتاح`)
  moves everything from an old key to a new one: a statement signed by both
  keys in the chain's own message form (EIP-191, BIP-137, Ed25519) and a signed
  sweep of the old address, which the program broadcasts.
  `verify_rotation(proof)` checks a proof offline. Transactions also take
  `"amount": "all"` (`"value": "all"` on EVM) to sweep an address. Proven on
  bitcoind (`verifymessage`, `signmessagewithprivkey`) and anvil (`eth_sign`)
  (`UOL-ROTATE-001` to `-004`, `examples/rotate.uol`, `docs/deviations.md`
  section 70).
- **The private key stays in `uol-signer`.** The BIP-39 seed is computed and
  kept in Rust behind a handle; an account holds that handle and a path, never
  the key's bytes, and every signature, MuSig2 round and nonce seal names the
  handle. A closed seed is wiped; a key from a restarted signer is refused
  (`UOL-KEY-013` to `UOL-KEY-015`, `docs/deviations.md` section 69).
- **`wait_tx(node, hash[, confirmations[, seconds]])`** (`attendre_tx`,
  `انتظر_المعاملة`) waits on the user's own node until a transaction is that
  deep, failed, or the time is up (at most an hour), on EVM, Bitcoin-family and
  Solana nodes. A timeout is an answer, not a refusal (`UOL-WAIT-001`,
  `UOL-WAIT-002`, `examples/wait.uol`, `docs/deviations.md` section 68).
  Proven on anvil and regtest.
- **Signing in parallel.** `uol psbt combine` merges copies of one PSBT that
  signers filled at the same time (BIP-174's combiner), refusing any field two
  copies disagree on, and finishes a MuSig2 spend once every partial signature
  is in; `uol frost finalize` finishes a FROST one with the group's public file
  (`UOL-PSBT-010`, `UOL-PSBT-011`, `docs/deviations.md` section 67). Checked
  against bitcoind's `combinepsbt` on regtest.
- **FROST signs in Rust.** The nonces, their commitments and each signature
  share are computed by `uol-signer` with `k256`, and `uol-ct` measures both
  steps (`frost-commit`, `frost-sign-share`): no timing leak seen. Every
  multiplication of a secret in the dealer and the key generation also goes
  through `uol-signer` (`docs/deviations.md` sections 63 and 65).
- **FROST with no dealer.** `uol frost dkg begin`, `round2` and `finish` make a
  k-of-n key on the participants' own machines, so no one ever holds it: each
  proof of knowledge and each share is checked and its sender named when it is
  wrong, the shares travel encrypted to their recipient, and every machine
  prints a fingerprint to compare (`UOL-FROST-008` to `011`,
  `docs/deviations.md` section 66). Proven on regtest.
- **FROST, k of n (RFC 9591).** `uol frost deal` makes a k-of-n Taproot key
  with a share file for each signer and a public commitment that `uol frost
  check` holds each share to; `psbt(node, address, {..., "frost": group_key})`,
  then `uol frost nonce` and `uol frost sign` on each signer's machine, spend it
  with any k of them, as an ordinary BIP-340 key-path signature. Checked against
  the published vectors of both ciphersuites, proven on regtest
  (`UOL-FROST-001` to `007`, `docs/deviations.md` section 65).
- **MuSig2 across machines (BIP-373).** `psbt(node, shared, {..., "musig":
  [keys]})` records the participants; `sign(key, chain, {"psbt": p, "musig":
  "nonce"})` and then `{"musig": "sign"}` run each signer's two rounds on their
  own machine, and the last signer finalises. The secret nonce is kept sealed
  and private between the rounds and erased before it signs
  (`UOL-MUSIG-004` to `007`, `docs/deviations.md` section 64). Proven on regtest.
- **Constant time, measured.** `uol-ct`, a dudect-style timing test of ECDSA,
  BIP-340, Ed25519, BIP-32 and ML-DSA signing, with a leaky and a constant-time
  control; no leak seen in the constant-time targets at 100,000 measurements,
  ML-DSA's rejection loop reported as expected. Weekly in CI
  (`.github/workflows/ct.yml`, `docs/deviations.md` section 63).
- **`try ... catch err ... end`** (`essayer ... attraper`, `حاول ... التقط`): a
  refusal is bound to `err` as a map of `code`, `message` and `line`, and the
  run goes on. Security, mode, secret, key, capability, entropy, loop and proof
  refusals are never caught, and `try` and `secure` do not mix (`UOL-TRY-001`).
  The compiled targets refuse it for now (`UOL-CODEGEN-033`,
  `examples/errors.uol`, `docs/deviations.md` section 62).
- **ABI files for contracts.** `read_contract`, `events` and `calldata` also
  take `<abi>:<name>`: a standard ABI registry-lab ships (`erc20:balanceOf`,
  `erc721:Transfer`) or a JSON ABI file, plain or a Foundry or Hardhat artifact
  (`out/Token.json:transfer`). An overloaded name takes its types
  (`UOL-ABI-007`, `docs/deviations.md` section 61).
- **Contracts without an explorer.** `read_contract(node, address, signature[,
  args])` (`lire_contrat`, `اقرأ_العقد`), `events(node, address, event, from,
  to)` (`événements`, `أحداث`) and `calldata(signature[, args])`
  (`données_appel`, `بيانات_الاستدعاء`) take a function or event as its Solidity
  signature and encode and decode it locally: `eth_call` and `eth_getLogs` go to
  the user's node, the answer is decoded strictly, and a revert says why
  (`UOL-ABI-001` to `006`, `examples/contract.uol`, `docs/deviations.md` section
  61). Checked against the Solidity specification's examples, fuzzed, and proven
  on anvil.
- **Post-quantum attestations on the audit log and the SBOM.** `uol attest
  sign FILE --key-file SEED` writes `FILE.sig`, signed with Ed25519 and
  ML-DSA-65 by the keys packages use; `uol attest verify FILE --trust TRUST
  [--strict-pqc]` checks both. A signed audit log shows a cut tail, which its
  hash chain alone cannot (`UOL-ATTEST-001` to `004`, `docs/deviations.md`
  section 60).
- **Shamir backup of a phrase (SLIP-39).** `shamir_split(phrase, threshold,
  count)` (`partager_phrase`, `قسّم_العبارة`) gives SLIP-39 shares, any
  `threshold` of which `shamir_combine(shares)` (`réunir_parts`,
  `اجمع_الأجزاء`) turns back into the same phrase. Made and read in
  `uol-signer`; all 45 reference vectors pass (`docs/deviations.md` section 59,
  `examples/shamir.uol`).
- **Post-quantum package signatures.** `uol pkg sign` signs with ML-DSA-65
  (FIPS 204) beside Ed25519, from the same seed; the trust file can name both
  keys, and `uol pkg verify --strict-pqc` (and `install`) refuses a package
  without a trusted ML-DSA signature (`UOL-PKG-011`, `UOL-PKG-012`). Checked
  against NIST's ACVP vectors (`docs/deviations.md` section 58).
- **MuSig2 (BIP-327).** `musig_key(chain, [public keys])` (`clé_musig`,
  `مفتاح_مشترك`) gives the Taproot address that several signers hold together;
  `sign([phrase_a, phrase_b], chain, tx)` spends it with one Schnorr signature.
  Every BIP-327 vector passes, in Python and in `uol-signer`; a spend is
  accepted and mined by bitcoind (`docs/deviations.md` section 57,
  `examples/musig.uol`).
- **Parser fuzzing.** `fuzz/parsers.py` checks that every parser of outside
  bytes reads an input or refuses it, on mutated and generated inputs: 250 per
  parser on every push, 20 000 a week (`docs/fuzz.md`).
- **`--locale fr|ar`, code by code where money is at stake.** 48 refusals
  (addresses, fees, simulation, look-alikes, modes, secrets, keys, PSBT, SPV,
  reorgs, EIP-1186 proofs) have their own French and Arabic line; the rest keep
  their group's (`docs/deviations.md` section 54).
- **`account_proof(node, address, slots)`: EIP-1186.** An EVM balance and
  storage slots proven against the state root of a block whose hash is
  recomputed from its fields. Proven on anvil (`docs/deviations.md` section 53,
  `examples/account_proof.uol`).
- **`inclusion(node, txid)`: SPV for Bitcoin.** The merkle proof, the proof of
  work and the header chain are checked locally; the confirmations are the
  headers that pass. Proven on regtest (`docs/deviations.md` section 52,
  `examples/spv.uol`).
- **`finality_detail`.** Balances and `watch` rows carry the finality of
  specification v1.1 (`pending | confirmed(n) | safe | finalized`) beside the
  old field, and Bitcoin reads carry their confirmations
  (`docs/deviations.md` section 51).
- **`inspect(node, address)`.** The code at an EVM address, read on the user's
  node and analysed locally: account, contract or EIP-7702 delegation, and
  flags for selfdestruct, delegatecall, upgradeability and owner controls.
  Proven on anvil (`docs/deviations.md` section 50, `examples/inspect.uol`).
- **`tip`, `reorg` and `health`.** A chain's tip with the hashes below it; the
  depth of a reorganisation since an earlier tip; each endpoint of a node called
  healthy, lagging, forked or unreachable. Proven on regtest with a 3-block and
  an 11-block reorg (`docs/deviations.md` section 48, `examples/chainstate.uol`).
- **`lookalike(address, known)` and the address book.** Address poisoning is
  caught locally against the user's own list, and a transaction that carries
  `"known"` is refused (`UOL-SCAM-001`) when its recipient resembles one of them
  without being it (`docs/deviations.md` section 49, `examples/lookalike.uol`).
- **Taproot (BIP-86).** A path with purpose 86' is a Taproot account: bech32m
  address, key-path spends signed with BIP-340 Schnorr by `uol-signer`, directly
  or through a PSBT. Held to the BIP-340 and BIP-86 vectors, and proven on
  regtest (`docs/deviations.md` section 47, `examples/taproot.uol`).
- **PSBT for the air-gapped workflow.** `psbt(node, from, tx)` builds an
  unsigned BIP-174 PSBT online, in `mode read`, with no key;
  `sign(key, chain, {"psbt": ...})` signs it offline under `--airgap`, shows each
  output, checks the fee and the amounts it can prove, and finalises it. Proven
  on regtest in both directions with bitcoind (`docs/deviations.md` section 46,
  `examples/psbt.uol`).
- **`uol-signer`: every derivation and signature in Rust.** BIP-32, SLIP-0010,
  ECDSA (RFC 6979, low-s, recovery id) and Ed25519 from RustCrypto `k256` and
  `ed25519-dalek`, with zeroized secrets, in a process the sidecar starts once.
  Held to published vectors and, byte for byte, to the Python reference, which
  now only answers when the signer is not built and says so
  (`docs/deviations.md` section 45).
- **Specification v1.1.** `docs/spec-v1.1.md` (and `docs/fr/spec-v1.1.md`)
  applies the corrections to the owner's original specification: the real
  method and lab names, finality as `pending | confirmed(n) | safe | finalized`,
  post-quantum off chain, agents limited to `read` and `audit`, labs as test
  oracles with audited Rust crates in production, and the order of work that
  follows. The licence question is left to the owner.
- **`--locale fr|ar`**: under each refusal, what it means in French or Arabic,
  for every refusal group, held complete by a test. It was a documented refusal.
- **`quorum(node, method, params)`** (`إجماع`): one read sent to every endpoint
  of a node, the majority believed, the vote reported (`examples/quorum.uol`).
  Reads only (`UOL-RPC-023`), two endpoints or more (`UOL-RPC-024`).
- **`watch(address, nodes)`**: the read-only watch the specification names, with
  no key and no `secure` block; it runs under `--read-only`
  (`examples/watch.uol`).
- **Simulation before sending, and fee bounds.** Bitcoin runs `testmempoolaccept`
  and Solana `simulateTransaction` before anything is sent; EVM simulates the
  call before signing. Fees outside sane bounds are refused unless the program
  raises the bound on purpose (`UOL-FEE-001` to `-004`, `UOL-SIM-001` to `-003`).
  The Bitcoin result reports the fee actually paid, with the dust change it absorbed.
- `UOL-ADDR-001` to `-006`: address refusals, checked statically for literals
  (`crates/uol-core/src/address.rs`) and at run time for everything
  (`sidecar/uol_address.py`), against BIP-84, BIP-173, BIP-350 and EIP-55 vectors.
- [`docs/progress.md`](docs/progress.md): how much of the specification is built,
  phase by phase and requirement by requirement, and the amendments the
  specification needs.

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
