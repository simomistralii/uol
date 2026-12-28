# Limits: what does not work, and what the tests actually prove

Read this before believing anything in the guide.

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
  no version solver: `uol pkg` knows three actions, and any other action is
  refused with `UOL-PKG-010` naming the three, while a version that floats is
  `UOL-PKG-006`. Nothing is silently skipped. A signature is only accepted from a key listed in the trust file you
  pass; a key carried inside the package proves nothing and is refused.
- **The tooling is thin.** `uol fmt`, `uol dbg`, `uol dap`, `uol pkg` and
  `uol lsp` exist. `uol dbg` prints a trace, or with `--break` stops at
  breakpoints and takes commands from standard input (step, next, print,
  locals, where). `uol dap` drives the same debugger from an editor over the
  Debug Adapter Protocol: line breakpoints, stepping, pause, the stack, the
  names in sight, secrets scrubbed. Neither has watchpoints or conditional
  breakpoints; in the editor values do not expand, `evaluate` reads one name
  and runs no expression, the program's output arrives at each stop rather
  than as it prints, and no editor extension is shipped (VS Code needs one to
  name the debugger type).
  There is no package manager with a registry (see the `uol pkg` entry above).
  Code generation exists for JavaScript, WebAssembly (integers, booleans and their functions), C,
  Rust and Java (the JVM), with OCI images of the Rust target's static executable, and bindings
  for Python and JavaScript; Kotlin and Swift refuse by name with the reason (Java is not Kotlin).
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
- **Dotted constructors are sugar, not methods.** `Node.rpc(url)`,
  `EntropySource.hardware()`, `Wallet.from_mnemonic(...)` and
  `KeyHandle.software_export(...)` are read as their canonical spellings and
  `uol fmt` prints the canonical one, so a file written with them comes back
  without them. They stand only where the canonical form stands (`Node.rpc`
  declares a node, an entropy source is a statement); there are no other
  methods, and `x.f(...)` is refused (`UOL-PARSE-007`, `UOL-PARSE-014`).
- **Most of the specification's type names are still refusals.** `Hash`,
  `GenesisHash`, `Finality`, `Network`, `Amount`, `ChainId`, `Signature`,
  `FeeRate` and `Address[chain]` are checked with their contents; a bare
  `Address`, `PublicKey` and the other nominal types name what a value is for
  and are checked by the builtins that take them, not where they are bound;
  and `PSBT`, `ZKProof` and the rest of the owner's list are `UOL-TYPE-002`. A
  `Signature` is checked by its shape, never verified. C and WebAssembly refuse
  a program that declares one of the nine, and the JavaScript, Rust and Java
  targets one that declares `Address[chain]` (`UOL-CODEGEN-036`), whose address
  rules they do not carry (deviations sections 132, 136 and 139).
- **What is next, and why.** [`roadmap.md`](roadmap.md) lists the decided pieces
  of work with their reasons; the signing path in C is first.
- **Agents are one construct, not a runtime.** `agent` + `spawn` give a real
  sandbox (own scope, own output buffer, step budget, mode ceiling, no secrets
  from outside, no nesting) and a lifecycle you can read: every run ends
  `finished` or `failed`, the report says which with a code and a message, and
  `uol dbg` prints the record. A failing or runaway agent is a value the caller
  branches on, not an error that ends the program. A run can leave a record:
  `uol run file.uol --agent-record agents.jsonl` appends one JSON object per agent
  - name, status, steps, code, message, what it printed and what it returned - and
  `uol agents --record agents.jsonl` reads it back after the process is gone. What
  that is not: there is no scheduler in the sense of a clock or a queue - agents
  run in the order the program spawns them - nothing resumes a half-finished
  agent, there is no concurrency and no self-modification (messages and a
  bounded schedule in rounds are below).
  `plan(spawn name(args))` hears what an agent proposes (it may read, not write
  its memory) and `act(plan)` runs those steps in order, under the agent's mode
  and budget, once: a plan changed after it was proposed (`UOL-AGENT-016`), a
  step above the mode or one that signs (`UOL-AGENT-017`) is refused before any
  step runs, and a budget that runs out stops the plan at that step
  (`UOL-AGENT-019`, section 127). That is the schedule of one plan, not a
  scheduler, and the approval is the program's code, not a person asked. An agent keeps a memory between runs
  (`remember`, `recall`): one JSON file per agent name in the user's state
  directory, at most 64 KiB, never a `@secret`, trusted as this machine's own
  record (section 99). `--agent-steps N` caps what every agent in a run may use together: a
  spawn past the cap does not run, returns `status: "skipped"` with
  `UOL-AGENT-009`, and the program carries on. Agents send each other plain
  values: `send(agent, value)` and `receive()`, with `"program"` as the
  program's own mailbox; a message carries no secret, key handle or stream
  (`UOL-AGENT-022`), costs its sender one step, waits in a mailbox of at most 16
  messages of at most 4096 bytes each (`UOL-AGENT-024`), is delivered when its
  sender's turn ends, and is in the run record. `schedule([spawn a(...), spawn
  b(...)], rounds)` runs agents in rounds, in the order written, at most 16
  agents and 100 rounds, each agent's budget covering all its turns: one that
  runs out stops and the others go on. That is a bounded, deterministic
  schedule in one process, not concurrency and not a clock: running a program
  every ten minutes is cron's or a service's job, and a mailbox lives for one
  run. No message reaches or leaves an agent in mode `sign`, and a message never
  lets an agent do what its own mode refuses (`UOL-AGENT-025`, section 128).
- **The seven crypto agents ship, and they run when they are run.**
  `reorg_guardian(node, depth)` is written in UOL and added to a program that
  spawns it: each run compares the node's tip with the one it kept and alerts on
  a reorganisation of `depth` blocks or more, or deeper than twelve. It sees
  what happened between two runs, not while none is running, so how soon it
  alerts is how often it is run (cron, a timer). It reads one endpoint, and
  Solana is refused, as by `reorg`. `scam_detector(node, address, known)`
  compares an address with the user's own list and, on an EVM chain, reads its
  code and runs `checkup`; on other chains only the look-alike check applies,
  and a check that could not run makes the verdict `unknown`, never `clean`.
  `pqc_migrator(node, addresses)` says which addresses have shown their public
  key (`exposure`: an EVM account that has sent a transaction or signed a
  delegation, a Taproot or Solana address) and writes a plan; a hashed Bitcoin
  address is `unknown`, because a node without an address index cannot tell
  whether it has spent, and a signature given off the chain is not seen. It
  moves nothing. `watch(address, nodes)` reports the balances that changed
  since its last run, one wake per change seen between two runs; a balance
  that changed and changed back between them is not seen. `audit_curve(curves)`
  re-runs `audit` on each curve and alerts when a check fails, a curve offers
  under 120 bits, or a report differs from the last run's; `audit` checks the
  parameters UOL holds for three curves, not the signer's code.
  `detect_attack(node, txs)` reads the EVM transactions it is given and finds a
  reused ECDSA nonce, a missing chain id and a high `s`; it cannot find an
  account's transactions by itself (a node has no index by sender), and Bitcoin
  signatures are not read. `propose_patch(program)` repairs three refusals
  that have one repair keeping the program's meaning (no mode, an EVM address
  with no checksum, credentials in an endpoint), checks the result and returns
  it; it writes, runs and signs nothing, and never repairs a failed checksum
  (`docs/deviations.md` sections 99 to 105).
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
- **Three chains are run against a real node, on a schedule.**
  `btc-regtest`, `eth-devnet` and `sol-local` have tests that start `bitcoind`,
  `anvil` and `solana-test-validator`, send a real transaction and assert the node
  accepted and mined it. They skip in the build that runs on every push, which
  installs none of the three, and run in
  [`nodes.yml`](https://github.com/simomistralii/uol/blob/main/.github/workflows/nodes.yml): `bitcoind` and `anvil` every
  night, the Solana validator every week, and on demand for a change that
  touches a chain. [`PROVENANCE.md`](PROVENANCE.md) has a column that says which
  row is which. The end-to-end demo and every other chain run against
  `scripts/mocknode.py`; the RPC methods are the ones real nodes serve, so
  pointing at a real node is a config change, but for those chains it is
  unproven here and this page will not pretend otherwise.
- **Addresses are checked, but a Solana typo cannot be.** Every address is
  decoded in full before it is signed or read (`UOL-ADDR-001` to `-006`,
  `docs/deviations.md` section 40): Bech32 and Bech32m checksums, the network's
  prefix or version byte, EIP-55 on EVM destinations, 32 bytes for Solana.
  Solana addresses carry no checksum, so a changed character that still decodes
  to 32 bytes is a different valid key, and nothing here can tell.
- **`--locale fr|ar` explains, it does not translate every word.** Under each
  refusal it adds what that refusal group means in French or Arabic; the
  generated detail stays in English (`docs/deviations.md` section 44).
- **`quorum` is a vote among your own nodes.** `quorum(node, method, params)`
  asks every endpoint of a node the same read and reports who agreed; it refuses
  writes and nodes with one endpoint (`docs/deviations.md` section 43). Nodes
  that share a snapshot can agree on the same mistake.
- **`watch` reads an address with no key.** `watch("0x...", [eth, bnb])` is a
  read that runs in `mode read` and under `--read-only`; `watch` with a mnemonic
  still needs `secure { }` (`docs/deviations.md` section 42).
- **Every send is simulated first, and fees are bounded.** Bitcoin asks the node
  `testmempoolaccept`, Solana `simulateTransaction`, EVM simulates the call
  before signing; a fee rate outside 1 to 1000 sat/vB, a fee not smaller than
  the amount, or more than 0.1 of the native unit in EVM fees is refused unless
  the program says so (`docs/deviations.md` section 41). A simulation is only
  true for the state the node saw at that moment.
- **EVM transactions are proven from their block's roots.** `inclusion(node,
  txhash)` on an EVM chain encodes every transaction of the block again (legacy
  and types 1 to 4), checks each against its hash and rebuilds the transactions
  root, then rebuilds the receipts root from every receipt, so the status, gas
  and logs it gives are the block's own. With `{"beacon": node, "checkpoint":
  root}` the block is linked by parent hashes to the finalized block the light
  client verified, at most 8,192 blocks below it. Blob and EIP-7702
  transactions are encoded as their EIPs say but have not been met on a node,
  and a pre-Byzantium receipt is refused (`docs/deviations.md` section 95).
- **A Solana transaction is proven by its signatures, not by a block.**
  `inclusion(node, signature)` on Solana checks every signature the message
  requires and that the first is the one asked for, so the signers, the
  accounts and the instructions (a transfer's recipient and lamports) are
  proven. Whether it is in a finalized block, its slot and whether it succeeded
  are the endpoints' word, listed under `node_reported`: Solana has no light
  client UOL can run. With several endpoints they must all agree, which narrows
  the trust without removing it. Lookup tables are named, not read
  (`docs/deviations.md` section 98).
- **Light clients prove inclusion; Bitcoin's chain, from a checkpoint.**
  `inclusion(node, txid)` checks a Bitcoin merkle proof, the work and the links
  of the headers above the block. Given a checkpoint
  (`inclusion(node, txid, {"checkpoint": {"height": ..., "hash": ...}})`), every
  endpoint's headers above it are held to Bitcoin Core's header rules (exact
  difficulty, median time, no more than two hours ahead) and the chain with the
  most work wins (section 88); a block's contents and signet's block signature
  are not checked, and at most 10,000 headers are read. `account_proof(node,
  address)` checks an EIP-1186 proof against a header whose hash is recomputed;
  with `{"beacon": node, "checkpoint": root}` the header is the finalized
  execution block a consensus light client verified, and otherwise the node's
  latest (`docs/deviations.md` sections 52, 53 and 93).
- **Ethereum's consensus light client starts from a root you trust.**
  `light_client(beacon, root)` follows the sync protocol (Altair to Fulu) from a
  beacon block root the program trusts: an update is taken only with the sync
  committee's BLS signature and the Merkle branches into the signed state. The
  root must come from a source the user trusts, and not be older than the
  weak subjectivity period (a few weeks) when it is first used; after that each
  run carries on from the state the last run verified from the same root, kept
  in the user's state directory (`{"fresh": true}` starts over). Updates are read
  from one beacon node, at most 128 periods, with no forced update after a
  period without finality. It
  passes the consensus specification's light client sync cases on the minimal
  preset and a beacon node that serves them; it has not run against a mainnet
  beacon node, and a fork after Fulu is refused until its changes are read
  (`docs/deviations.md` sections 92 and 93).
- **Reorgs are measured within twelve blocks.** `tip(node)` keeps the last
  twelve hashes; `reorg(node, earlier)` gives the depth inside that window and
  says when the fork is deeper. Solana is refused by `reorg`, and `health(node)`
  compares Solana endpoints by slot only (`docs/deviations.md` section 48).
- **Scam detection is local and partial.** `lookalike(address, known)` and a
  transaction's `"known"` list catch address poisoning against the user's own
  list; `inspect(node, address)` flags what EVM code can do (selfdestruct,
  delegatecall, upgradeable, owner controls, EIP-7702 delegation). Neither
  recompiles source, and the flags inform a program rather than stop a send
  (`docs/deviations.md` sections 49 and 50).
- **`try` catches refusals in the interpreter, JavaScript, Rust and Java only.**
  WebAssembly and C refuse a program with `try` (`UOL-CODEGEN-033`), and so
  does `certify`. In JavaScript the caught map has the interpreter's code and
  line; its message is that target's own wording, which differs for an Int past
  2^53 - 1 (section 123). In Rust and Java the map is the interpreter's, message
  included (sections 124 and 139). A broken rule is never caught,
  `try` and `secure` do not mix, and there is no `finally` and no way to raise
  a refusal of one's own (`docs/deviations.md` section 62).
- **A contract's ABI is the one the program gives.** `read_contract`, `events`
  and `calldata` take a function or event as its Solidity signature, or by name
  in a standard ABI from registry-lab (`erc20:balanceOf`) or a JSON ABI file, and
  encode and decode it locally; nothing checks that the ABI is what the contract
  was compiled from (a wrong
  signature reads as a revert or as data refused, never as a guessed value).
  `events` scans at most 10,000 blocks and 1,000 logs per call, and an indexed
  string, bytes, array or struct comes back as its hash, as the log stores it
  (`docs/deviations.md` section 61).
- **A checksum is not a guarantee everywhere.** A one-character typo in a
  Bech32 or Base58Check address is refused; an EVM address catches a changed
  letter case always, but another wrong hex digit only most of the time (EIP-55,
  measured under 1 %), and a Solana address has no checksum. Use `known` for the
  addresses you pay. The Python parsers are fuzzed by blind mutation
  (`docs/deviations.md` section 55); UOL's Rust readers are fuzzed with coverage
  guidance, but with no sanitizer: a memory error that does not crash is not
  seen, as ASan needs a nightly compiler (`docs/deviations.md` section 131).
- **Shamir backup splits a BIP-39 phrase, in SLIP-39 shares.** One group of up
  to 16 shares. What is split is the phrase's entropy, so `shamir_combine` gives
  the same phrase back; a SLIP-39 wallet such as Trezor's would derive other keys
  from these shares, since it uses the secret as a BIP-32 seed. Multi-group
  sharing is in `uol-signer` but not in the language, and a wrong passphrase
  gives another phrase without an error, as SLIP-39 defines it. The GF(256)
  arithmetic is not constant time (`docs/deviations.md` section 59).
- **Streams read new blocks and events one at a time, with no `async`.**
  `stream` is read by a `for` loop, which asks again only when it has used what
  it holds, within a count and a time. Events are EVM logs only; a replaced
  block is marked but not followed back to the fork, and Solana blocks are read
  at the confirmed level (`docs/deviations.md` section 71).
- **A model is text in, text out, and only in read programs.** `ask` sends a
  prompt to a model on this machine and returns its text; there are no image,
  audio or video primitives, no tools for the model, no streaming, and a model
  is never asked in a program that signs (`docs/deviations.md` section 80).
- **Solana is signed offline only for a SOL transfer.** `sign_request` and
  `sign` with a request take a `sol-sign-request` for one System Program
  transfer; the blockhash expires about a minute after it is read, and the
  format has not been tried with a Keystone device (`docs/deviations.md`
  section 79).
- **The checkup is run when the program asks.** `checkup` gathers the scam
  detector's checks of one EVM address (its own code, approvals, unasked
  tokens) with a severity for each; nothing watches on its own, and its window
  of blocks is that of `tokens` and `approvals` (`docs/deviations.md`
  section 78).
- **What a transaction will move is read from a trace, where the node allows
  one.** Before an EVM transaction with calldata is signed, `debug_traceCall`
  lists the token transfers and approvals it would make; most public endpoints
  do not offer it, and then `effects` says the call was not simulated. Nothing
  is refused because tokens leave the account (`docs/deviations.md`
  section 77).
- **The phrase stays in uol, but in the program's memory until the run ends.**
  `uol run` keeps a BIP-39 phrase in its own process, with the signer: the
  Python sidecar receives a seed handle, and new phrases and Shamir backups are
  made in uol. The phrase is a string in the program until the run ends, the
  cross-check against hd-wallet-lab does not run for it, and
  `UOL_SIGNER=python` keeps the old path on purpose (`docs/deviations.md`
  section 76). Every copy it frees is wiped first, and on Linux the process
  writes no core file and no other process can read it (section 81). Only the
  seeds and FROST shares the signer keeps under a handle are in locked memory,
  out of swap and out of core files (section 129): the phrase itself, and the
  working copies made during one derivation or signature, are not locked, so a
  live copy can still reach swap.
- **Locked memory depends on the locked-memory limit, and on Linux.** The
  signer's pool is 40 KiB. Where `RLIMIT_MEMLOCK` (`ulimit -l`) is smaller, or
  off Linux, it is not locked: one warning on stderr, and `uol doctor` and
  `uol run --json` (`locked_memory`) say so, but the program still runs unless
  `--require-locked-memory` or `UOL_REQUIRE_MLOCK=1` asks for the refusal
  (`UOL-KEY-017`). Locked pages still reach a hibernation image, and a virtual
  machine's host can swap them (`docs/deviations.md` section 129).
- **Approvals are found in a window of blocks too, and the check before
  signing reads calldata only.** `approvals` lists what is still in force among
  the approvals emitted in up to 10,000 blocks. The check refuses an unlimited
  `approve`, `increaseAllowance` or Permit2 approval, a `setApprovalForAll`, and
  an approval to an address with no code unless the transaction says it means
  it; it does not see an approval granted by an off-chain signature (EIP-2612
  `permit`), and an ERC-721 `approve` of a token ID of 2^255 or more reads as
  unlimited (`docs/deviations.md` section 75).
- **Tokens are found in a window of blocks, from the node's own logs.**
  `tokens` reads up to 10,000 blocks per call (the last 10,000 by default), so
  a token received earlier and never moved since is missed unless the program
  names its contract or a wider window is read in parts. A token's name and
  symbol are what its contract says; `unsolicited` marks what the address only
  ever received. Bitcoin-family chains have no token standard UOL reads
  (`docs/deviations.md` section 74).
- **Key rotation moves one address to another, with a proof.** `rotate` signs a
  statement with both keys and sweeps the old address, on EVM, Bitcoin-family
  (proven on regtest) and Solana chains. On EVM what the fee cap does not use
  stays on the old address; a Taproot proof uses UOL's own BIP-340 form, since
  BIP-137 has none; tokens and other assets on the old address are not moved
  (`docs/deviations.md` section 70).
- **Social recovery splits a phrase among groups of guardians, offline.**
  `guardians` makes SLIP-39 groups; nothing reminds a guardian, checks that a
  share is still held, or rotates a group: a new plan means new shares for
  everyone (`docs/deviations.md` section 73).
- **Post-quantum signatures sign packages and UOL's own records, not
  transactions.** `uol pkg sign` and `uol attest sign` (for the audit log and the
  SBOM) add an ML-DSA-65 (FIPS 204) signature beside Ed25519, and `--strict-pqc`
  refuses one without a trusted ML-DSA key. No chain UOL talks to accepts a
  post-quantum signature on a transaction, so transactions keep their curves.
  An attestation covers the file as it was when signed: a log that grows after
  it must be signed again. The ML-DSA code is RustCrypto `ml-dsa` 0.1, checked
  against NIST's ACVP vectors, not audited (`docs/deviations.md` sections 58 and 60).
- **Post-quantum boxes seal a backup, not a transaction.** `pq_key(phrase)`
  gives a vault key that joins ML-KEM-768 (FIPS 203) with secp256k1;
  `pq_seal(key, text)` seals up to 4096 bytes to it and `pq_open(phrase, box)`
  opens them, in `uol-signer`. The vault is its phrase: there is no other way to
  open a box, no rotation of a vault key, and nothing that tracks which boxes
  exist. The ML-KEM code is RustCrypto `ml-kem` 0.3, checked against NIST's ACVP
  vectors, not audited (`docs/deviations.md` section 91).
- **MuSig2 is n-of-n, on Bitcoin Taproot key paths.** `musig_key(chain, keys)`
  gives the shared address; `sign([a, b], chain, tx)` spends it in one program,
  and a PSBT with BIP-373 fields carries the two rounds between machines. Each
  machine keeps its secret nonce sealed in a state directory between the rounds
  (sealed inside `uol-signer` with ChaCha20-Poly1305, which it alone opens,
  once; sections 86 and 90), so that
  directory must stay private; the signers can fill copies in parallel
  and `uol psbt combine` merges them, refusing any field two copies disagree
  on (`docs/deviations.md` section 67). Script paths and threshold ECDSA for EVM are not
  built (`docs/deviations.md` sections 57 and 64).
- **FROST (k of n): a dealer, or a key generation with everyone online.**
  `uol frost deal` makes the key on one machine; `uol frost dkg` makes it with
  no dealer, but every participant must take part in all three steps and
  compare the fingerprint, and a wrong share stops it rather than excluding its
  sender. Signing runs in `uol-signer` and is measured by `uol-ct`, which also
  reads the share file and keeps the share and the nonces (section 87); the key
  setup still evaluates polynomials in Python, once per key. The PSBT carries the rounds in UOL's own proprietary fields, as
  no BIP defines FROST fields yet (`docs/deviations.md` sections 65 and 66).
- **Zero knowledge is verifiers only: Groth16 on BN254 and BLS12-381, and
  KZG point evaluation.** `zk_verify(vk, proof, public)` checks a proof in
  snarkjs's format: on BN254 with a pairing computed in the sidecar, the same
  answer as Ethereum's precompiles; on BLS12-381 in Rust (`uol-core`) with the
  `bls12_381` crate, every point checked on its curve and in its subgroup.
  `kzg_verify(setup, commitment, z, y, proof[, versioned_hash])` is EIP-4844's
  point evaluation, checked against the consensus specification's 122 cases,
  and only under a trusted setup the program declares (`UOL-ZK-005` from
  `uol check` otherwise); no setup is built in. There are no circuits in the
  language, no prover, no other proof system (PLONK, STARKs) and no blob-level
  KZG; the BLS12-381 Groth16 test proof comes from UOL's own test prover, not
  from snarkjs. Neither verifier is constant time, which a verifier, holding no
  secret, does not need (`docs/deviations.md` sections 89 and 138).
- **PSBT is version 0, for P2WPKH and Taproot key-path inputs.**
  `psbt(node, from, tx)` builds one online with no key;
  `sign(key, chain, {"psbt": ...})` signs it offline with no node. PSBT v2,
  Taproot script paths and an in-language broadcast of a PSBT signed on another
  machine are not built (`docs/deviations.md` sections 46 and 47).
- **A message is signed in each chain's message format, and only that.**
  `sign(phrase, chain, "<hex>")` signs EIP-191 messages on EVM chains, BIP-137
  messages on Bitcoin, Litecoin and Dogecoin and Solana off-chain messages (v0);
  there is no way to sign a bare 32-byte digest. A Bitcoin Taproot address
  signs with BIP-322's simple variant (section 85); BIP-322's full and
  proof-of-funds variants, script-path and multisig proofs, and Taproot on
  Litecoin are not built, and a Solana message must be text
  (`docs/deviations.md` section 83). EIP-712 typed data is signed for one
  chain only, and a permit or a marketplace order only when the program says
  `"approval": true` (section 84); Permit2's batch forms are refused or allowed
  as a whole, and their amounts are not summed.
- **Air-gapped signing reads and writes QR texts, animated ones included.**
  `sign_request`, `sign` with `{"request": ...}` and `attach_signature` speak
  ERC-4527 (`eth-sign-request`, `eth-signature`) for EIP-1559 transfers and
  calls with no access list, and Keystone's `sol-sign-request` for a SOL
  transfer (section 79). A request also comes as the frames of an animated QR
  code (`parts`, BCR-2020-005's fountain code, checked against the reference's
  own vectors), and a list of frames is read in any order with some missing
  (section 82). Messages, typed data and legacy transactions are not read; UOL
  does not draw or scan the QR codes themselves, and no hardware wallet has been
  tested against it (`docs/deviations.md` section 72).
- **A secret is followed through names, not through everything.** A branch, a
  loop condition, an assertion or an index on a `@secret` value is refused at
  check time, and so is one on any value made from it: a copy, a computed
  value, a loop variable, and a user function given it, whose body is checked
  with that parameter secret. What a builtin such as `derive` or `sign` returns
  is public. A name that once held a secret stays secret for the rest of the
  check. Such a value is also refused as anything sent to a node or a model,
  as the transaction given to `sign`, and as an argument of `spawn`. A
  diagnostic, the `uol dbg` trace and an agent's report show `[secret]` in its
  place; `print` still shows it on the user's own screen (`docs/deviations.md`
  sections 12 and 106 to 108).
- **Capabilities are checked by the interpreter, not the operating system.**
  `@capability(...)` on a function or an agent is checked through every call
  before the program runs, and again as it runs for what only the run decides
  (a computed `raw_rpc` method or `watch` argument, a plan's steps). The
  sidecar and the signer still run with the rights of the run, so these checks
  have no second wall behind them. A capability is an annotation, not a value:
  `Capability` and `SecureZone` are still refused as types (`UOL-TYPE-002`), and
  a capability names no node and no path. A function without `@capability` is
  bounded by its mode only (`docs/deviations.md` section 134).
- **Secrets are handled by `uol-signer`, in Rust.** Derivation and signatures
  go to RustCrypto `k256` and `ed25519-dalek`; the Python crypto stays as a
  reference that tests compare against. The seed and the private keys stay
  inside `uol-signer`: an account holds a handle and a path, never the bytes;
  the mnemonic still passes through Python, which normalises it
  (`docs/deviations.md` sections 45 and 69). Constant time is
  measured, not proven: `uol-ct`, a dudect-style test, sees no timing leak in
  BIP-340, Ed25519, BIP-32 derivation, FROST signing or the ChaCha20-Poly1305
  nonce seal, and sees the leak of an early-exit
  compare, its control. ECDSA stays below the leak threshold but in the
  "possible leak" band on cropped times (|t| 5 to 6), a value that did not grow
  from 200,000 to 1,000,000 measurements as a real leak would; ML-DSA signing
  is not constant time by design (`docs/deviations.md` section 63), and ML-KEM key
  expansion is not measured: its time follows the public matrix seed. ML-KEM-768
  decapsulation, used to open a post-quantum box, is **not called constant
  time**: no leak is seen above the noise, but the noise is large. An A/A
  control, two classes of the same random keys, reaches |t| 32 on GitHub's
  runner and 8.3 on the development machine on its own, so a leak smaller than
  that would not be seen. The weekly test calls such a run inconclusive, never a
  pass, and still fails on a leak well above its control (sections 94 and 96).
  `uol-ctgrind`, a ctgrind-style check under Valgrind's memcheck run on every
  push (`tools/ctgrind.py`), marks each secret undefined and sees no branch and
  no memory index on it in `uol-signer`'s own code, in Ed25519, ML-KEM-768
  decapsulation, ChaCha20-Poly1305 or the locked pool, and reports the branch
  and the table read of its two leaky controls. In `k256`'s ECDSA and BIP-340
  signing it sees fourteen branches, all on whether a nonce is valid (an event
  of probability 2^-128) or on the published signature; they are suppressed
  line by line, not removed. ML-DSA branches on its rejection sampling, inside
  its crate. It cannot see an instruction whose time depends on its operands,
  a path its inputs did not take, or code compiled for another target than
  x86-64 by another compiler than the pinned Rust 1.97.0 (`docs/deviations.md`
  section 130). Without `uol-signer` built, the Python
  reference signs and says so. Do not sign real funds with this build.
- **Most labs are wired through the index; four are vendored.** `requirements.lock`
  pins `hd-wallet-lab`, `chainlab`, `watchlab`, `np-hard-lab`, `ecdlp-lab` and
  `pcc-lab`. Derivation runs through `hd-wallet-lab` and, when it is installed,
  the built-in implementation runs too: a disagreement between them is an error,
  never a tie-break. Without those packages installed the sidecar still works and
  reports `backend: "uol builtin"`. `rpc-mesh`, `registry-lab`, `indexer-lab` and
  `curvecheck` are vendored under `vendor/` at pinned commits. The curve audit
  runs through `curvecheck` beside the built-in checks, and a disagreement on a
  property both compute is `UOL-AUDIT-001`; curvecheck carries secp256k1,
  Ed25519/Curve25519 and the NIST curves, not BN254 or BLS12-381, which `audit`
  checks with the built-in table alone, as pairing curves whose embedding degree
  12 is by design (deviations section 135); their pairing security is a
  published estimate, not computed. It audits parameters, not the code that
  signs with them.

## Tests, and what they prove

- 179 Rust core tests and 8 ABI tests: the AST equality across the three languages, code-switching in
  one file, bidi control characters, every refusal, arithmetic, loops,
  recursion, string and list behaviour, and that the canonical AST carries no
  source-language traces.
- 8 signer tests in Rust (BIP-32 vector 1, SLIP-0010 vector 1, RFC 8032, the
  RFC 6979 known answer, the anvil account, low-s with recovery) and 8 Python
  tests that require `uol-signer` and the Python reference to give the same
  bytes.
- 40 crypto tests: BIP-39 Trezor vector, BIP-32 vector 1 (five paths), BIP-84
  address vector, SLIP-0010 vector 1, RFC 8032 ed25519 vector 1, ECDSA
  signatures verified against their own public key, RFC 6979 determinism and
  low-s normalisation, keccak-256 and RIPEMD-160 known answers.
- 21 sidecar tests: the JSON-RPC protocol, bad input survival, egress refusals,
  fallback ordering, and that a derived private key never crosses the boundary.
- 937 Python tests: the demo in three languages, the chain table, the
- 937 Python tests: the demo in three languages, the chain table, the
  fallback visible in output, every refusal, the audit log, `--airgap`, and
  `--require-proof` both refusing an uncertified program and running a
  certified one, the code generation targets (each compiled and run, then diffed
  against the interpreter), the bindings, and the refusals each of them makes.
- 12 transaction tests and 5 Solana tests: RLP encoding, the mainnet refusal,
  the "not implemented" refusal for chains without a proven writer, and real
  devnet runs that require anvil, `bitcoind -regtest` and
  `solana-test-validator` to accept and mine the signed transactions.
- 21 PCC tests: the translation, the certificate, verification, a tampered
  certificate, a false assertion that must not certify, loops with a correct
  invariant (certifies), a wrong one (fails and names the verification
  condition) and none at all (refused with the syntax to add), pure-call
  inlining, and each refusal.

## What a compiled target adds to the limits

Three limits hold on every target, because a program past them would otherwise
exhaust the stack and abort with no code (deviations section 116): a chain of
more than 1,000 function calls (`UOL-RUN-016`), a source nested more than 1,000
deep, which includes a chain of more than 1,000 of one operator
(`UOL-PARSE-013`), and, in the interpreter only, more than 20,000 expressions and
blocks evaluated inside one another across calls (`UOL-RUN-016`).
A `range` holds at most 1,000,000 items, because it is a list in memory
(`UOL-RUN-017`, section 120).


The C target allocates built strings from a fixed one-megabyte arena. A program
that concatenates more than that stops with `UOL-RUN-020` and a non-zero exit;
the interpreter has no such ceiling, so a program that runs there can stop here.
That is a resource limit, not a language difference, and it fails loudly rather
than writing past the end. Everything else the C target cannot compile is refused
when it is built, with a code, before any binary exists.

The runtime refusals travel with the program too. `1 / 0`, `1 % 0`, an index
outside a list and a conversion that cannot be made stop the interpreter with
`UOL-RUN-013`, `UOL-RUN-004` and `UOL-RUN-010`; the C target already did, and the
JavaScript target answered `Infinity`, `NaN`, `undefined` and `NaN` and kept
going. JavaScript now checks each one and stops with the same code, and a
non-finite float prints `inf`, `-inf` and `NaN` there as it does in the
interpreter instead of `Infinity`.

Every runtime refusal is checked the same way, and the programs nobody wrote by
hand are checked by a seeded differential sweep ([`fuzz.md`](fuzz.md)). `tests/test_conformance_runtime.py`
holds the smallest program that makes the interpreter stop with each code the
compiled targets can reach - the `UOL-RUN-*` family, the loop checks and arity -
and runs each one through the interpreter, the C binary, node, the Rust binary and the JVM, comparing the
exit status, the code in the message and the output printed before stopping. A
target may refuse a program when it is built, and then it has to name a code;
what it may not do is run it and answer differently. That test is what found the
loop, division-by-zero, index and conversion divergences rather than a reader.

A loop's checks travel with it. The interpreter checks an invariant on entry
and after every iteration (`UOL-LOOP-001`) and checks that a variant is an Int
(`UOL-LOOP-002`) and strictly decreases (`UOL-LOOP-003`); the C and JavaScript
targets emit the same checks with the same codes and stop the program where the
interpreter would have stopped it. A `continue` inside a checked loop therefore
runs the checks too, which is why such a loop is emitted with a small wrapper.
The WebAssembly target has no string and so cannot report which check failed; it
refuses a loop that carries an invariant or a variant with `UOL-CODEGEN-032`
instead of running a program the interpreter would refuse.

The C target refuses maps on purpose, and it is a boundary rather than a debt.
In the interpreter `m["missing"]` is `Null`, so a map's value type is "a value or
null"; C has no such type without a tagged value model. A map returning `0` for a
missing key would be a lie and one that errored would be a divergence, so the
target refuses with `UOL-CODEGEN-022` and says which of the two it is avoiding.
Maps, and heterogeneous lists, are what a tagged value model would unlock; that is
a redesign of this backend's representation, not an increment, and it is not on
the roadmap because C's reason to exist is the key-and-signature path, not
collections. See [`roadmap.md`](roadmap.md).

The JavaScript target decides integer versus float division from the types the
source settles; a division whose sides it cannot type is refused with
`UOL-CODEGEN-027` rather than guessed, because JavaScript has one number type and
guessing would make the answer depend on the target.

The Rust target carries the interpreter's own values (an Int and a Float stay two
types, a map is a map), so it compiles every construct of the fragment with no
chain, no key and no network, and prints a run-time refusal with the
interpreter's line, code, message and hint. It counts calls (`UOL-RUN-016`) but
not the interpreter's 20,000-deep nesting of expressions and blocks, so a program
that could reach that nesting, a recursion whose body is nested about twenty
levels deep, is refused when it is built (`UOL-CODEGEN-035`, deviations
section 124).

The Java target is the Rust target on the JVM: the same values, refusals and
messages, stderr byte for byte, the same `UOL-CODEGEN-035`. What Java's standard
library does differently from Rust's is done by the emitted prelude instead
(Rust's float digits, characters as Unicode scalar values, Rust's `int()` and
its quoting of a text in a message). The JVM has limits of its own, which it
names rather than letting `javac` fail: a statement or a function over about
50,000 characters of Java (a JVM method holds 64 KiB of bytecode), a constant
pool past 60,000 entries, or blocks nested more than 200 deep, which `javac`'s
own stack does not always parse, are refused with `UOL-CODEGEN-037`. An
expression deeper than 40 is written one step per statement, in the
interpreter's order, because `javac` overflows on a few hundred nested calls.
It is a JVM target, not the specification's Kotlin, which stays
`UOL-CODEGEN-030` (deviations section 139).

The OCI target is the Rust target in a container image: the same program, the
same refusals by the same codes, linked by the machine's own `rustc` into a
static executable and packed alone in an image layout (deviations section 140).
Its limits are the machine's, and it names them with `UOL-CODEGEN-038` rather
than writing an image that would not start: there has to be a `rustc` on
`PATH`, the host has to be x86_64 or aarch64 Linux (the image is built for the
host's own architecture; there is no cross build and no multi-platform index),
glibc's static library (`libc.a`) has to be installed for the link, and an
executable that still asks for a dynamic loader is refused. The image is
reproducible for the same program and the same `rustc` on the same
architecture, not across `rustc` versions, whose code differs; the manifest
names the `rustc` it was built with. The layer is gzip with stored blocks, so
it is the size of the executable plus a few bytes per 64 KiB: about 1.4 MB for
a small program. Only x86_64 has been built and run here.

The addresses in the demo are checked against published vectors: the Bitcoin
address is the testnet vector of the `abandon ... about` mnemonic at
`m/84'/1'/0'/0/0`, encoded for regtest (`bcrt1q6rz28...`; the testnet form is
`tb1q6rz28mcfaxtmd6v789l9rrlrusdprr9pqcpvkl`, and BIP-84's own mainnet vector
at `m/84'/0'/0'/0/0` is `bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu`), and the
Ethereum address is the well-known first account of the `test ... junk`
mnemonic. Bitcoin, Litecoin and Dogecoin testnet and regtest derive with
SLIP-44's test coin type `1'`, as Bitcoin Core does, so a test key is never a
mainnet key. EVM and Solana test networks keep their
mainnet coin type (60', 501'), as their wallets do (deviations section 125).
