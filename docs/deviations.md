# Deviations from the specification, and why

Every place this build departs from the UOL specification the project was given.
None of these are silent: each one is also visible in the README or in the code.

## 1. The labs are wired through the package index, with a built-in fallback

The specification says the existing repositories become stdlib backends:
`np-lab` for algorithmic foundations, `ecdlp-lab` for curve primitives,
`hd-wallet-lab` for derivation, `chainlab` for nodes, `watchlab` for read-only
watch, `curvecheck` for curve audit.

**What happens now.** `requirements.lock` pins the published packages and
`sidecar/uol_labs.py` imports them. `wallet.derive` runs through
`hd-wallet-lab`; when the package is installed the built-in derivation runs too
and a disagreement between the two is an **error**, not a tie-break. Every
chain agrees today. One encoding difference had to be normalised: `hd-wallet-lab`
returns uncompressed public keys without the leading `04` byte, while the
built-in returns them prefixed, so the comparison strips the prefix before
comparing. The addresses themselves never differed.

*Correction, 20 December 2026.* Once chain keys became a family plus a network
(`btc-regtest`, section 26), the adapter looked the lab up by the full key and
found nothing, so the cross-check silently stopped running and every derivation
reported `uol builtin`. The adapter now maps the family, and the comparison is
on the public key everywhere and on the address where the lab's encoding
applies (it encodes Bitcoin-family addresses for mainnet only). `chainlab` supplies chain parameters. `np-hard-lab`,
`ecdlp-lab`, `watchlab` and `pcc-lab` are imported and their presence is
reported by `sidecar health`, but the language builtins that use them are Phase
4 work. `curvecheck` is not published on PyPI (404), so `audit.curve` stays in
`sidecar/uol_audit.py`.

*Update, 27 December 2026.* curvecheck is now vendored (`vendor/curvecheck`)
and `audit.curve` runs through it beside the built-in checks; a disagreement is
`UOL-AUDIT-001` (section 133).

The built-in implementations of BIP-39/32/44/84, SLIP-0010, secp256k1,
ed25519, keccak-256, RIPEMD-160, base58, bech32, EIP-55 and the node client
remain as the fallback for a machine with no packages installed.

**Why it is acceptable for Phase 1.** The sidecar's method names are the seam:
`wallet.derive`, `crypto.sign`, `node.balance`, `node.watch`, `audit.curve`,
`node.probe`. Wiring a lab in means implementing those methods against it; no
language feature, no AST node and no program changes.

**What it costs.** Two implementations of the same derivation exist until the
swap happens, and the README says so. The vectors that guard the swap are
published ones (BIP-39, BIP-32, BIP-84, SLIP-0010, RFC 8032), so a replacement
can be checked against the same tests.

## 2. `broadcast` sends EVM and Bitcoin transactions; Solana still refuses (superseded)

*Superseded by section 18: Solana transfers are built, signed and proven on a
real validator. The text below is kept as the record of the Phase 1 decision.*

The specification lists `broadcast(node, tx)` as a Phase 1 primitive. This build
parses it, type-checks it, requires the argument to be a local signature, and
then returns:

```
broadcast: false
reason: Phase 1 signs locally and does not assemble or transmit raw transactions; transmission is Phase 2
```

EIP-1559 is now real: `sign(phrase, "eth", {to, value, data})` builds and signs
a transaction locally, `broadcast` sends it, and a test requires anvil to mine
it. Mainnet is refused by chain id inside the sidecar.

Bitcoin P2WPKH spends are implemented (`sidecar/uol_btc.py`): BIP-143
signatures, change back to the same address, and a regtest test that requires
`bitcoind` to accept and mine the transaction and the local txid to match the
node's. Two things were learned the hard way and are worth writing down: a DER
signature needs its length byte after each `0x02` tag, and the txid is computed
over the witness-free serialization while the wtxid includes the witness.

Solana construction is **not implemented**. `sign` raises
`not implemented in this release` rather than returning a transaction that
cannot be sent, and a test asserts that refusal.

## 3. No PCC at all (superseded)

*Superseded by sections 20 and 22: `certify` and `verify` exist for the
arithmetic fragment. The text below is the Phase 1 record.*

The specification's Phase 3 introduces `certify` and `verify`. They do not exist
here, not even as stubs. A `certify` that returned a proof-shaped object would
be the single most misleading thing this repository could contain.

## 4. Code generation is absent (superseded)

*Superseded by sections 30 and 31: JavaScript, WebAssembly (numbers) and C are
emitted and diffed against the interpreter. The text below is the Phase 1 record.*

*Update:* Rust (section 124) and Java (section 139) followed, and OCI images
since section 140: `--target oci` packs the Rust target's static executable in
a reproducible image layout. Kotlin and Swift are still refused by name.

WASM/JS, Kotlin, Swift, C and OCI backends are Phase 2 and Phase 5 work. The
interpreter is the only execution path.

## 5. Call targets must be names

`postfix` calls resolve a plain identifier: `derive(...)`, `myfn(...)`. Calling a
value returned by an expression (`get_wallet().address(...)`) is rejected with
`UOL-PARSE-007` and a hint. Method-call syntax needs a receiver model that the
Phase 1 type system does not have. The specification's dotted constructors
(`Node.rpc(url)`, `Wallet.from_mnemonic(...)`) are not method calls: they are
sugar the parser rewrites into the canonical spelling (section 132).

## 6. Keywords are reserved in every language simultaneously

This is a consequence of code-switching without markers, not an accident. It
means a French program cannot use `fin` as a variable name. The alternative (a
per-file language pragma) would break mixed-language files, which the
specification explicitly requires.

## 7. Only the Phase 1 subset of the type model is enforced

`Int`, `Float`, `Str`, `Bool`, `List` and `Map` annotations are checked at
binding time. Nominal crypto types (`Mnemonic`, `Signature`, `Address`, ...) are
accepted as annotations but not enforced at runtime, because a nominal type is a
claim about provenance, not representation. The real enforcement for those is
the security pass (`UOL-SEC-002`), not the type checker.
Five types whose representation needs no chain to check (`Hash`,
`GenesisHash`, `Finality`, `Network`, `Amount`) are enforced with their
contents since section 132. `ChainId`, `Signature`, `FeeRate` and an address bound
to a chain, `Address[chain]`, are since section 136.

## 8. The end-to-end demo runs against a stub node

`scripts/mocknode.py` answers the exact RPC methods UOL calls. The specification
asks for a reproducible demo on Bitcoin Core, Geth/Anvil and
`solana-test-validator`; those binaries are not available here. The stub is
labelled as a stub everywhere it appears, and the RPC calls are the real ones, so
pointing at a real node is a `nodes.toml` change with no code change.

## 9. `--lang` is metadata

`uol run --lang auto` detects the source language and reports it in `--json`
output and in diagnostics. It does not select a grammar, because there is only
one grammar. `--lang fr` on an English file does not fail: it relabels.

## 10. Execution modes are new, and the syntax is this build's

The addendum requires a declared mode. The spelling `mode read | sign | audit` as
the first statement is **designed-not-specified**: the owner named the modes, not
the syntax. `UOL-MODE-001` (no mode), `UOL-MODE-002` (unknown mode) and
`UOL-MODE-003` (builtin outside the mode) are enforced in the semantic pass and
tested. Every example declares one, including the deliberately broken ones.

## 11. Type names that exist only to be refused

`PSBT`, `KeyHandle`, `Finality`, `ZKProof`, `SBOM` and the rest of the owner's
list are recognised by the type checker and refused with `UOL-TYPE-002` rather
than failing to parse. That is a documented refusal, not an implementation: the
README and ROADMAP say which of them do anything yet (none, at this commit). Since then `KeyHandle` became a
value (section 15), and `Finality`, `Network` and `GenesisHash` became checked
types (section 132), and `ChainId` and `FeeRate` too (section 136).

## 12. `@secret`: what is enforced, and what is not

**Enforced, with tests:** binding the result of `mnemonic()` without `@secret`
is refused (`UOL-SECRET-003`); a `@secret` name in an `if`, `while` or `assert`
condition is refused (`UOL-SECRET-001`); a `@secret` name used as an index is
refused (`UOL-SECRET-002`); `@capability(wallet.sign)` in a program that is not
`mode sign` is refused (`UOL-CAP-001`).

**Not enforced, and said plainly:** there is no optimiser in this build, so
there is no constant folding or dead-code elimination that could run across a
secret path. That is a structural property, not a pass that can be switched off,
and it will stop being free the day an optimiser exists. Secret-dependent
control flow is caught only when the secret name appears syntactically in the
condition: a secret passed into a function that branches on it is not caught.

*Correction, 22 December 2026.* That last sentence named a hole, and a second
one sat beside it: `let y = s` with no annotation gave a name the rules did not
follow, so `if y == ...` passed the check. Both are closed (section 106).
Timing is not modelled, and the sidecar is not constant-time. `@zone(secure)` is
parsed and recorded but not enforced beyond the existing `secure { ... }` block.
*Correction, 27 December 2026:* it was not parsed (`UOL-PARSE-010`); it is now
parsed and enforced, and `@capability(...)` is checked per function and per
agent (section 134).

## 13. Entropy: declared, never implicit

`entropy hardware`, `entropy seed_file("path")` and `@test-only entropy
deterministic("seed")` are the only ways to produce randomness. A program that
calls `mnemonic()` without one is refused at check time (`UOL-ENTROPY-001`), and
the sidecar refuses the call again at runtime. `deterministic` without
`@test-only` is refused (`UOL-ENTROPY-002`); an unknown source is refused
(`UOL-ENTROPY-003`).

`hardware` means the operating system's CSPRNG. There is no HSM, no secure
element and no hardware RNG in this build, and the docs say so rather than
letting the word imply one. `seed_file` hashes the file's bytes, so a short or
unreadable file is an error, not a silent weak key.

## 14. Network and finality: the mapping is this build's

The addendum requires `Finality` (unfinalized | finalized | rooted) and
`Chain.network` (mainnet | testnet | regtest | devnet) as real types. This build
enforces the network at the node boundary and returns both fields on every read.

**Enforced:** a node must declare `network "..."` (`UOL-NET-003`); an unknown
network name is refused (`UOL-NET-002`); the sidecar asks the node what network
it is on and refuses a mismatch; mainnet is refused at runtime even when the
program declares it, because a declared value cannot make a mainnet node
acceptable.

**The finality mapping, which the owner did not specify:** an EVM read is
`finalized` when the latest block is at or below the node's own `finalized` tag,
otherwise `unfinalized`; a Bitcoin-family balance is `finalized` when every
output the read counted has at least six confirmations (scan height minus the
output's height, plus one) and `unfinalized` otherwise; a Solana read asks for
`finalized` commitment and reports `finalized`.

Until 20 December 2026 the Bitcoin rule compared the *chain's* height with six,
so on any chain taller than six blocks a balance was reported final even if its
outputs were one block old, and it used the word `rooted`, which is Solana's.
Both were wrong; the rule above replaced them (section 40). This is
**designed-not-specified** and is the first thing to revisit if his intent
differs.

**Not done:** finality is a field on a read result, not yet a type that a
program can branch on, and no `Reorg`, `SyncState` or `NodeHealth` value exists.
Those names are still refused with `UOL-TYPE-002`.

## 15. KeyHandle: the type exists, the adapter does not

`key_handle("device", "label")` produces an opaque value. It cannot be printed
or serialised (`UOL-KEY-002`), and `software_export(...)` is refused at check
time with the same code. Signing through one is refused with `UOL-KEY-001`
because there is no device adapter in this build: the refusal names the device
so the message is useful rather than generic.

That is the honest shape of it: a program can be written for a hardware key
today, and it will fail at the one call that needs the device, with a code that
says so. The type graduated out of `UOL-TYPE-002`; the adapters have not.

## 16. Audit log: what is chained, and what it cannot tell you

Every key access (mnemonic generation, derivation), every signature, every
broadcast and every RPC call appends an entry to a hash-chained log:
`seq`, `ts`, `kind`, `detail`, `prev`, `hash`, where `hash` is
`sha256(prev || canonical_json(entry without hash))`. With `--audit-log PATH`
(or `UOL_AUDIT_LOG`) each entry is written as it happens, so a crash does not
lose the record of what the process had already done, and the file is created
`0600`.

`uol audit verify <file>` recomputes the chain in Rust, independently of the
sidecar that wrote it, and names the first line that does not add up. A tampered
entry is reported as a hash mismatch, a reordered or removed entry as a broken
chain.

**What it cannot tell you:** it records what this process did, not what the
machine did. It cannot prove the log was not truncated at the end (only that
what is present is intact), it does not include a witness or a signature, and it
does not yet record the program's hash or the mode. Those are the next things to
add, and until they exist the log is evidence of activity, not proof of
completeness.

## 17. Reproducible build, SBOM, and the flags that are refusals

`scripts/reproducible.sh` builds the tree twice into separate target
directories with the absolute paths remapped, and compares the two binaries. It
prints REPRODUCIBLE today (both builds hash to the same value), which is the
only honest way to say it.

`scripts/sbom.py` (also `uol sbom`) writes a CycloneDX JSON with the Rust crates
from `Cargo.lock`, the Python packages from `requirements.lock`, the labs
vendored under `vendor/` at the commit `vendor/VENDOR.md` pins (since section
133), the toolchain versions and a SHA-256 for every tracked source file, all
sorted. CI generates
it twice and diffs it, so a nondeterministic SBOM fails the build.

**The flags from the specification:** `--airgap` is real and refuses every node
call (`UOL-AIRGAP-001`). `--strict-pqc` (since sections 58 and 60, real on
`uol pkg verify`, `install` and `uol attest verify`, refused elsewhere), `--fuzz`, `--locale` and
`--require-proof` are **documented refusals**: passing one exits with a message
saying it is not a feature of this build. A flag that silently does nothing
would be worse than one that says no. `--lang` is implemented as a report of the
source language.

## 18. Solana: proven on a real validator

`sidecar/uol_sol.py` compiles a single-signer System Program transfer, signs the
message with ed25519 locally, submits it base64-encoded and waits for a
confirmed status. Mainnet is refused by genesis hash, which is the only honest
way to know which cluster a node is on; an unknown genesis is treated as devnet.

**Proof:** `solana-test-validator` 4.4.2 accepted the transfer, the signature
reached `confirmed`, and the recipient's balance went up by exactly the
transferred lamports. A transaction from an unfunded payer is refused by the
validator and the refusal is surfaced with the validator's own message.

One bug worth recording: the first version treated any confirmed status as
success, so a *failed* transaction could have been reported as mined. The error
field is now checked before the status, and a test covers it.

**Scope:** one instruction, one signer, no versioned messages, no address lookup
tables, no SPL tokens.

## 19. The chain set: eleven named, six whose identity is checked

Amended by entry 28: with registry-backed identities, six of these eleven are
provable against a local node and the other five refuse with `UOL-CHAIN-004`.

The chain list comes from `explorerlab` at commit `210993c1` (`src/explorerlab/chains.py`,
`DEFAULT_NETWORKS`): bitcoin, litecoin, dogecoin, ethereum, bnb, polygon, arbitrum,
optimism, base, avalanche, solana. UOL uses the short names below.

| chain | reads | writes | what proves it | refused |
| --- | --- | --- | --- | --- |
| `btc` | yes | yes (regtest) | `bitcoind` 27.1 regtest accepted, mined, txid matched | mainnet; `btc` and `btc-testnet` writes are `UOL-CHAIN-002` |
| `ltc` | yes (stub node) | no | no litecoind ran here | `UOL-CHAIN-002` |
| `doge` | yes (stub node) | no | no dogecoind ran here | `UOL-CHAIN-002` |
| `eth` | yes (anvil and stub) | yes | anvil chain id 31337 mined the transaction | mainnet by chain id |
| `bnb` | yes (stub node) | no | no BSC node ran here | `UOL-CHAIN-002`; mainnet id 56 |
| `polygon` | yes (stub node) | no | no bor node ran here | `UOL-CHAIN-002`; mainnet id 137 |
| `arbitrum` | yes (stub node) | no | no nitro node ran here | `UOL-CHAIN-002`; mainnet id 42161 |
| `optimism` | yes (stub node) | no | no op-geth ran here | `UOL-CHAIN-002`; mainnet id 10 |
| `base` | yes (stub node) | no | no OP Stack node ran here | `UOL-CHAIN-002`; mainnet id 8453 |
| `avalanche` | yes (stub node) | no | no avalanchego ran here | `UOL-CHAIN-002`; mainnet id 43114 |
| `sol` | yes | yes | `solana-test-validator` 4.4.2 confirmed, recipient credited | mainnet by genesis hash |

"Stub node" means `scripts/mocknode.py`, which answers the exact RPC methods UOL
calls. A read proven only against the stub is a proven code path, not a proven
chain: the README says so and this table is the reason it can.

`WRITE_PROVEN` in `sidecar/uol_tx.py` and `sidecar/uol_btc.py` is the gate. Adding
a chain there without a test that runs against a real node of that chain would
turn a table into a claim.

## 20. Phase 3: what `certify` proves, and what it refuses

`uol certify` translates a UOL program into `pcc-lab` 0.2.0's language, asks it
to generate verification conditions and prove the linear-arithmetic ones with
Farkas certificates, and writes the certificate to `<file>.proof.json`.
`uol verify` re-checks that certificate against the source file: the proof
records the sha256 of the source it was made for, so a certificate cannot be
carried over to a program that changed after certification. `uol run
--require-proof` does the same check before executing and refuses with
`UOL-PROOF-003` when the certificate is missing or does not verify.

**Inside the fragment** (translated, therefore proved): `Int` and `Bool`
bindings, integer arithmetic, comparisons, boolean `and`/`or`/`not`,
assignment, `if`/`else`, `assert`, `print` of an integer expression, `return`,
and functions with `int` parameters.

**Outside the fragment, refused with `UOL-PROOF-002` and the line number:**
strings, lists, maps, every builtin call (`sign`, `broadcast`, `mnemonic`,
`key_handle`, hashing, RPC), `node`, `secure` and `entropy` declarations, `for`
loops, and `while` loops.

Two of those refusals deserve their reason in writing:

- **`while` loops.** `pcc-lab` requires an invariant per loop, and UOL has no
  syntax for one. Inventing `while ... invariant e do` is a language change with
  its own design cost (where the invariant may mention which variables, what
  the checker does when it is wrong), so the bridge refuses instead of
  certifying a loop against an invariant it made up.
- **Calls to user functions.** The call itself translates, but `pcc-lab` treats
  a call's result as an uninterpreted value, so an assertion that only holds
  because of what the function computes does not prove. `certify` reports the
  failing verification condition rather than passing the program. A function
  that only reads its arguments is fine; an assertion that depends on the
  function's arithmetic is not, and the fix is inlining, which is a decision for
  the language, not for the bridge.

**What this is not.** It is not Coq, not Lean, and not a proof that a program
does what its author meant. It proves that the program's `assert`s hold for
every input in the fragment's semantics. A program with no `assert` certifies
trivially, which is honest and nearly useless, and `examples/proof.uol` is
written to assert something real (`doubled == 42` and two more) so the
certificate has content.

**Without the lab.** If `pcc-lab` is not installed, `certify` and `verify`
refuse with `UOL-PROOF-001`. They do not fall back to a built-in prover,
because a second prover would be a second thing to trust and the point of a
certificate is that it can be checked independently.

## 21. Phase 4: what the agent sandbox actually enforces

`agent name(params) mode M budget N <body> end` declares a body; `spawn
name(args)` runs it once and returns a map: `{agent, steps, output, value}`.

Enforced, each with a test:

| rule | refusal |
| --- | --- |
| the body gets a fresh scope: it sees its parameters, never the caller's variables | `UOL-NAME-003` |
| it may not read a `@secret` that lives outside it | `UOL-AGENT-006` |
| its mode may not exceed the program's (`read`/`audit` < `sign`) | `UOL-AGENT-002` |
| it stops after `budget` statements (default 200) | `UOL-AGENT-001` |
| it may not declare or spawn another agent | `UOL-AGENT-003` |
| the agent must exist, with that arity | `UOL-AGENT-004`, `UOL-AGENT-005` |
| its prints are captured into the report, not written to the program's output | behaviour |

What this is: a deterministic, in-process sandbox. The step budget bounds work,
the fresh scope bounds data, the mode ceiling bounds authority, and the
no-nesting rule stops an agent turning into a fork bomb or a self-replicating
one.

What this is not:

- **Not a process, not a thread, not a separate machine.** It runs in the same
  interpreter, so a bug in the interpreter is a bug in the sandbox.
- **No wall-clock limit.** Only steps are counted. A single sidecar call inside
  an agent can still block for as long as the node takes; the budget does not
  interrupt it.
- **No scheduling, persistence, memory or inter-agent messaging.** The
  specification's lifecycle (`plan`, `act`, `memory`) is design, not code, and
  the README says so. (*27 December 2026:* memory is built, section 99, and
  `plan` and `act`, section 127; scheduling beyond one plan's steps and
  messaging are not.) (*Later the same day:* messages between agents and a
  bounded, deterministic schedule in rounds are built, section 128; a clock and
  concurrency stay out, section 39.)
- **No self-modification.** `propose_patch` in the spec would need code
  generation and a second semantic pass; neither exists.
- **Agents are outside the certified fragment.** `uol certify` refuses an agent
  or a spawn with `UOL-PROOF-002`, because a budget and a scope are runtime
  facts the arithmetic fragment cannot express.

## 22. Loops you can prove, and every construct's proof status

UOL's loop carries two clauses:

```
while i < 3 invariant total == i * 2 and i <= 3 variant 3 - i do
  i = i + 1
  total = total + 2
end
```

- `invariant <expr>` is the induction hypothesis: what holds on entry, after
  every iteration, and at exit. Several invariants are written as one expression
  joined with `and` (or `&&`), which is what `pcc-lab` receives.
- `variant <expr>` is the decreasing measure: a non-negative integer that
  strictly decreases on every iteration, which is how termination is discharged.

Both are optional for ordinary execution and required for certification.
`pcc-lab` refuses a loop without them, and so does this bridge, with the syntax
to add rather than a bare refusal:

```
UOL-PROOF-002: a while loop with no invariant (write: while cond invariant <expr> variant <expr> do)
UOL-PROOF-002: a while loop with no variant (write: while cond invariant <expr> variant <expr> do)
```

The interpreter does not take the clauses on trust. It evaluates the invariant
on entry and after each iteration (`UOL-LOOP-001`), requires the variant to be an
`Int` (`UOL-LOOP-002`) and to decrease strictly while staying non-negative
(`UOL-LOOP-003`). A loop that lies about its invariant fails at run time, not
only at proof time. This is a deliberate departure from languages where an
invariant is a comment for a tool: here it is a checked claim in both worlds.

The keywords are localized like every other: `invariant` / `ثابت` / `باقٍ`,
`variant` / `متناقص` / `متغيّر`. French shares the English words for both, which
is why the table has two Arabic surfaces rather than one per language.

**Every construct, and where it stands:**

| construct | status |
| --- | --- |
| `Int`, `Bool` bindings, arithmetic, comparisons, `and`/`or`/`not` | proved |
| assignment, `if`/`else`, `assert`, `print` of an integer, `return` | proved |
| `while` with `invariant` and `variant` | proved (entry, preservation, exit, termination, variant non-negative) |
| a call to a function whose body is a pure computation | proved, by inlining at the call site |
| `int(x)` | proved (identity in the fragment) |
| `len(<list literal>)` | proved (a constant) |
| `while` without an invariant or without a variant | refused, `UOL-PROOF-002`, with the syntax to add |
| a call to a function that prints, branches or loops | refused by name, `UOL-PROOF-002` |
| a call nested deeper than 8 levels (recursion) | refused by name |
| `str(...)`, `sign`, `broadcast`, `mnemonic`, `key_handle`, `balance`, `watch`, `audit`, `derive`, `range`, `keys`, `type` | refused by name, `UOL-PROOF-002` |
| string literals, list literals, map literals (outside `len`) | refused by name |
| `node`, `secure`, `entropy`, `agent`, `spawn`, `for ... in` | refused by name |
| float literals | refused by name (the prover's arithmetic is over integers) |

Nothing on that list is silently dropped from the proof. A construct that is
refused stops certification with its name and its line; a construct that is
proved has a verification condition that a stranger can re-check with
`uol verify`.

What is still out of reach, honestly: strings and collections cannot be *proved*
because `pcc-lab`'s logic has no theory for them, so widening there means
extending the prover, not the bridge. Recursion is refused rather than
approximated, because unrolling it would prove something about a bounded
version of the program rather than the program. Interprocedural reasoning
without inlining (pre/post contracts) is not implemented.

**Interpreter completeness for loops.** `while`, `for ... in`, `break`,
`continue`, nested function definitions, recursion, `return` from inside a loop,
and the new `invariant`/`variant` clauses all execute and are covered by tests.
The one thing the interpreter does not do is bound a loop that has no variant:
an ordinary `while` can run forever, which is the same contract every mainstream
language offers.

## 23. Phase 5, first tool: `uol fmt`

`uol fmt <file>` prints the program in canonical form (two-space indents, one
statement per line, minimal parentheses, English surface). `--check` says whether
a file is already canonical and exits non-zero if not; `--write` rewrites it.

Three properties are checked on every invocation, not only in tests:

1. **Meaning is preserved.** The printed text is parsed again and must produce
   the same canonical AST, or the command refuses to write (`UOL-FMT-001`). Line
   numbers are excluded, because formatting moves code.
2. **Comments are preserved.** The lexer keeps comments as trivia attached to
   the line they were on, and the printer puts each one back: a comment on its
   own line above the next statement, a comment that followed code at the end of
   that statement's first line, and comments before the first statement as the
   file header. The formatted text is lexed again and the comment sequence (text
   and trailing flag, in order) must match the original, or the command refuses
   to write (`UOL-FMT-003`). A formatter that silently deletes comments is worse
   than none, so this is a refusal rather than a warning.
3. **Printing is idempotent**: formatting formatted output changes nothing.

**The language.** The canonical AST carries no trace of the human language a
file was written in, and it must not: `uol ast` has to print the same JSON for
the English, French and Arabic surfaces, which is the property the conformance
test pins. So the surface language travels beside the AST, not inside it: the
lexer records every keyword as `(line, canonical, surface)` and the printer looks
up, for each construct, the form the author actually wrote, falling back to the
language of the line. A French file formats as French (`nœud`, `soit`,
`afficher`, `sécurisé`, `fin`), an Arabic file as Arabic (`عقدة`, `ليكن`, `آمن`),
and a file that mixes them keeps each construct in its own language, which is the
code-switching property the spec promises. `--lang en` is an explicit
translate-to-English mode; it is never the only way to format a program.

**What it does not do:** reflow long lines, align anything, or sort imports
(there are no imports yet). It does not format the examples in this repository
either: they are hand-written, they carry long explanatory comments, and the
three wallet examples exist precisely to be French and Arabic.

**What Phase 5 has, and what it does not.** All four tools exist and are tested
against the real binary: `uol fmt`, `uol dbg` (section 24), `uol pkg` (sections 25
and 26) and `uol lsp`. Each is narrower than its name suggests, and the narrower
version is what is documented:

- `uol lsp` answers diagnostics, formatting and hover over stdio. It has no
  incremental parsing, no completion, no rename and no code actions; each request
  re-parses the document. Nothing about it is claimed to be more than that.
- `uol dbg` is a trace of a run: no breakpoints, no stepping, no pause/resume.
  *Update:* `uol dbg --break` has breakpoints and stepping since section 122,
  and `uol dap` drives it from an editor since section 137.
- `uol pkg` verifies Ed25519 signatures against a trust file the caller passes
  and installs from a local directory. There is no registry, no fetch, no
  dependency resolution, no lockfile and no transitive trust.

## 24. Phase 5, second tool: `uol dbg`

`uol dbg <file>` runs the program and prints the sequence of bindings with their
lines, then the program's own output prefixed with `out:`. Example:

```
line 11: let d = 42
line 16: let report = {agent: double, steps: 3, output: 42, value: 42}
out: agent: double
```

The trace is produced by the interpreter itself (`Interp::trace`), so it is the
same execution as `uol run`, not a simulation: every `let`, every assignment and
every `while` test that the program actually performed appears, in order, with
the value it actually had. That is what answers "why is this variable that
value" without editing the program.

**What it is not:** a debugger. There are no breakpoints, no stepping, no pause
or resume, no expression evaluation at a stop, and no way to inspect a running
program from outside. Those need a pause/resume protocol in the interpreter and
a client to drive it; neither exists.

*Update:* both came later. `uol dbg --break` stops at breakpoints, steps and
shows the names in sight (section 122), and `uol dap` is the client side, the
same debugger driven by an editor over the Debug Adapter Protocol (section
137). Conditional breakpoints, watchpoints and evaluating an expression at a
stop still do not exist.

## 25. Phase 5, third tool: `uol pkg`

A package is a directory with `uolpkg.json` (format, name, exact version, entry,
registry, and the sha256 of every payload file) and `uolpkg.sig` (Ed25519 public
key and signature over the manifest's canonical bytes: sorted keys, no
whitespace, UTF-8).

`uol pkg sign <dir> --key-file <seed> --name --version --entry [--registry local]`
builds the manifest and signs it. `uol pkg verify <dir> --trust <keys>` checks the
signature against a key the caller lists, then re-hashes every file.
`uol pkg install <dir> --trust <keys> --store <dir>` verifies and only then
copies. There is no flag that skips verification, and no code path that installs
an unverified package.

**Why the trust file is separate from the package.** A public key shipped inside
the package proves only that whoever built the package also signed it, which is
exactly the attacker's position. So verification requires a trust anchor the
caller supplies, and a package signed by any other key is refused.

Refusals, each with a test:

| case | code |
| --- | --- |
| no manifest or no signature | `UOL-PKG-001` |
| a file changed, missing or added after signing | `UOL-PKG-002` |
| the manifest was edited after signing, or the signature is malformed | `UOL-PKG-003` |
| signed by a key that is not in the trust file, or no trust file given | `UOL-PKG-004` |
| an unknown registry | `UOL-PKG-005` |
| a floating version (`^1.0.0`, `~1.0.0`, `*`, `latest`) | `UOL-PKG-006` |
| the entry file is not in the package | `UOL-PKG-007` |
| the package has no files | `UOL-PKG-008` |
| a signing seed that is not 32 bytes | `UOL-PKG-009` |

**Ed25519 verification is now implemented**, in `sidecar/uol_crypto.py`, on the
same curve code the signer uses: decode the point, reject `S >= L`, and check
`[S]B == R + [k]A`. It is tested against the RFC 8032 test vector (public key,
signature and verification) and against a tampered message, a tampered signature
and the wrong key.

**Not built, and refused rather than faked:** a registry client (there is no
fetch, no HTTP, no mirror), dependency resolution and a version solver, and
transitive trust (a package cannot vouch for another package). The local store is
a directory copy of the verified files; it is not a content-addressed cache.

**What this does not protect against:** a compromised signer key, a trust file
that lists a key it should not, and the fact that the sidecar's crypto is pure
Python and not constant-time. Those are stated here because a package manager
that overstates its guarantees is worse than one with a small honest one.

## 26. A chain is a family plus a network

Decided by the owner, taken fully. A bare family name is not a chain:
`chain "btc"` is refused with `UOL-CHAIN-005` and a hint naming the networks it
could have meant. The reason is in the code comment and in the spec: "bitcoin"
with no network is exactly how someone signs on mainnet by accident, so the
phrase should not exist.

- The accepted keys are family-network pairs; `uol keywords` and `uol health`
  list them from one table, so the compiler and the sidecar cannot disagree.
- A node whose chain key disagrees with its own `network` clause is `UOL-NET-004`.
  Two places naming the network is how they drift apart; the key is the
  authority.
- The sidecar derives by family plus network: the family carries the derivation
  path, the network carries the encoding (`bc`/`tb`/`bcrt` for Bitcoin,
  `ltc`/`tltc`/`rltc` for Litecoin), so a regtest address is `bcrt1q...` and the
  published BIP-84 mainnet vector is checked on `btc-mainnet`.
- The mock nodes now answer the identity of the network they claim: block 0 of
  `btc-regtest` is the real regtest genesis `0f9188f1...`, the Litecoin and
  Dogecoin stubs answer their own regtest genesis, and the Solana stub answers
  the devnet genesis hash. A stub that cannot answer its own identity does not
  get to be called a chain.
- `*-mainnet` keys exist and are refused at runtime, by chain id for EVM, by the
  node's own chain field for Bitcoin, by genesis hash for Solana.

## 27. History reads come from a local indexer, and say so

`sidecar/uol_indexer.py` reads an address's history from the SQLite database
indexer-lab builds from your own nodes. It is read-only: UOL never starts a sync,
never indexes anything itself, and never writes to that file.

The result is shaped to keep the provenance honest. A history is a local file
read, not a node call, so it returns `source: "indexer:<path>"` and the indexer's
own `coverage` window instead of a per-node provenance array. A history that
looked like a node answer would be worse than no history.

Refusals, each with a test:

| case | code |
| --- | --- |
| a non-EVM family (btc, ltc, doge, sol): indexer-lab does not index it | `UOL-HIST-001` |
| no database configured, or the file does not exist | `UOL-HIST-002` |
| `*-mainnet` | `UOL-HIST-004` |
| the vendored indexer-lab is missing | `UOL-HIST-005` |
| an unknown kind filter | `UOL-HIST-006` |
| a malformed `before` cursor | `UOL-HIST-007` |
| the index is bound to a different chain, or says nothing about which chain it holds | `UOL-HIST-003` |
| the store rejects the query | `UOL-HIST-008` |

**No SQL of our own.** Every read goes through indexer-lab's `Store` API
(`history`, `coverage`, `meta`). When their schema changes, the break happens at
that boundary as a loud error rather than as a query of ours that quietly means
something else. The identity check works the same way: the store is asked what
chain it holds through its own API, and that answer is compared with the chain
identity from registry-lab (or, for a local devnet registry-lab does not carry,
from rpc-mesh's builtin registry). Nothing is inferred from a table name or a row.

An address with no entries returns an empty list, which is the one case where an
empty answer is the answer: the database covers that window and has nothing for
that address. Coverage is reported alongside, so a gap is visible rather than
implied.

**Scope, updated.** indexer-lab indexes the EVM chains, the Bitcoin family
(Bitcoin, Litecoin, Dogecoin) and Solana, so UOL's history read covers all three
families. `UOL-HIST-001` now means only "this family is not one indexer-lab
covers", and its message names the families that are. Asking an EVM index for a
bitcoin address is `UOL-HIST-003` (the store holds a different family), not an
empty list, because "no transactions" and "not indexed" must never look the
same.

**Identity, for every family.** The store is asked what chain it is bound to
through its own `meta()` and `coverage()`, and that answer is compared with
registry-lab's key for the chain the program named: `chain` for every family,
`chain_id` where the registry has one. Nothing is inferred from a table name or
a row.

**Not built:** starting or scheduling a sync, querying the indexer's HTTP server
(the store is read directly), and any dependency resolution between an index and
a transaction UOL is about to sign.

## 28. One fallback implementation: rpc-mesh, and registry-checked chain identities

The sidecar used to carry its own sequential fallback, its own provenance list and
its own health logic. Two fallback implementations can disagree about which node
answered, so the sidecar's own is gone: `sidecar/uol_mesh.py` delegates every
read, quorum and broadcast to `rpcmesh.Mesh`, and `uol_rpc.call_with_fallback`
keeps only what is UOL's: the egress rule, the wording, and the code-shaped
refusals.

What the mesh does now, and the sidecar no longer does: endpoint health, circuit
breaking, quorum with liars quarantined, and a broadcast that is never re-sent
after an ambiguous failure (`Mesh.send`). A transaction is sent through `Mesh.send`
on purpose; routing it through `Mesh.call` is refused by rpc-mesh, because a call
may be retried and a send may not.

**The strategy is `priority`, not rpc-mesh's default `fastest`.** UOL's promise is
that the same program prints the same provenance twice; two identical local nodes
racing under `fastest` made the printed source alternate between runs. `priority`
is the first healthy endpoint in the order the operator wrote it, which is what
the sidecar's own fallback did, so this is not a behaviour change.

**Chain identity comes from registry-lab, not from rpc-mesh's built-in list.**
rpc-mesh ships a short hard-coded chain list of its own; reading that would mean
two registries again. `sidecar/uol_mesh.py` builds each `ChainInfo` from the
vendored registry-lab entry through rpc-mesh's own `chain_from`, so the identity
checks (genesis hash, chain ID, network name) are registry-lab's cited facts.
rpc-mesh's list is not consulted at all.

**Eleven chains, every one of them checked.** The chain key is a family plus a
network. For each, the identity that is checked against a local node:

| chain | identity checked | where the fact comes from |
| --- | --- | --- |
| `btc-regtest` | genesis hash `0f9188f1…2206`, network name `regtest` | bitcoin/bitcoin `fa1cd87f` |
| `ltc-testnet` | genesis hash `4966625a…29a0`, network name `test` | litecoin-project/litecoin `817a1574` |
| `doge-testnet` | genesis hash `bb0a7826…559e`, network name `test` | dogecoin/dogecoin `13ab626e` |
| `eth-devnet` | chain ID 31337 | UOL's devnet overlay, see below |
| `bnb-testnet` | chain ID 97, genesis hash | ethereum-lists/chains `9208aeea` |
| `polygon-amoy` | chain ID 80002, genesis hash | ethereum-lists/chains `9208aeea` |
| `arbitrum-testnet` | chain ID 421614 | ethereum-lists/chains `9208aeea` |
| `optimism-testnet` | chain ID 11155420 | ethereum-lists/chains `9208aeea` |
| `base-testnet` | chain ID 84532 | ethereum-lists/chains `9208aeea` |
| `avalanche-fuji` | chain ID 43113, genesis hash | ethereum-lists/chains `9208aeea` |
| `sol-devnet` | genesis hash, by the mesh | registry-lab solana-devnet |
| `sol-local` | none a registry can name; UOL refuses the mainnet genesis | UOL's devnet overlay |

The five testnet entries (litecoin, dogecoin, arbitrum, optimism, base) were added
to registry-lab for this, each with a pinned citation like every other entry: the
Bitcoin-family ones from `chainparams.cpp` and `chainparamsbase.cpp` at the
commits above (the validator re-hashes each genesis header and lands on the
recorded hash), the three L2s from `ethereum-lists/chains` at `9208aeea`. The L2s
report their parent's block 0, so `genesis.hash` is listed there as unverified
rather than invented, and their identity check is the chain ID alone.

**The local devnet is an overlay, not a silent exception.** registry-lab carries
no anvil, and a devnet you started yourself has nothing to cite, which is exactly
the case that repository documents an overlay for. UOL ships
`sidecar/registry-overlay/chains/anvil.json` and loads it with
`registrylab.load(overlay, strict=False)`; the identity is the chain ID anvil is
started with, which is what the mesh checks.

**Solana's identity check is the mesh's now (was: UOL's own).** rpc-mesh's
`138f904` derives a `getGenesisHash` check for the Solana family the same way it
derives a chain-ID check for EVM and a genesis check for Bitcoin, so a Solana
cluster the registry can name is checked by the same code path as every other
chain. The weakening that entry 28 used to describe is gone for those clusters.

What remains, and why: a local `solana-test-validator` creates its own ledger on
first start, so its genesis hash exists nowhere to cite. That chain is `sol-local`,
and it is the one key where the registry check is skipped (`uol_mesh.mesh_for`
skips it for a `*-local` key) and UOL keeps its own refusal of the mainnet
genesis (`uol_rpc.SOLANA_MAINNET_GENESIS`). It is a narrower exception than the
old one, it is written here rather than implied, and the honest summary is: a
local validator has no identity a registry can name, so UOL names the gap.

**The mesh wins where the two disagree.** With `138f904`, Bitcoin's identity is
checked by the mesh with `getblockhash` and `getblockchaininfo`'s `chain` field,
which are the same two facts UOL's own network check used. No disagreement was
found; where one would appear, the mesh's answer is the one UOL reports.

**A chain key and the node must name the same network.** `UOL-NET-004` refuses a
chain key whose network the node contradicts, and it runs before the node is
asked anything else. The language names some testnets by their own name
(`polygon-amoy`, `avalanche-fuji`, `eth-sepolia`); those are testnets, and the
network clause may say either.

**Refusals, each with a test:**

| case | code |
| --- | --- |
| a bare family name (`btc`, `eth`, `sol`): a chain is a family plus a network | `UOL-CHAIN-005` |
| a chain key registry-lab does not carry | `UOL-CHAIN-004` |
| a node whose identity contradicts the chain key | `UOL-CHAIN-004` / `UOL-NET-004` |
| a node call with no chain named | `UOL-RPC-011` |
| rpc-mesh missing from the build | `UOL-RPC-012` |
| registry-lab missing from the build | `UOL-RPC-014` |
| no endpoint configured | `UOL-RPC-013` |

**What the demo proves and what it does not.** `examples/chains.uol` reads all
eleven chains from stub nodes whose identities the registry checks, and
`tests/test_sidecar.py` asserts each one answers with the source it was
configured with. A stub is still a stub: this proves the code path and the
identity check, not that the chain works. Only three families have been run
against a real node (bitcoind regtest, anvil, solana-test-validator).

## 29. `raw_rpc`: the escape hatch, and what it costs

`raw_rpc(node, method, params)` sends one JSON-RPC call and returns the node's
answer with its provenance. The owner's addendum named it `raw_rpc`, so that is
the spelling; `rpc_brut` and `استدعاء_خام` are the other two.

It is deliberately weaker than every other builtin, and this is the list of what
a program gives up by using it:

* the method name is not checked against a list, so a typo is a node error at
  runtime rather than a compile error;
* the result is whatever the node returned: no `network`, no `finality`, no type;
* a method that changes state is not refused by the compiler. `raw_rpc` is
  network access, and `mode sign` may broadcast, so a `sign` program can send a
  raw transaction through it. It is still UOL's broadcast path that checks the
  chain ID and refuses mainnet, but the *method* is the programmer's choice.

What it does not give up, because those are properties of the call path rather
than of the builtin: it names its chain (its first argument is a node), the
node's identity is checked against registry-lab, the egress rule refuses a
hosted endpoint, mainnet is refused by the chain key, and `mode audit` refuses
the builtin outright (`UOL-MODE-003`).

*22 December 2026:* a read program does refuse a method that writes, section
109.

**Not built:** a per-method allowlist, a read-only variant, and any way to
declare a raw call's expected shape. Those are the obvious next steps and none
of them is claimed here.

## 30. Code generation: JavaScript works for the pure subset, WebAssembly for numbers

`uol build --target js` emits an ES module for a program with no chain, no key
and no network. That subset is the honest one for a backend written in an
afternoon: ints, floats, strings, booleans, lists, maps, functions (including
recursion), `if`/`while`/`for`, `return`, `break`/`continue`, `assert`, `print`,
and the pure builtins `len`, `str`, `int`, `keys`, `type`, `range`.

Everything else refuses with a code (`UOL-CODEGEN-001` to `-005`), which is the
same rule the rest of the project follows: an unimplemented thing says so.

**WebAssembly exists now, for numbers, and it is executed in CI.** `--target
wasm` emits a real module: a hand-written binary encoder, no `wat2wasm`, no
toolchain. It compiles 64-bit integers, arithmetic, comparisons, `if`, `while`,
assignment, `assert` (a failed assertion traps) and `print` through one host
import `env.print(i64)`; the module exports `run`.

The engine question is settled: node is already in the test environment for the
JavaScript backend, and it carries a WebAssembly engine, so the test builds the
module, instantiates it and diffs its output against the interpreter's. A target
that cannot be run in CI is not shipped, and this one can be.

What it does **not** compile, each refused by code rather than dropped:

| construct | code | why |
| --- | --- | --- |
| a function (superseded: section 117) | `UOL-CODEGEN-011` | a function type and a frame per call |
| a string, float, list, map, `for` | `UOL-CODEGEN-012` | a linear-memory model: allocation, a calling convention, and a formatter that reproduces `print` byte for byte |
| a name with no local slot | `UOL-CODEGEN-013` | it cannot happen through the checker; if it does, it says so |
| `--target wasm` without `--out` | `UOL-CODEGEN-014` | it writes a binary, not text |

**C is next**, before Kotlin and Swift, because a C compiler runs here and a
backend nobody has executed is a claim. It exists now: section 31.

**Kotlin and Swift refuse by name.** `--target kotlin` is `UOL-CODEGEN-030` and
`--target swift` is `UOL-CODEGEN-031`, each saying that there is no toolchain for
it in this environment, so a backend could not be run here and would be a claim
rather than a feature. They are named rather than left to fall through as
"unknown target", because the difference matters: an unknown target is a typo, a
named refusal is a decision with a reason, and the reason is the same rule that
made C come before them. *Update:* a JDK runs here, so a JVM target
exists, `--target java` (section 139); it is a step toward Kotlin, not Kotlin,
and `--target kotlin` is still `UOL-CODEGEN-030` for the same reason.

**Number formatting was a divergence and is not one any more.** The interpreter
printed an integral float as `4.0` and the module printed `4`. Rather than box
every float in the module, the interpreter changed: one formatting rule for every
target (spec section 7b), so both print `4`, `type()` still reports `Float`, and
`7 / 2` is `3` on both sides. A test builds the same program both ways and diffs
the output, so a future divergence fails CI instead of appearing in a report.

**Not built:** a type checker for the emitted JavaScript (the program is already
checked by `uol check`, but the module is not), source maps, tree shaking,
`--target` for any other platform, and any form of linking against the sidecar.

## 31. C: what a memory model costs, and why the output still matches

`uol build --target c` writes one C11 translation unit. It compiles integers,
strings, booleans, functions with declared types, `if`, `while`, `break`,
`continue`, `return`, `assert` and `print`. The test runs `cc -std=c11 -Wall
-Wextra -Werror` over `examples/c.uol`, executes the binary and diffs the output
against the interpreter's, so this is a target that runs rather than a claim.

**Strings are built in a fixed arena, and that is stated rather than hidden.** A
string is `const char *`. A literal or a parameter is already a string;
concatenation, `str()` and a float built as text allocate from a static one
megabyte arena, and a program that fills it stops with `UOL-RUN-020` instead of
writing past the end. The interpreter has no such limit, so this is a real
difference between the target and the language: it is a resource ceiling, it is
loud, and `docs/limits.md` says so. Lists are in the arena too, with their element type in their C type:
`__uol_list *` for an int list is a different type from one for a str list, which
is how `xs[0]` has a type before the program runs. Indexing is checked
(`UOL-RUN-004`), a list prints the way the interpreter prints it, and `len`
works. A list whose elements do not share one type, an empty list (which has no
element type to give C), and a list of lists are refused with `UOL-CODEGEN-029`.
`for` iterates a list, with `break` and `continue` behaving as they do in the
interpreter. `int("42")` parses with the interpreter's rule (trim, then the whole string has to
be a number, `UOL-RUN-010` otherwise). One small difference is stated rather than
hidden: the interpreter trims Unicode whitespace and the emitted code trims ASCII
whitespace, so a string padded with a non-breaking space refuses here instead of
parsing there.

Maps are the one construct left, and the reason is not the memory model. In the
interpreter `m["missing"]` is `Null`, so a map's value type is "a value or null",
and C has no such type without a tagged value model. A map that returned `0` for a
missing key would be a lie, and a map that returned an error where the interpreter
returns `null` would be a divergence, so the C target refuses maps with
`UOL-CODEGEN-022` and says why. The honest way to add them later is a tagged value
model, which would also make heterogeneous lists possible; that is a redesign of
this backend's representation, not an increment. Looping over a string refuses for
the same family of reasons: a string's characters are not a list of one element
type.

Concatenation itself follows the interpreter, which displays the other side: `"a"
+ 1` is `"a1"`, `1.5 + "!"` is `"1.5!"`. The pure builtins `len`, `str`, `int`
and `type` are compiled; `len` counts UTF-8 characters, not bytes, because the
interpreter counts characters.

**Floats compile, and they print the way the interpreter prints them.** C has no
shortest-round-trip printer, so the generated file carries a formatter that
searches for the fewest digits whose `strtod` gives back the same bits and then
lays them out positionally, which is exactly what spec 7b asks for: `4.0` prints
`4`, `0.1 + 0.2` prints `0.30000000000000004`, `1e20` prints
`100000000000000000000`. The test prints the same values through the interpreter
and through the compiled binary and diffs them.

**The operators follow the language, and the language changed.** The first
interpreter refused `1 + 2.5` with `UOL-RUN-014`, and the C backend matched it.
That rule was an accident of the first interpreter, not a decision, so it was
replaced (section 33): mixed arithmetic widens, comparisons compare numerically,
two ints stay integers, and only what has no meaning is refused. The C backend
follows section 5b, including `UOL-RUN-013` for integer division by zero, which
is undefined behaviour in C and so is checked in the emitted code. Equality
across types is structural as everywhere else: `1 == "1"` is `false`, and two
strings compare with `strcmp` rather than by pointer.

**Type inference, not a type checker.** C needs a type for every name. The
backend infers one per expression: an integer literal is `long long`, a string
literal is `const char *`, a comparison is `bool`, and a function's type comes
from its declaration. A value whose type does not match the binding it is given
is refused (`UOL-CODEGEN-025`) rather than widened, because the interpreter
would have failed on it and C would have silently converted. A function with an
untyped parameter is refused (`UOL-CODEGEN-021`): the interpreter lets you write
`fn f(a)` and the C backend cannot guess what `a` holds.

**Names are mangled.** A UOL function called `main` is not C's `main`, and a
variable shadowed in an inner block is a distinct C variable, so every UOL name
becomes a C identifier with a suffix (`uol_fn_add`, `n_2`). Function parameters
get their own prefix (`p_a_0`), because a parameter and a local of the same name
in the same function must not collide.

**Output before a failure is output.** The interpreter used to collect printed
lines and emit them only if the program finished, so a program that printed and
then failed printed nothing, while every compiled target printed as it went.
That is the same class of divergence as the float formatting in section 30, and
it was fixed the same way: in the language, not in the backend. `uol run` now
writes the lines produced before the diagnostic, and the test asserts the
compiled binary and the interpreter produce the same partial output and both
exit non-zero.

**What it refuses, and why each is a refusal rather than a gap:**

| construct | code |
| --- | --- |
| a node declaration | `UOL-CODEGEN-001`: no chain in a C program |
| a sidecar builtin | `UOL-CODEGEN-002`: needs a node, a key or the sidecar |
| an agent, `spawn` | `UOL-CODEGEN-003`: no sandbox is emitted |
| a secure zone, entropy | `UOL-CODEGEN-004`: key material never reaches this backend |
| `mode sign` | `UOL-CODEGEN-005`: signing and broadcasting are not compiled |
| a list, map, concatenation, `for`, indexing | `UOL-CODEGEN-022` |
| an operator combination with no meaning (`true + 1`, `"a" - 1`) | `UOL-RUN-014`, the interpreter's own code |
| an untyped parameter or return | `UOL-CODEGEN-021` |
| a type mismatch | `UOL-CODEGEN-025` |
| a call to an undeclared function, or with the wrong arguments | `UOL-CODEGEN-026` |
| two functions with the same name | `UOL-CODEGEN-024` |
| `break` or `continue` outside a loop | `UOL-CODEGEN-023` |

**Not built:** linking against the sidecar, a runtime with an allocator (which is
what would unlock concatenation and collections), structs, and any use of C's
preprocessor or headers beyond `stdbool`, `stdio`, `stdlib` and `string`. The generated
file is a single unit with no build system; the caller runs `cc` on it, which is
what the test and `examples/c.uol` show.

## 32. Bindings: the language called from Python, not reimplemented for it

`crates/uol-abi` is a shared library that takes a UOL source string, checks it,
and calls its functions through the same interpreter `uol run` uses.
`bindings/python/uol` is a thin ctypes wrapper: it converts values, refuses what
has no UOL counterpart, and raises the code the library returned. `examples/bindings.uol`
is the module both are tested on.

The alternative was to emit Python source per module, the way `--target js` emits
a module, and it is worse for this job: a compiled module would be a second
implementation of arithmetic, string formatting and error handling, and the two
would drift the way the float formatting drifted (section 30). Calling the
interpreter means a value is computed once, by the language.

What it costs: a module call is an interpretation, not compiled code, so it is
slower than the C or JavaScript targets. That is the right trade at this size,
and it is why the C target still exists for programs that need to be fast or
embedded.

**The boundary refuses host values, not UOL values.** A set, bytes, a dict with a
non-string key or a non-finite float is `UOL-BIND-001`, because there is nothing
to pass. A wrong *UOL* type is not refused at the boundary: UOL does not
type-check a call's arguments against declared parameter types at runtime, so
`add(2, "x")` returns `"2x"` from Python exactly as it does from a UOL program.
Adding a stricter check at the boundary would make a module that runs under `uol
run` fail under Python, and this project treats output that depends on how you
ran it as a bug, not a feature. When UOL grows a real runtime type check, the
bindings get it for free, because they call the same interpreter.

**A module is imported, not executed.** Top-level `let`s are allowed and are
evaluated at the start of each call; any other top-level statement is
`UOL-BIND-003`. So a module has no state between calls, two calls with the same
arguments return the same value, and an import cannot print into the host's
stdout or reach a chain. A module with a node, a secure zone, entropy, an agent or
`mode sign` is refused at load (`UOL-BIND-004`) rather than failing halfway
through a call.

**JavaScript takes the other road on purpose.** `uol build --exports` emits an ES
module that exports the module's functions, so a Node program imports UOL
functions and calls compiled code rather than the interpreter. It is the
JavaScript target with an export list: same helpers, same expressions, same
refusals, plus an arity check that throws `UOL-ARITY-001`. The trade is explicit:
Python calls the interpreter (slower, and one implementation of every value),
JavaScript calls compiled code (faster, and a second path that CI keeps honest by
diffing it against the interpreter). Both are tested that way, so the choice is
about speed at the call site, not about which one is allowed to be right.

**Not built:** Kotlin and Swift (no toolchain here, so they refuse by name),
thread safety (one module is one interpreter, unlocked), and any capture of
module-level output, which cannot exist while module-level `print` is refused.

## 33. Numbers: one rule, decided once, enforced everywhere

The rule that mixed arithmetic is a runtime error was an accident of the first
interpreter, not a decision: `1 + 2.5` failed with `UOL-RUN-014` because the
operator table was written per type pair and nobody had asked what the language
should do. The C backend then faithfully copied the accident, which is how a
backend makes a mistake look like a specification.

The rule is now written down (spec 5b) and it is the one a reader expects:
mixed arithmetic widens to float, comparisons compare numerically across int and
float, two ints stay integer arithmetic so `7 / 2` is `3`, and only what has no
meaning is refused. The interpreter implements it first, and every target
follows.

The interesting part is JavaScript. It has one number type, so `7.0` and `7` are
the same value and integer versus float division cannot be decided at run time.
The target therefore decides from the source: `crates/uol-core/src/typing.rs`
infers a type for every expression from literals, declared types and function
signatures, and the emitter picks truncating or widening division from that. Where
the source does not settle the type of a side (an untyped parameter, a builtin
result), the division is refused with `UOL-CODEGEN-027` rather than guessed,
because guessing here means a value that depends on which target ran the program.

C has both types, so it follows the rule directly. WebAssembly compiles integers
only and still refuses floats by code. Both bindings inherit whichever they call:
Python calls the interpreter, JavaScript calls the compiled module.

**Not built:** an inference that survives every construct (an untyped parameter
stays `Unknown` rather than being inferred from call sites), float formatting in
WebAssembly, and a type annotation syntax beyond `let x: float`.

## 34. What a program may ask a node: proposed, and behind a flag

`raw_rpc` is the escape hatch, and today its only guard is that the node is
declared and its identity is checked. What a program may *ask* was not part of the
language at all. RFC 0001 in
[governance](https://github.com/simomistralii/governance/blob/main/rfcs/0001-node-method-allowlist.md)
proposes a per-node `allow` clause and a read-only run, and both are implemented
here **behind the flag and opt-in**: a node with no `allow` clause behaves exactly
as it does today, and `--read-only` is off unless a run asks for it.

This is not shipped protection, and nothing in this repository may describe it as
such until the RFC is accepted and the default flips.

**The clause.** `node eth = rpc(...) chain "eth" network "devnet" allow
"eth_getBalance", "eth_call"` limits `raw_rpc` on that node to the methods listed;
anything else is `UOL-RPC-020`, raised before a socket is opened. `allow *` is
permitted and means what it says. A node with no clause is unchanged.

**The flag.** `uol run --read-only` is a closed boundary, and closed means an
allowlist rather than a filter on the obvious calls: only `len`, `str`, `int`,
`type`, `keys` and `range` are permitted, plus `raw_rpc` restricted to a fixed
table of reads. Everything else is `UOL-RPC-022`, including `sign`, `broadcast`,
`balance`, `history`, `mnemonic`, `audit`, `key_handle` and any builtin added
later; `raw_rpc` with a method off the table is `UOL-RPC-021`; an agent or a
`spawn` is `UOL-RPC-023`, because a sandbox could do any of the above. The tests
assert the half that matters: on refusal the backend records no call at all, so
the signer was not asked and the transport was not used. A read, by contrast, does
reach the transport, which is what makes the refusals mean something.

**Where it does not apply.** The compiled targets and the bindings never had this
gap: C and JavaScript refuse every sidecar builtin and `mode sign` outright
(`UOL-CODEGEN-002`, `-005`), and a bindings module that needs the sidecar is
refused at the call (`UOL-BIND-005`) or at load (`UOL-BIND-004`). `--read-only` is
an interpreter flag; the compiled targets are already closed.

**What it does not solve.** A node can still lie about an answer it is allowed to
give, an allowlisted read still tells the node which methods a program calls, and
a program that needs a method nobody listed needs a human to add it. A third-party
demo should still run against a mock or an isolated test network; nothing here
changes that advice.

**Codes.** `UOL-RPC-020`, `-021`, `-022` and `-023`. The first draft of this work
reused `UOL-RPC-011` and `-012`, which the sidecar already uses for "a node call
must name its chain" and "rpc-mesh is not available"; the refusal index caught it,
because every code in the tree is listed there and a duplicate shows up as two
different messages under one row.

## 35. Agents get a lifecycle, and a failure becomes a value

An agent used to have one observable outcome: `spawn` returned a map if the body
succeeded, and a failure anywhere inside the body aborted the whole program with
that error. That is wrong for the construct's own purpose. An agent exists so that
untrusted or expensive work happens in a box; a box whose contents can end the
program is not a box.

**The lifecycle.** A run is *declared*, *spawned*, runs to completion, and ends in
one terminal state: `finished` or `failed`. There is no observable `running` state
and this entry does not claim one: an agent body runs inside the `spawn` that
started it, on the same thread, and inventing a running state would be a lie about
concurrency. Every run is recorded in the interpreter (`AgentRun`: name, terminal
status, steps used, and the code and message when it failed), and `uol dbg` prints
that record, one line per run, after the program's own output.

**A failure is a value.** The map `spawn` returns now carries `status`
(`finished` or `failed`) and `error` (a map with `code` and `message`, or `null`),
alongside the `agent`, `steps`, `output` and `value` it already had. A caller
branches on `r["status"]`. A budget overrun (`UOL-AGENT-001`) and an assertion
failure (`UOL-RUN-001`) are both ordinary failed reports, so a runaway agent is the
caller's problem to handle rather than the program's death.

**What is unchanged, on purpose.** The sandbox is the same: a fresh scope stack, its
own output buffer, its own step budget, a mode ceiling, no nesting, and no way to
read the caller's bindings. That last one is proved by the checker, not by the
interpreter: an agent body that reads a name bound outside it is `UOL-AGENT-006`
when the body reads key material and `UOL-NAME-003` otherwise, before anything
runs. The tests assert the four things that matter: a runaway stops at its budget
and the program continues, a failing agent reports failure and the program
continues, a finished agent reports its value and its steps, and an agent body
cannot see the caller's secrets.

**Not built, and not claimed:** persistence across runs, scheduling, inter-agent
messaging, and any form of concurrency. The specification's `plan`, `act` and
`memory` phases are still not implemented; an agent is one construct with a real
boundary and a recorded outcome, and this entry says exactly that. (*27 December
2026:* `memory` is section 99, `plan` and `act` section 127.)

**Surface.** Nothing here changes the language's grammar: `spawn` already existed
and the map it returns gained two fields, which is additive to a value rather than
to the surface. That matters while RFC 0001 is in Discussion, because a language
change would have to wait for it.

## 36. `--json` means JSON on the failure path too

`uol run --json` and `uol check --json` printed a JSON object on success and prose
on stderr on failure, which meant a tool that parsed them had to parse two
formats, and the failure path is the one a tool most needs. Both now print one
JSON object either way:

```
{"ok": false, "error": {"code": "UOL-RUN-001", "message": "...", "line": 3, "column": 1, "hint": null}}
```

The diagnostic still goes to stderr in its human form, so a person running the
command sees what they always saw; the JSON is the machine's copy. This is output,
not surface: no grammar changes, and it is additive to what the payload already
carried.

`uol run --json` also carries the agent lifecycle now: an `agents` array with each
run's name, terminal status, steps, and the code and message when it failed. That
is the same record `uol dbg` prints as lines, and the tests check both.

## 37. An agent run leaves a record; nothing resumes it

**The question.** The lifecycle says how an agent ended, but the record dies with
the process. Should a run be able to persist what happened, and should a later run
pick up an unfinished agent where it stopped?

**What was decided, and why.** The record is written; resumption is refused. A run
with `--agent-record FILE` appends one JSON object per agent - name, terminal
status, steps, the code and message when it failed, what the agent printed and what
it returned - and `uol agents --record FILE` reads the file back, in text or with
`--json`. That is a record of what happened, which is what an operator needs after
the fact.

Resumption is not implemented, and not because it is hard: an agent's body is
interpreted inside the `spawn` that started it, with its scope on the interpreter's
stack. There is no serialisable program counter, no continuation and no checkpoint
of a half-run scope, so "resume" would mean re-running the agent from the top and
calling it a continuation. The docs say so rather than shipping a word that is not
true.

**What it changes for a caller.** Nothing in the language: no keyword, no builtin,
no grammar. `--agent-record` and `uol agents` are CLI surface, and a program that
does not pass the flag behaves exactly as before. The refusal when a record cannot
be written or read is `UOL-AGENT-008`, with the path and the reason - including a
file that is not a record, which is refused by line number rather than skipped.

**Alternatives.** Writing the record only at the end of the program was rejected:
a program that fails after an agent finished would lose the agent's record, which
is the case where it matters most. Writing a binary snapshot to allow resumption
was rejected as a promise the interpreter cannot keep. Storing the record in the
audit log was rejected: the audit log is hash-chained and answers a different
question (who touched a key), and mixing the two would make both harder to read.

## 38. A run-wide agent budget, and a spawn that says why it did not run

**The question.** Each agent declares its own budget, so a program that spawns
twenty agents spends twenty budgets. Is there a limit for the run, and what does a
spawn that cannot run do?

**What was decided, and why.** `uol run file.uol --agent-steps N` caps the steps
every agent in the run may use together. When the cap is reached, a `spawn` does
not run the agent body: it returns a report with `status: "skipped"`, an error map
with `UOL-AGENT-009` and a message saying how much of the budget was used and which
agent did not run, and the lifecycle record carries the same. The program carries
on, because a skipped agent is a value the caller branches on, exactly like a failed
one - the alternative, ending the program, would make a limit an outage.

**Why a skipped status and not an error that ends the run.** The lifecycle already
distinguishes `finished` and `failed`, and both are values. `skipped` is the third
honest outcome: the agent did not run, and the reason is not a fault in the agent.
A status of `finished` with an empty value would be a lie, and an error that stops
the program would take down work that is not at fault.

**Why the flag and not a declaration.** A budget on the agent is a property of the
agent; a budget on the run is a property of the operator. Putting it in the source
would mean editing a program to limit a machine, which is the wrong place for a
resource policy. The flag is CLI surface: no keyword, no builtin, no grammar.

**Determinism.** Agents still run in the order the program spawns them, so the same
program with the same flag spends the same budget in the same places. This is not a
scheduler: there is no clock, no queue and no concurrency, and the docs say so.

**Alternatives.** Refusing `spawn` past the cap at check time was rejected: the
number of spawns can depend on data. Making the cap an error that ends the program
was rejected for the reason above. A silent no-op was rejected outright - that is
the failure mode this project exists to refuse.

## 39. No clock in the scheduler: a boundary, not a gap

**The question.** The run-wide budget stops a program from spending unlimited agent
steps. Should the runtime also schedule agents - run them later, in the background,
on a timer, or concurrently?

**What was decided.** No. There is no clock, no queue and no concurrency, and this
is a deliberate boundary rather than an item waiting for time.

**Why.** A program runs to completion in one process. A "later" inside that process
can only mean one of two things, and both would be dishonest: a wall-clock wait,
which makes the same program produce different results on a loaded machine, or a
background thread, which this interpreter does not have and cannot pretend to have.
Either would be a promise about time the runtime cannot keep, and a scheduled agent
that "did not run yet" when the program exits is a lie about what happened. The
honest version of scheduling is a different execution model - a durable process with
a queue - and that is a separate program, not a flag on this one.

**What the boundary still gives you.** Agents run in the order the program spawns
them; each has its own budget; the run has a budget; every run leaves a terminal
record that can be written to a file and read back after the process is gone; and a
spawn past the run budget is `skipped` with `UOL-AGENT-009` and a reason. That is
enough for an operator to see what happened and why, which is what the scheduling
request was actually about.

**What would change this.** A durable runtime: a queue, a clock, and a record that
can be resumed. That is not a language-surface change, but it is a different program
with its own failure modes, and it would need its own RFC before it was built here.

(*27 December 2026:* `schedule([spawn a(...), spawn b(...)], rounds)` runs agents
in rounds, in a fixed order, with messages delivered between rounds (section 128).
It keeps this boundary: no clock, no queue that outlives the process, no thread.)

## 40. Addresses are decoded in full before anything is signed or read

**What was wrong.** Until 20 December 2026 the sidecar decoded a Bech32 address
without verifying its checksum, did not compare its prefix with the chain's
network, and paid every Base58 address with a P2PKH script whatever its version
byte. A one-character typo became a valid-looking output to a program nobody
controls; an address on another network was accepted; and a P2SH address (`3...`,
`2...`) was paid to a script that can never be spent. An EVM transaction with no
`to` (or a misspelt `"To"`) became a contract creation that kept its value. The
example `examples/send.btc.uol` itself carried an address with a bad checksum,
and nothing noticed.

**What happens now.** One rule set, in two places with the same codes:

| check | rule | code |
| --- | --- | --- |
| Bech32 / Bech32m | full BIP-173 / BIP-350 decode: checksum, case, length, padding; version 0 must be Bech32, 1 and above Bech32m | `UOL-ADDR-001` |
| network | the prefix or version byte must belong to the chain's network | `UOL-ADDR-002` |
| EVM destination | the recipient of a signature must carry its EIP-55 checksum; one-case addresses are accepted for reads | `UOL-ADDR-003` |
| EIP-55 | a mixed-case address must match its checksum | `UOL-ADDR-004` |
| witness version | version 1 must be 32 bytes (Taproot); versions 2 to 16 are valid encodings nothing spends today, and are not paid | `UOL-ADDR-005` |
| contract creation | a transaction without `to` is refused unless it says `"create": true` and carries init code | `UOL-ADDR-006` |
| Solana | Base58 that decodes to exactly 32 bytes | `UOL-ADDR-001` |

`crates/uol-core/src/address.rs` refuses literal addresses when the program is
checked: the `to` of a transaction passed to `sign` (a map literal or a name
bound to one) and the address given to `balance` and `history`. The interpreter
applies the same function to computed addresses before calling the sidecar, and
`sidecar/uol_address.py` is the authority for everything that reaches it: the
Bitcoin output script is derived from the decoded address type (P2PKH, P2SH,
P2WPKH, P2WSH, P2TR), never guessed from its first characters.

**What it cannot catch.** A Solana address has no checksum: a changed character
that still decodes to 32 bytes is a different, valid key. The only defence there
is an address the user has confirmed before, which is the allowlist the
specification describes for scam detection and is not built yet.

**Derivation follows the network too.** Dogecoin testnet and regtest addresses
were encoded with the mainnet version byte (`D...`); they now use their own
(`n...`, `m...`), like Bitcoin and Litecoin already did.

## 41. A transaction is simulated before it is sent, and its fee is bounded

**What was missing.** The specification asks for no transaction to leave without
a local signature; it does not ask that the node be consulted first, or that the
fee be sane. A fee typed in the wrong unit (ether instead of gwei, an amount in
the fee field) was signed and sent as written, and a transaction the node would
reject was only found out after broadcast. Bitcoin change below the dust limit
was silently added to the fee, and the result still reported the requested fee.

**What happens now.**

| chain | before signing | before sending |
| --- | --- | --- |
| EVM | `eth_estimateGas` (or `eth_call` when the program gives `gas`) must not revert (`UOL-SIM-003`); gas x max fee must stay under 0.1 of the native unit unless the program says `"max_fee_total"` (`UOL-FEE-004`) | the chain id is checked, as before |
| Bitcoin | the fee rate must be at least 1 sat/vB (`UOL-FEE-001`) and at most 1000 sat/vB unless the program says `"max_fee_rate"` (`UOL-FEE-002`); the fee must be smaller than the amount unless `"allow_fee_above_amount": true` (`UOL-FEE-003`) | `testmempoolaccept` must allow it, or nothing is sent (`UOL-SIM-001`) |
| Solana | | `simulateTransaction` with signature verification must succeed, or nothing is sent (`UOL-SIM-002`) |

The Bitcoin result now reports the fee actually paid, including any change too
small to keep, with the fee rate and the virtual size.

**What it cannot do.** A simulation is a statement about the state the node saw
at that moment; a transaction can still fail if the state changes before it is
mined. The ceilings catch a unit mistake, not a bad price: a fee inside them can
still be more than the market needs.

## 42. `watch` reads an address, with no key

**What was wrong.** The specification's `watch(address, chains)` is a read-only
call: the explorer's mode, watchlab's job. This build only had
`watch(mnemonic, nodes)`, which derives each chain's address from the phrase, so
the one read the specification names needed key material and a `secure` block,
and could not run under `--read-only`.

**What happens now.** `watch` takes either:

- an **address**: a read. No `secure` block, allowed in `mode read` and under
  `--read-only`. The address is checked against every node's chain before any
  node is asked (`UOL-ADDR-*`), so an EVM address on a Bitcoin node is refused,
  not read as zero. The sidecar receives the address and never a mnemonic.
- a **mnemonic**: as before, inside `secure { }` only, never under `--read-only`.

The checker decides from the argument: a literal with no space is an address; a
literal phrase, a `mnemonic()` call or a name marked `@secret` is key material
and needs `secure`. A name the checker cannot see into is checked again when the
program runs: a value with spaces outside `secure` is refused with `UOL-SEC-003`
before anything is sent.

## 43. `quorum(node, method, params)`: the quorum, in the language

**What was missing.** The specification asks for an optional quorum mode on EVM
reads: ask several nodes in parallel and detect one that lags or lies. The
sidecar had it (rpc-mesh's quorum), but no program could ask for it (issue #4).

**What happens now.** `quorum(node, method, params)` (`إجماع` in Arabic) sends
the same read to every endpoint of the node, its first URL and its fallbacks,
after each endpoint's identity is checked against the registry. rpc-mesh pins
"latest" to one height so the nodes answer the same question, groups the
answers by digest and believes the majority. The result is the value and the
vote: `quorum.agreed`, `quorum.asked`, `quorum.ok`, who agreed and who did not.

**What it refuses.** A method that is not on the read table (`UOL-RPC-023`),
because a write sent to several nodes is sent several times; a node with one
endpoint (`UOL-RPC-024`), because a quorum of one is a single node; an audit
program, which has no network. A node's `allow` clause applies as for
`raw_rpc`.

**What it is not.** Agreement is evidence, not proof: nodes you run from the
same snapshot can agree on the same mistake. The vote is only as independent as
the nodes are.

## 44. `--locale fr|ar`: what a refusal means, in the reader's language

**What the specification asks.** Compiler and runtime messages localised in
English, French and Arabic, chosen with `--locale`.

**What this build does.** `--locale fr` or `--locale ar` keeps every refusal
exactly as it was (code, English detail, hint) and adds one line under it: what
that family of refusals means and what to do, in French or Arabic. The line is
written for each refusal group (address, fee, mode, secret, network, ...), and a
test fails if a group appears in `docs/refusals.md` without its two translations.
An unknown locale is a usage error (exit 2).

**Why not the whole message.** The detail of a refusal is generated: it names
the variable, the value, the chain, the line. Translating it means a template
per code with its arguments in place, for 160-odd codes in two languages, and a
second source of truth that can drift from the English. The code and the group
explanation are what a reader acts on; the per-code templates are the next step,
and they belong in the same table so the same test can hold them complete.

## 45. Every derivation and signature goes to `uol-signer`, in Rust

**What the specification asks.** Constant time on secrets, no variable-time
operation on a private key, mnemonic or seed, and an FFI to the audited crates
`k256`, `ed25519-dalek`, `bitcoin` and `solana-sdk` (requirements 13 and 23;
amendment 0.1 of [`spec-v1.1.md`](spec-v1.1.md)).

**What this build does.** A new workspace crate, `crates/uol-signer`, does
BIP-32 and SLIP-0010 derivation, ECDSA (RFC 6979, low-s, with the recovery id)
and Ed25519, with RustCrypto `k256` 0.13 and `ed25519-dalek` 2.1. Its secrets
sit in `Zeroizing` buffers. It runs as a small process that answers one JSON
line per request, opens no file and no socket, and never echoes an input in an
error. The `uol` CLI tells the sidecar where it is (`UOL_SIGNER`, the binary
built next to `uol`); the sidecar starts it once and sends it every secret
operation. Python keeps only what is public: address encodings and transaction
serialisation.

It is held to published vectors (BIP-32 vector 1, SLIP-0010 vector 1, RFC 8032
test 1, the RFC 6979 "Satoshi Nakamoto" signature, the anvil account) and to the
Python reference: `tests/test_signer.py` asks both for the same derivations and
signatures and requires the same bytes, recovery id included. The real-node
proofs sign through it.

**What it is not.**
- The private key and the seed used to cross into the Python process; since
  section 69 they stay inside `uol-signer`, behind a seed handle. The mnemonic
  itself still passes through Python, which normalises it (NFKD) before
  `uol-signer` computes the seed.
- When `uol-signer` is not built, the Python reference answers, and every
  account and signature says so in its `signer` field
  ("python reference (not constant time)"). `UOL_SIGNER=python` forces that
  path; the tests use it to compare the two.
- `bitcoin` and `solana-sdk` are not used: transactions are still serialised by
  the sidecar, and the signer signs their digests.
- No dudect or ctgrind measurement had been run on it then; the constant-time
  claim was the crates' own. Section 63 added the timing test, section 130 the
  ctgrind-style check.

## 46. PSBT: built online with no key, signed offline with no node

**What the specification asks.** A minimal PSBT on Bitcoin testnet in Phase 1;
PSBT as the air-gapped signing primitive (requirements 15 and 19); "uol sign
--airgap produces a signed artefact that a second, online machine can check".

**What this build does.** Two halves, in the language:

- `psbt(node, from, tx)` (`معاملة_جزئية`) runs on the online machine, in
  `mode read` and under `--read-only`, with no key. It reads the sender's UTXOs,
  chooses inputs, pays `tx["to"]` and returns change to the sender, checks the
  fee bounds of section 41 on an estimated size, and writes an unsigned PSBT
  (BIP-174, version 0) with each input's witness UTXO and, when the node has
  `-txindex`, the whole previous transaction.
- `sign(key, chain, {"psbt": text})` runs on the offline machine, under
  `--airgap`. It asks no node anything. It decodes the PSBT, refuses an input
  whose previous transaction does not hash to its txid or disagrees with its
  witness UTXO (`UOL-PSBT-003`), refuses any sighash type but `SIGHASH_ALL`
  (`UOL-PSBT-007`), shows every output as an address with its amount and marks
  the change, applies the fee bounds, signs the inputs that are this key's
  (P2WPKH, through `uol-signer`), and, when every input is signed, finalises the
  PSBT and extracts the raw transaction. A PSBT that another wallet built is
  accepted: inputs that are not this key's stay as they were, and the PSBT comes
  back partially signed. Unknown keys are kept, as BIP-174 asks.

The proofs: the offline signature produces byte for byte the same transaction
as a direct send of the same payment; on regtest, bitcoind decodes the PSBT,
reports the right fee, finalises UOL's signature to the same hex and accepts it
in `testmempoolaccept`; and UOL signs a PSBT that bitcoind built with
`createpsbt` and `utxoupdatepsbt`, which bitcoind then finalises and accepts.

**What it is not.**
- P2WPKH inputs only. Taproot (BIP-86) is the next step; P2SH-wrapped, legacy
  and multisig inputs are not signed.
- PSBT version 2 (BIP-370) is not read yet.
- No BIP-32 derivation paths are written into the PSBT, so a hardware wallet
  cannot tell which of its keys to use; UOL's own signer matches inputs by
  script.
- When the PSBT carries only witness UTXOs, the amounts are asserted rather
  than proven (BIP-143 signs the amount it is told, the reason hardware wallets
  ask for the previous transaction). The result says so in `amounts_proven`.
- The online machine does not yet broadcast, inside the language, a PSBT signed
  elsewhere: `broadcast` still accepts only what this program signed. The raw
  transaction can be sent with the node's own tools until a `broadcast` that
  re-checks every signature against the PSBT's own outputs exists.

## 47. Taproot: BIP-86 accounts, key-path spends signed by `uol-signer`

**What the specification asks.** Bech32m (Taproot) addresses, and Taproot among
the Bitcoin specifics (requirement 4); MuSig2 on Taproot later (requirement 11).

**What this build does.** A derivation path whose purpose is 86' is a Taproot
account (BIP-86): the key is tweaked with no script tree (BIP-341), and the
address is bech32m, witness version 1. `uol-signer` does the tweak and the
BIP-340 Schnorr signature with `k256`'s `schnorr` module, with fresh auxiliary
randomness from the operating system for each signature. A direct send names
the account with `"path": "m/86'/..."` in the transaction; a PSBT is signed with
`{"psbt": ..., "path": "m/86'/..."}`. Taproot inputs sign `SIGHASH_DEFAULT`,
which commits to every input's amount and script, so an offline signer of a
Taproot PSBT is not exposed to the amount lie that section 46 describes.

The proofs: the BIP-340 test vectors 0 and 1 and the BIP-86 vector (internal key,
output key, address) in Rust and in the Python reference; byte-for-byte equality
of keys and signatures between the two; on regtest, bitcoind derives the same
address from `tr(internal key)`, accepts and mines a key-path spend, and
finalises and accepts a Taproot PSBT that UOL signed.

**What it is not.** Key path only: no script tree, no script-path spend, no
MuSig2. A Taproot account and a segwit v0 account are different keys of the
same mnemonic; a PSBT is signed by one of them per call.

## 48. `tip`, `reorg` and `health`: reorganisations and node health as values

**What the specification asks.** `Reorg` and `NodeHealth (healthy | lagging |
forked | unreachable)` among the types (requirement 3); finality and reorgs
shown for every block (requirement 4); detecting badly synchronised or censored
nodes (requirement 5); a reorg on regtest detected and shown (Phase 2), a
three-block reorg alert (Phase 4) and reorg tests with forks of 10 blocks or
more (Phase 6).

**What this build does.** Three reads, in every mode but `audit` and under
`--read-only`:

- `tip(node)` (`sommet`, `قمة`) returns the height, the hash and the hashes of
  the eleven blocks below, read from the first endpoint that answers.
- `reorg(node, earlier)` (`réorganisation`, `إعادة_تنظيم`) compares a `tip`
  record with what the node says now. It walks the remembered hashes from the
  top and stops at the first one still on the chain: the depth is how many of
  the remembered blocks were replaced, `common_height` is the last shared block,
  and `beyond_window` says the fork is deeper than the twelve hashes kept. A
  reorg is written to the audit log.
- `health(node)` (`santé`, `صحة`) asks every endpoint on its own: unreachable
  when it does not answer, forked when its block at the lowest common height is
  not the majority's (with no majority, every side is called forked), lagging
  when it is syncing or more than 2 blocks (Bitcoin), 5 (EVM) or 150 slots
  (Solana) behind the highest, healthy otherwise.

The proofs: fake chains for each case; on regtest, `invalidateblock` replaces 3
and then 11 blocks and `reorg` measures exactly 3 and 11 with the right common
block, and `health` names a dead endpoint.

**What it is not.** Solana is refused by `reorg` (`UOL-REORG-001`): it confirms
by root, and a rooted slot does not reorganise. The balance `finality` field
keeps its values (`finalized`, `unfinalized`); the finer type of specification
v1.1 (`pending | confirmed(n) | safe | finalized`) is not applied to it yet. No
agent watches for reorgs on its own: `reorg_guardian` is a program that calls
`reorg` on a schedule, which the agents of Phase 4 do not do yet.
## 49. `lookalike` and the address book: address poisoning refused

**What the specification asks.** Local scam heuristics (requirement 22):
look-alike addresses by Hamming distance and shared prefixes and suffixes, and
a list of addresses the user has verified, never an external API; an agent
`scam_detector` that identifies a look-alike address (Phase 4).

**What this build does.** `lookalike(address, known)` (`ressemblante`,
`مشابه`) compares an address with the user's own list, in the process, with no
node and in any mode, `audit` included. Hex is compared without `0x` and in one
case, a Bech32 address by its data part, a Base58 address as written (its case
is part of it). An address resembles a known one when it is not that address and
either shares at least three characters at each end and seven or more in all
(the shape of address poisoning, which copies the ends people check), or is
within two edits of it (a typo, or a poison that changes one character). A
transaction map, or a `psbt(...)` request, that carries `"known": [...]` is
refused with `UOL-SCAM-001` before anything is built when its recipient is not
on the list but resembles an address on it; `"allow_lookalike": true` overrides.

**What it is not.** No bytecode analysis of contracts yet (self-destruct,
unprotected upgrades, EIP-7702 delegation), and no agent runs it on its own.
A recipient that resembles nothing on the list passes: the check finds copies of
known addresses, not every bad address. The thresholds are a judgement; the
chance that two unrelated hex addresses share three characters at each end is
about one in sixteen million.

## 50. `inspect(node, address)`: contract code read on the user's node

**What the specification asks.** Static analysis of bytecode for malicious
contracts (self-destruct, unprotected upgrade, unlimited owner), with no
external API (requirement 22); EIP-7702 delegation, which specification v1.1
adds as a phishing vector the scam detector must cover.

**What this build does.** `inspect(node, address)` (`inspecter`, `افحص`)
asks the user's node for the code at an EVM address (`eth_getCode`) and reads
it in the sidecar, instruction by instruction, skipping the bytes that PUSH1 to
PUSH32 carry, so a constant that happens to contain 0xff is not a SELFDESTRUCT.
It answers `kind` (`account`, `contract`, or `delegated` with the `delegate`
for an EIP-7702 designator) and `flags`: `selfdestruct`, `delegatecall`
(DELEGATECALL or CALLCODE), `create2`, `upgradeable` (an EIP-1967 slot or an
upgrade selector in the code) and `owner_controls` (selectors of ownership
transfer, mint, pause or blacklist functions), with the `functions` it named.
It is a read: every mode but `audit`, and `--read-only`. Non-EVM chains are
refused with `UOL-SCAM-002`.

The proofs: the push-data rule and each flag on hand-written code; on anvil, a
contract deployed with an owner-transfer selector and SELFDESTRUCT reads as
exactly that, and an account whose code `anvil_setCode` replaces with a 7702
designator reads as delegated to that contract.

**What it is not.** Flags are abilities the code has, not proof of intent: a
proxy needs DELEGATECALL, and most tokens have an owner. Selectors are matched
against a short built-in list, so a function with another name is not named.
No source is recompiled and compared with the bytecode, and the flags do not
yet stop a `sign` on their own: a program decides what to do with them.

## 51. `finality_detail`: the finality of specification v1.1, beside the old one

**What the specification asks.** Version 1.0 and the addendum spell `Finality`
as `unfinalized | finalized | rooted`. Version 1.1 corrects it to
`pending | confirmed(n) | safe | finalized`, because Bitcoin finality is
probabilistic and `rooted` is Solana's word.

**What this build does.** Every balance (and so every `watch` row) keeps its
`finality` field as it was, so no program changes meaning, and gains
`finality_detail` with the v1.1 value: for Bitcoin, `confirmed(n)` from the
fewest confirmations among the outputs read and `finalized` at six or more,
with `confirmations` as a number; for EVM chains, `finalized` at or below the
node's `finalized` tag, `safe` at or below its `safe` tag, otherwise
`confirmed(1)`; for Solana, `finalized` (reads ask finalized commitment).
`pending` means the node could not say.

The proofs: the Bitcoin rules on hand-made scans; on regtest a fresh output reads
`confirmed(1)` after one block and `finalized` with 6 confirmations after five
more.

**What it is not.** `finality` itself is not renamed: that waits for the owner's
word, since the addendum's spelling is contract.

## 52. `inclusion(node, txid)`: SPV for Bitcoin, checked locally

**What the specification asks.** SPV for Bitcoin: header synchronisation and a
merkle proof checked locally (requirement 16), an SPV light client in the wallet
(Phase 2), and a wallet that works without a full node by checking proofs.

**What this build does.** `inclusion(node, txid)` (`إثبات_إدراج`) asks the
node for a merkle block (`gettxoutproof`, BIP-37) and for the headers from that
block to the tip, and believes none of it until it is checked in the sidecar:
the partial merkle tree is walked (with the CVE-2012-2459 duplicate-subtree
refusal and every hash and flag bit accounted for), its root must be the
header's, the transaction must be a matched leaf, every header must meet its
own `bits` and `bits` must not be easier than the network's limit, and every
header must name the previous one. `confirmations` counts the headers that
passed, not what the node says. A read, in every mode but `audit`.

The proofs: merkle blocks built in the test the way Bitcoin Core builds them,
for every leaf of an odd tree, with tampering, wrong networks and truncations;
on regtest, a mined transaction is proven with the same confirmations as the
wallet reports, and the proof of another transaction does not prove it.

**What it is not.** The headers are checked from the transaction's block up,
not from a checkpoint down to it: a node can withhold, but cannot invent
inclusion without the work. The chain with the most work is not compared across
nodes (`health` and `quorum` do part of that). Section 88 adds both, when the
program gives a checkpoint. Ethereum's EIP-1186 proofs and a
Solana light client are not built (`UOL-SPV-006` names the step).

## 53. `account_proof(node, address, slots)`: EIP-1186, checked locally

**What the specification asks.** EIP-1186 (`eth_getProof`) for account and
storage proofs without a full node (requirement 16), in the wallet (Phase 2).
Specification v1.1 adds that the proof needs a trusted header.

**What this build does.** `account_proof(node, address, slots?)`
(`preuve_compte`, `إثبات_حساب`) asks the node for the latest block and for
`eth_getProof` at that block, then checks in the sidecar: the block's header
fields, RLP-encoded in fork order (through `parentBeaconBlockRoot` and
`requestsHash` when present), hash to the block hash; the account proof leads
from the block's state root to keccak(address) through nodes that each hash to
what their parent names (nodes under 32 bytes embedded, as the trie stores
them); the leaf's nonce, balance, storage root and code hash are what the node
claims; and each storage proof leads from that storage root to keccak(slot) and
holds the claimed value. A proof that the account is absent is accepted only
for an empty account. A read, every mode but `audit`; non-EVM chains are refused
with `UOL-PROOF-105`.

The proofs: a trie built in the test from thirty-nine accounts, with every
account proven, a changed balance, a changed node, another root and an absent
account refused or accepted as they should be; on anvil, a funded account's
balance, a contract's storage slot set by its constructor, and an unused
address proven absent, each against a header whose hash is recomputed.

**What it is not.** The block hash itself is still the node's: knowing that the
block is the chain's needs Ethereum's sync-committee light client, which is not
built. BNB and Polygon have no standard consensus light client. Anvil leaves the
state root of its genesis block as the empty trie, so a proof at block 0 of an
anvil chain is refused (`UOL-PROOF-102`), as it should be: that header does not
commit to the state.

## 54. `--locale`: one explanation per code where money is at stake

**What the specification asks.** Compiler and runtime messages in English,
French and Arabic (requirement 1).

**What this build does.** Section 44 gave every refusal group one line in
French and Arabic. The groups that stand between a user and their money now
have one line per code: addresses, fees, simulation, look-alikes, modes,
secrets, keys, PSBT, SPV, reorgs, and the EIP-1186 proof codes, 48 codes in
all. A code's own line wins over its group's. The line says what happened and
what to do, without the generated detail (that stays in English, with the
values). A test reads `docs/refusals.md` and fails if a code in one of those
groups has no line of its own, or if a line names a code that does not exist.

**What it is not.** The other groups (the language, the compiler targets, the
agents, the package manager) are still explained by group. The English detail
of every refusal is not translated: it is generated from values, and a
translated template per code would be a second source of truth.

## 55. Parser fuzzing: every reader of outside bytes reads or refuses

**What the specification asks.** Fuzzing of the parsers in the hardening phase
(phase 6), and an audit trail for whatever reads what a node, a file or a person
hands UOL.

**What this build does.** `fuzz/parsers.py` feeds every such parser seeded
mutations of a valid sample (bit flips, truncations, insertions, repeated and
removed spans, random bytes) and inputs generated to get past the first check:
encodings whose checksum is right and whose content is not, PSBTs framed
correctly around arbitrary keys and values, merkle blocks with an arbitrary tree,
deeply nested RLP. The parsers are PSBT (base64 and binary), Bitcoin
transactions, BIP-37 merkle blocks, RLP, Merkle-Patricia trie nodes, EVM
bytecode, addresses on every family, and mnemonics. The rule is the refusals'
rule: an input is read, or refused with a `ValueError` (a `UOL-` code where one
applies). Anything else is a crash. Two properties go further than "no crash":
what a PSBT summary or signature shows must be a transaction that can exist (no
negative fee, no amount above 21 million BTC), and RLP that is read re-encodes to
the same bytes. A push runs 250 inputs per target (`tests/test_fuzz_parsers.py`);
the weekly fuzz workflow runs 20 000 per target over a new seed.

**What it found the first time it ran.**

- A PSBT summary showed a negative fee, and amounts above all the bitcoin there
  is, when a PSBT claimed them: the outputs were never compared with the inputs
  there, only in `sign`. Both now refuse with `UOL-PSBT-009`.
- RLP lists nested a few thousand deep (a proof of about 15 KB) overflowed the
  decoder's stack. Nesting stops at 32 lists, far above any real trie node, with
  `UOL-PROOF-101`. Non-canonical RLP (a byte below 0x80 written as a string, a
  long length that fits the short form, a length with a leading zero) is refused
  too, as Ethereum clients refuse it.
- A trie node of the wrong shape (a string where a node belongs, a hex-prefix
  flag above 3, an extension child that is not a hash) raised `TypeError`
  instead of a refusal. Every node is checked before it is walked.

None of these could move funds: a trie node is checked against its hash before it
is read, and `sign` already refused outputs above inputs. They were crashes and a
misleading screen, which is what a fuzzer should find before a person does.

**What it measured.** A one-character typo is always refused in a Bech32 or
Bech32m address (the checksum guarantees it), and in Base58Check missed once in
2^32. EIP-55 guarantees it only when a letter's case changes; another hex digit
slips through about once in 2^n, where n is the number of letters in the address
(the test measures under 1 %). Solana addresses have no checksum at all. The
`known` list and `lookalike` (section 49) are the answer for both.

**What it is not.** A mutation fuzzer in Python, not coverage-guided
(libFuzzer, AFL); the Rust parser of the language is covered by the differential
sweep (section 40 and `fuzz.md`), not by this one. Nothing here is a proof that
a parser has no other crash.

## 56. The licence: Apache-2.0 for the compiler, MIT for the standard library

**What the specification asks.** Apache-2.0 for the compiler and MIT for the
standard library (requirement 27).

**What this build does.** The repository was MIT. On 20 December 2026 the owner
agreed to follow the specification. The compiler, the CLI, the runtime and
sidecar, `uol-signer`, the bindings, the tools and the documentation are now
Apache-2.0 (`LICENSE`, `NOTICE`, and `license` in `Cargo.toml` and the Python
binding). The standard library of the specification is the lab repositories
used as backends; the four vendored under `vendor/` keep their own MIT
licences. Every commit in the repository is the owner's, so no other
contributor's consent was needed.

**Why Apache-2.0 here.** It carries an explicit patent licence and a patent
retaliation clause, which matters for a compiler of signing code that companies
may build on; MIT says nothing about patents. MIT for the standard library keeps
the code that programs link against as permissive and short as possible.

**What it is not.** Releases up to and including 0.2.0 were published under MIT
and stay under it; the change applies from the next release. Files carry no
SPDX header each: `NOTICE` says which directory is under which licence. The
BIP-327 test vectors keep their BSD-3-Clause licence.

## 57. MuSig2 (BIP-327): one Taproot key for several signers

**What the specification asks.** Threshold and multisig signatures
(requirement 11); version 1.1 names MuSig2 and FROST for Schnorr chains.

**What this build does.** `sidecar/uol_musig.py` follows the reference code of
BIP-327: key sorting and aggregation, tweaks, nonce generation and aggregation,
partial signatures, their verification and their aggregation into a BIP-340
signature. Every published vector passes (`tests/vectors/bip327`). The two steps
that touch a secret, nonce generation and the partial signature, run in
`uol-signer` with `k256` scalars, and the tests hold the Rust code to the same
vectors; Python computes only the public session values (the nonce coefficient,
the challenge, the key coefficient). A secret nonce is overwritten as it is
read, so it cannot sign twice, and every partial signature is verified before
it is used.

In the language, `musig_key(chain, [public keys])` gives the shared address: the
keys are sorted, aggregated, and tweaked as BIP-86 does a single key (key path,
no script tree), so bitcoind's `tr(aggregate key)` descriptor derives the same
address, which the real-node test checks. It needs no secret and no node, and
runs in every mode. `sign([phrase_a, phrase_b], chain, tx)` builds a spend of
that address and runs both rounds with the keys present; bitcoind accepts and
mines it. A list of keys signs transaction maps only (`UOL-MUSIG-003`).

**What it is not.** The rounds across separate machines came later, in a PSBT
(section 64). Deterministic signing
(optional in BIP-327), FROST (RFC 9591) and anything for EVM chains (a contract
multisig or threshold ECDSA) are not built either.

## 58. Post-quantum signatures for packages: ML-DSA-65 beside Ed25519

**What the specification asks.** Post-quantum cryptography (requirement 10) and
a `--strict-pqc` flag; version 1.1 narrows it to what can be signed
post-quantum today, off chain, since no chain UOL talks to accepts a
post-quantum signature on a transaction.

**What this build does.** A package is signed twice over its canonical
manifest: Ed25519, as before, and ML-DSA-65 (FIPS 204, NIST security category
3) with the context string `uolpkg/1`. Both keys come from the package's 32-byte
seed; the ML-DSA seed is a tagged hash of it (`UOL/pkg/ML-DSA-65`), so one secret
is kept and neither key gives away the other. The ML-DSA code is RustCrypto's
`ml-dsa` 0.1 in `uol-signer`, deterministic signing; the build checks it against
NIST's ACVP vectors for ML-DSA-65 (key generation, signing, verification; kept
in `tests/vectors/ml-dsa`, with the keys of key generation as hashes).

The trust file gains an optional second field per signer,
`ml-dsa-65:<sha256 of the ML-DSA public key>`, and `uol pkg sign` prints the
line to give users. Verification checks both signatures. A package whose
ML-DSA key the trust file names must carry that key; one whose signer has no
such field is reported as `unanchored`, since a key carried inside the package
proves nothing by itself. `--strict-pqc` on `uol pkg verify` and `install`
refuses an unanchored package and one signed with Ed25519 alone
(`UOL-PKG-012`); elsewhere the flag is still a documented refusal. Signing a
package needs `uol-signer` (`UOL-PKG-011`).

**Why hybrid, and why ML-DSA.** A package outlives the keys and the algorithms
of its day; an attacker who records a package today and can break Ed25519
later must also forge ML-DSA. Hybrid keeps Ed25519's long record while ML-DSA's
is short. ML-DSA is the general-purpose FIPS signature; SLH-DSA (FIPS 205) has
more conservative assumptions but signatures of 7 to 50 KB.

**What it is not.** Transactions are not signed post-quantum: the chains define
their curves. The audit log and the SBOM are signed the same way since
section 60. No key encapsulation (ML-KEM) is used anywhere. `ml-dsa` 0.1 is not audited, and
its constant-time behaviour has not been measured here.

## 59. Shamir backup of a phrase: SLIP-39 shares

**What the specification asks.** Recovery and rotation (requirement 26);
version 1.1 places Shamir sharing (SLIP-39) there, as a backup scheme rather
than a threshold signature.

**What this build does.** `crates/uol-signer/src/slip39.rs` implements SLIP-0039
as its reference implementation does: GF(256) Shamir sharing with a digest
share, the four-round Feistel encryption of the secret with a passphrase
(PBKDF2-HMAC-SHA256), the RS1024 checksum, the share encoding in 10-bit words,
groups, and the extendable flag. All 45 reference vectors pass, in Rust and
through the sidecar: the 15 valid share sets give their master secret, and the
30 invalid ones (bad checksum, padding, digest, mismatched parameters, too few
groups or members) are refused. Every share, the encrypted secret and the
secret stay in `Zeroizing` buffers; the randomness of a split comes from the
operating system, passed in by the sidecar.

In the language, `shamir_split(phrase, threshold, count[, passphrase])` splits
the BIP-39 entropy of a phrase into one group of shares, reads a threshold of
them back before it returns, and `shamir_combine(shares[, passphrase])` gives
the phrase back. Both run in sign mode only, inside `secure`, and their results
must be bound `@secret`, as a mnemonic must (`UOL-SECRET-003`).

**Why split the entropy.** The phrase is what the user already has and what
every wallet reads; splitting its entropy gives the same phrase, and the same
keys, back. SLIP-39 wallets treat the recovered secret as a BIP-32 seed instead,
so they would derive other keys from these shares; that is said wherever the
builtin is described.

**What it is not.** Multi-group sharing (for example 2 of 3 groups, each 2 of 3)
is implemented in `uol-signer` and covered by the vectors, but the language has
one group. A wrong passphrase gives another phrase without an error; SLIP-39
defines it so, to give plausible deniability. The GF(256) arithmetic uses log
tables, as the reference does, and is not constant time; it runs once per
backup, on the user's machine. Key rotation is not built.

## 60. Post-quantum attestations on the audit log and the SBOM

**What the specification asks.** An audit log that proves what happened
(requirement 20), a verifiable supply chain (requirement 21), and post-quantum
cryptography where it can be used today (requirement 10; version 1.1 names the
audit log among the places it belongs).

**What this build does.** `uol attest sign FILE --key-file SEED` writes
`FILE.sig`, a detached signature over a small statement: the file's name (not its
directory), its SHA-256 and a format number. It is signed twice, with the keys
`uol pkg sign` derives from the same seed: Ed25519 and ML-DSA-65 with the context
string `uolattest/1`, so an attestation can never be replayed as a package
signature or the other way round. `uol attest verify FILE --trust TRUST` takes
the trust file of packages, refuses a changed file, a signature moved to another
file, a signer the trust file does not name, an ML-DSA key other than the one it
names, and either broken signature. `--strict-pqc` also refuses a signer whose
trust line names no ML-DSA key. Codes `UOL-ATTEST-001` to `UOL-ATTEST-004`.

**Why sign a hash-chained log.** The chain shows that no entry was edited,
removed from the middle or reordered, but a log cut at its end is still a valid
chain. A signature over the whole file closes that gap, and says who vouches for
the log. An SBOM is deterministic for a pinned toolchain, so a signature on it
names the build it describes.

**What it is not.** A signature covers the file as it was: a log that grows
afterwards must be signed again, and the log is not signed entry by entry while
a program runs. The signing seed is read from a file, as for packages, not from
a hardware key. Nothing is timestamped by a third party, so a signature says who
vouched, not when.

## 61. Contracts without an explorer: the ABI, encoded and decoded locally

**What the specification asks.** Requirement 17: work with contracts directly,
without an explorer. Version 1.1 corrects how: an ABI cannot be recovered from
`eth_getCode` (bytecode carries 4-byte selectors, not names or types), so ABIs
come from local files or from recompiling verified source.

**What this build does.** Three builtins take a function or an event as its
Solidity signature, the form found in a contract's source or verified ABI
(`balanceOf(address owner) view returns (uint256)`, `event Transfer(address
indexed from, address indexed to, uint256 value)`):

- `read_contract(node, address, signature[, args])` (`lire_contrat`,
  `اقرأ_العقد`) encodes the call, sends `eth_call` to the user's node and decodes
  the answer: one value, or a map when every output is named.
- `events(node, address, event, from, to)` (`événements`, `أحداث`) asks
  `eth_getLogs` for that event's topic at that address and decodes each log.
  The node's answer is checked, not trusted: a log of another contract or from
  outside the range is refused, and a removed log (a reorg) is left out.
- `calldata(signature[, args])` (`données_appel`, `بيانات_الاستدعاء`) gives
  the `data` of a transaction for `sign`'s map, so a contract call is signed
  like any other transaction, simulated first.

The signature can also be named in an ABI, as `<abi>:<name>`: `erc20:balanceOf`,
`erc721:Transfer` and the rest of the four standard ABIs registry-lab ships,
each checked there against its ERC, or a JSON ABI file on this machine
(`out/Token.json:transfer`), either a plain ABI list or a Foundry or Hardhat
artifact, read from the working directory as `entropy seed_file` is. An
overloaded name takes its types (`erc721:safeTransferFrom(address,address,uint256)`);
without them it is refused with the choices listed. A missing, unreadable or
oversized file (8 MB) and a name the ABI does not have are `UOL-ABI-007`.

The selector, the topic, the encoding and the decoding are computed in the
sidecar (`sidecar/uol_abi.py`): every type of the ABI but `fixed` and `function`,
which Solidity cannot use either, with nested arrays and tuples. Integers come
back as decimal strings, as balances do, since a uint256 does not fit the
language's integers. A revert is `UOL-ABI-004` with its reason decoded
(`Error(string)`, `Panic(uint256)`, or a custom error's selector). The two node
calls are reads: every mode but `audit`, and `--read-only`; `calldata` asks
nothing and runs in every mode.

**Why strict.** What the node returns is outside bytes. Decoding follows
Solidity's own `abi.decode`: offsets and lengths are bounded by the data, an
integer must fit its type, an address, a bool and a `bytesN` must be
zero-padded, a string must be UTF-8, nesting stops at 8 levels and one answer at
4,096 values, so offsets that all point at one large array cannot make a small
answer expensive. Anything else is `UOL-ABI-003`, never a guess. An address
inside calldata needs its EIP-55 checksum, because it can be where money goes
(`transfer(to, amount)`); a read accepts either case.

The proofs: the five examples of the Solidity ABI specification, byte for byte
(`tests/vectors/abi`); a mutation fuzz of the decoder and of the signature
parser, and a generated fuzz that writes real encodings of random types and
makes one word hostile, each read back through encode and decode
(`fuzz/parsers.py`); on anvil, a contract assembled in the test is read, its
revert reason decoded, and the log left by a signed call to it decoded by
`events`.

**What it is not.** The source is not recompiled: nothing checks that a
signature, or an ABI file, is what the contract was compiled from. A wrong signature reads as a revert, as data refused, or, when the shapes
happen to match, as values of the wrong meaning, which is why the signature is
the program's to give. An indexed string, bytes, array or struct comes back as
its hash, because the log keeps nothing else. `events` scans at most 10,000
blocks and returns at most 1,000 logs per call (`UOL-ABI-006`).

`--locale` now explains the sidecar's own code: a refusal the sidecar gives
arrives wrapped in `UOL-RPC-007`, and the explanation used to be that
wrapper's. It is now the inner code's (`UOL-ABI-004`, `UOL-MUSIG-...`,
`UOL-SHARE-...`).

## 62. `try ... catch`: a refusal as data, a broken rule never

**What the specification asks.** Requirement 24: asynchrony, streaming and
errors handled by the language. Until now a refusal ended the run, except
inside an agent, whose failure was already a value the caller branched on.

**What this build does.** `try <body> catch err <handler> end` (`essayer ...
attraper ... fin`, `حاول ... التقط ... نهاية`) runs the body; when a statement in
it is refused, the interpreter puts its own state back (its scopes and the
secure depth), binds `err` to a map of `code`, `message` and `line`, and runs the
handler. `err` exists in the handler only. `break`, `continue` and `return` pass
through a `try` unchanged, since they are not refusals, and a refusal in the
handler is an ordinary refusal. A refusal the sidecar gives arrives wrapped in
`UOL-RPC-007`; `err` carries the inner code and its own words (`UOL-ABI-004`,
`the contract reverted: ...`), and `--locale` explains that inner code too.

Two corrections came with it. A refusal raised without a position now takes the
line of the statement that raised it, where it used to say line 1; and the
sidecar no longer prints a refusal to standard error on its own, since the
caller prints it, or the program caught it (`UOL_SIDECAR_DEBUG=1` still shows
it with its traceback).

**What is never caught.** A refusal that says the program broke a rule rather
than that the world said no: the groups `SEC`, `SECRET`, `MODE`, `KEY`,
`AIRGAP`, `CAP`, `ENTROPY`, `LOOP`, `PROOF` and `TRY` go through any `try`.
A program that could catch "this endpoint is a third-party provider" or "this
loop invariant does not hold" could carry on as if the rule did not exist.
What a refusal means for the world is unchanged by catching it: a refused
`sign` signed nothing, a refused `broadcast` sent nothing.

**Why try and secure do not mix.** A caught message is ordinary data: the
program can print it, put it in a map, pass it to a node. Inside or around a
`secure` block it could carry what that block holds, so the checker refuses a
`try` inside a `secure` block and a `secure` block anywhere inside a `try`,
functions and agents defined there included (`UOL-TRY-001`).

**What it is not.** Asynchrony and streaming, the other two parts of the
requirement, are not built here; section 68 adds a bounded wait and section 71
streams of blocks and events. WebAssembly and C do not catch: they refuse a program with `try`
(`UOL-CODEGEN-033`; JavaScript catches since section 123), and
`certify` refuses it as outside the certified fragment. There is no `finally`,
no typed catch by group, and no way to raise a refusal of one's own; a program
compares `err["code"]` instead.

## 63. Constant time, measured: a dudect-style test of every secret operation

**What the specification asks.** Constant time for everything that touches a
secret (requirement 13), checked with dudect and ctgrind (phase 3). Version 1.1
places it inside the native primitives.

**What this build does.** `uol-ct` (`crates/uol-signer/src/ct.rs`) is the test
of Reparaz, Balasch and Verbauwhede ("Dude, is my code constant time?", 2017).
Each measurement runs one operation on an input of one of two classes, picked at
random: a fixed secret, or a fresh random one. Inputs are built before any
timing, the classes are interleaved so the machine's noise falls on both, and
Welch's t statistic is computed on the raw times and on the times cropped at ten
percentiles, where a leak hidden by a long tail shows; the largest |t| counts.
Above 10 is a leak, above 4.5 calls for a longer run.

The targets are what `uol-signer` does with a secret: ECDSA over secp256k1
(`k256`), BIP-340 Schnorr, Ed25519 (`ed25519-dalek`), BIP-32 derivation,
ML-DSA-65 signing, and FROST's two secret steps, the nonces and their
commitments (`frost-commit`) and the signature share (`frost-sign-share`).
Two controls keep the test honest: a compare that stops at
the first differing byte must be seen as a leak, or the run measured nothing,
and the same compare done in constant time must not. A unit test checks the
first on every push; `uol-ct --check` fails on a leak in a target meant to be
constant time and on a missed control, and runs weekly and on demand
(`.github/workflows/ct.yml`), since timing on every push would be noise.

The result at 100,000 measurements, on the machine this was built on: |t| at
most 2.4 for ECDSA, Schnorr, Ed25519 and BIP-32 and 2.3 for the constant-time
control; 1908 for the leaky control; and 390 for ML-DSA, whose signing loop
rejects a key- and message-dependent number of candidates. FIPS 204 accepts
that, since a rejected candidate reveals nothing about the key, so ML-DSA is
reported, not failed.

On a GitHub runner, at 200,000 measurements, ECDSA's largest |t| was 6.0, a
"possible leak" below the threshold, found in the cropped times while the raw
times gave 0.7; the other targets stayed under 2.7. A longer run is what
dudect prescribes for that band, so ECDSA was measured again here with
1,000,000 measurements and two other seeds: |t| 4.8 and 5.0, the raw times 1.0
and 0.2. A leak in the code makes t grow with the square root of the number of
measurements, about 2.2 times from 200,000 to 1,000,000; this one did not grow.
That points to the noise of taking the largest of eleven cropped tests rather
than to a leak, but it is not proof, and it stays written here until a longer
run, or a tracing tool, settles it.

**What it is not.** A statistical test on one machine: a pass says no leak was
seen at this many measurements, not that none exists. It times whole
operations, so a leak smaller than the run's noise at this count goes unseen,
and it does not trace secret-dependent branches or memory addresses, which
ctgrind-style tools do; section 130 adds that check. SLIP-39's GF(256) arithmetic is
known not to be constant time (section 59) and is not a target. The private
key used to pass through the Python process before it reached `uol-signer`;
since section 69 it does not.

## 64. MuSig2 across machines: the two rounds in a PSBT (BIP-373)

**What the specification asks.** Threshold and multisig signing (requirement
11), where the signers do not share a machine.

**What this build does.** A MuSig2 spend goes from machine to machine in one
PSBT, with the fields BIP-373 defines:

1. Online, with no key: `psbt(node, shared, {"to": ..., "amount": ...,
   "musig": [keys]})` builds the PSBT and records the participants
   (`PSBT_IN_MUSIG2_PARTICIPANT_PUBKEYS`) and the Taproot internal key. The
   sending address must be the MuSig2 address of those keys (`UOL-MUSIG-004`).
2. Round 1, on each signer's machine: `sign(key, chain, {"psbt": p, "musig":
   "nonce"})` adds that signer's public nonce (`PSBT_IN_MUSIG2_PUB_NONCE`),
   made for the exact sighash of each input. One nonce per signer per PSBT
   (`UOL-MUSIG-005`).
3. Round 2, once every nonce is in: `sign(key, chain, {"psbt": p, "musig":
   "sign"})` adds that signer's partial signature
   (`PSBT_IN_MUSIG2_PARTIAL_SIG`). The signer who adds the last one verifies
   every partial signature, aggregates them, checks the Schnorr signature against
   the output key and the fee against its bounds, and finalises the PSBT into a
   raw transaction.

Both rounds ask no node, so they run under `--airgap`, and both show the
outputs and the fee, and check them, before anything is added.

**The secret nonce.** Two partial signatures made with one secret nonce give the
private key away, so the nonce is what this design protects. Between the rounds
it is kept on the signer's machine, in `$UOL_STATE_DIR/musig` (default
`~/.local/state/uol/musig`), in a file only its owner can read, sealed under a
key derived from the signer's private key and the public nonce, so the file
alone gives nothing away (since section 86, `uol-signer` seals it as it makes it,
and Python never holds it in the clear). It is bound to the message it was made for. In round
2 the file is overwritten and deleted before the partial signature is computed,
so a crash halfway through leaves nothing to sign with twice: such a signer
starts again from round 1 (`UOL-MUSIG-006`). A PSBT whose transaction changed
between the rounds is refused, and its nonce erased unused (`UOL-MUSIG-007`).

The proofs: two and three signers in every order; a sealed, 0600 nonce file
that is gone once used; refusals for a missing nonce, a second nonce, a nonce
used twice, a transaction changed between the rounds, a forged partial
signature (named by signer) and participants that are not the sending address;
two `uol run --airgap` programs with separate state directories, as two
machines; and on regtest, a PSBT built by `psbt.create`, read by bitcoind, both
rounds on two state directories, and the transaction accepted and mined.

**What it is not.** Here the PSBT goes from signer to signer; section 67 adds a
combiner for copies signed in parallel. The secret nonce sits on disk between
the rounds, sealed and private but not in a hardware module, so the state
directory is a secret like a key file. Script-path spends (the tapleaf hash
form of the fields) and threshold ECDSA for EVM chains are not built; FROST,
for k of n, is section 65.


## 65. FROST: k of n signers, on a Taproot key path (RFC 9591)

**What the specification asks.** Threshold signatures (requirement 11);
version 1.1 names FROST (RFC 9591) for the k-of-n case on Schnorr chains.

**What this build does.** `sidecar/uol_frost.py` implements FROST with two
ciphersuites:

- FROST(secp256k1, SHA-256), as RFC 9591 section 6.5 defines it, with
  `expand_message_xmd` (RFC 9380) for the hashes to scalars. Its signature is
  65 bytes and is not a BIP-340 signature.
- The Taproot variant, `FROST-secp256k1-SHA256-TR-v1`: the BIP-340 challenge
  (x-only R and key, tagged hash), keys and nonces negated where BIP-340 needs
  an even y, and the BIP-341 key-path tweak added to every share. Its signature
  is an ordinary 64-byte Schnorr signature, so a coin at the group's address is
  spent like any key-path spend and nothing on chain says that it took k of n.
  This is the ciphersuite of the Zcash Foundation's `frost-secp256k1-tr`.

Both are checked against the published vectors of the Zcash Foundation's
`frost-secp256k1` and `frost-secp256k1-tr` 2.1.0 (`tests/vectors/frost`):
shares, nonces, commitments, binding factors, signature shares and signatures,
also with identifiers above 255. The first file has the inputs of RFC 9591's
appendix E.5; the RFC text could not be fetched from the machine where this was
built, so its outputs were not compared with the RFC byte by byte.

The key comes from a trusted dealer (RFC 9591, appendix C):
`uol frost deal --chain btc-regtest --threshold 2 --count 3 --dir keys` writes
one share file per signer (mode 0600, never overwritten) and a public
`group.json` with the group key, the Taproot address and a commitment to the
polynomial. `uol frost check` checks a share against that commitment, so a
signer knows the dealer gave a share of this key and not another number.

Spending goes from machine to machine in one PSBT:

1. Online, with no key: `psbt(node, address, {"to": ..., "amount": ...,
   "frost": group_key})` records the internal key. The address must be the
   group's (`UOL-FROST-002`).
2. Round 1, on the machine of each signer who takes part: `uol frost nonce
   share.json tx.psbt` adds two nonce commitments.
3. Round 2, once at least k have committed: `uol frost sign share.json
   tx.psbt` adds a signature share. The last signer checks every share against
   that signer's public key (a bad one is named, `UOL-FROST-001`), adds them up,
   checks the BIP-340 signature against the output key and the fee against its
   bounds, and finalises the PSBT into a raw transaction.

No BIP defines PSBT fields for FROST yet, so the commitments and shares go in
proprietary fields (type `0xFC`, prefix `uolfrost`, subtype 1 for the
commitments, 2 for the share, key data the signer's identifier). Other software
keeps them and ignores them. The signing set is everyone who committed in round
1, and round 1 closes at the first share (`UOL-FROST-005`), because a new signer
would make the shares already given useless.

The secret nonces are protected as MuSig2's are (section 64): sealed under a key
derived from the signing share (inside `uol-signer` since section 87), in `$UOL_STATE_DIR/frost`, bound to the exact
sighash and signer, and erased before any share is computed. All of a signer's
nonces for one PSBT are taken off the disk before any is used, so a refusal on
one input leaves none behind (`UOL-FROST-006`, `UOL-FROST-007`).

The proofs: the four vector files; any k of 3 of 5 signers, for keys and nonces
of both parities, in both ciphersuites; a wrong share named by signer; every
pair of a 2-of-3 key, and all three, spending a two-input PSBT, with the
witness checked as BIP-340 against the output key; refusals for one signer
alone, a second commitment, a commitment after the first share, a nonce used
twice or on another machine, a transaction changed between the rounds, a
damaged share, a share of another key, the wrong chain and the wrong address;
the CLI end to end with two state directories; and on regtest, bitcoind
deriving the same address from the internal key with `tr()`, then accepting
and mining a 2-of-3 spend made by signers 1 and 3.

**What it is not.** The dealer is trusted: for the moment `uol frost deal` runs,
one machine holds the whole key. Section 66 makes a key with no dealer. Each
signature's secret steps (the nonces, their commitments and the signature
share) run in `uol-signer` with `k256`, and `uol-ct` sees no timing leak in
them at 200,000 measurements (`frost-commit` |t| 1.5, `frost-sign-share` |t|
0.8); the Python code is the reference the tests compare. The dealer's
polynomial is still evaluated in Python, once per key. A share file is a secret like a key file: whoever holds k of
them holds the coins. Script paths, refreshing or repairing shares, and
threshold ECDSA for EVM chains are not built. The proprietary PSBT fields are
UOL's own until a BIP defines FROST fields.

## 66. FROST with no dealer: a distributed key generation

**What the specification asks.** Threshold signatures with no trusted party
(requirement 11, and the security model's "no hidden trusted setup").

**What this build does.** `sidecar/uol_frost_dkg.py` replaces the dealer of
section 65 with the Pedersen key generation and proofs of knowledge of the
FROST paper (Komlo and Goldberg, figure 1), as the Zcash Foundation's
`frost-core` builds it, checked against that crate's published vectors
(`tests/vectors/frost/dkg-secp256k1.json`). Each participant runs three steps
on their own machine:

1. `uol frost dkg begin --chain btc-regtest --threshold K --count N --id I --dir
   DIR` makes a random polynomial, keeps it in `DIR/secret.json` (0600), and
   writes a public `round1-I.json`: the commitment, a proof of knowledge of its
   secret (so no one can choose a commitment that cancels someone else's), and a
   key for receiving shares.
2. `uol frost dkg round2 --dir DIR <the others' round-1 files>` checks every
   proof (a bad one is named, `UOL-FROST-009`), writes one `round2-I-to-J.json`
   per other participant with their share of this polynomial, encrypted to
   them, and erases the polynomial, keeping only this participant's own value.
3. `uol frost dkg finish --dir DIR <the round-2 files addressed to I>` checks
   that each file authenticates (`UOL-FROST-010`), decrypts it, checks the share
   against its sender's commitment (a wrong one is named, `UOL-FROST-009`),
   adds them up, writes the same `share-I.json` and `group.json` that `deal`
   writes, and erases `secret.json`.

The group key is the sum of everyone's secret, which no machine ever computes.
Signing then works exactly as in section 65.

**What the participants must do.** A key generation is only as good as the
channel that carries round 1: everyone must get the same round-1 files, from
the right people. `round2` and `finish` print a fingerprint of the whole set,
and the participants compare it by a channel they trust before they use the
key. Two different sets give two fingerprints, and a share made from another
set does not authenticate. The round-2 files are encrypted to their recipient
(ECDH on secp256k1, HKDF-SHA256 over the shared point, the fingerprint and both
identifiers, then HMAC-SHA256 in counter mode, encrypt then MAC), so they can
travel by any channel, but they say who sent them only through that encryption.

The proofs: the published vectors; a 3-of-5 generation in which every machine
builds the same address and fingerprint, no file holds a polynomial or the key,
and any three shares give the group key; the shares spending through a PSBT; a
forged commitment and a wrong share named by participant; a changed ciphertext
refused before it is read; a round-1 set that differs between machines caught
by the fingerprint and the authentication; the steps refused out of order, with
a participant missing, or with a file addressed to someone else; the CLI on
three directories; and on regtest, a key made this way spent by participants 2
and 3 and mined by bitcoind.

**What it is not.** It needs every participant online for all three steps: one
who drops out means starting again. There is no complaint round, so a
participant who sends a wrong share stops the generation rather than being
excluded from it. The commitments and proofs use `uol-signer` for every
multiplication by a secret, but each polynomial is still evaluated in Python,
once per key. Shares cannot be refreshed or repaired yet.

## 67. Signing in parallel: a PSBT combiner (BIP-174)

**What the specification asks.** The air-gapped and multi-party workflow
(requirements 11 and 19), where signers need not wait for each other.

**What this build does.** Until now a MuSig2 or FROST PSBT went from signer to
signer. `uol psbt combine a.psbt b.psbt ... --out PATH` (the sidecar's
`psbt.combine`) is BIP-174's combiner: each signer fills their own copy, and
the copies are merged.

- Every copy must carry the same unsigned transaction (`UOL-PSBT-010`), from 2
  to 64 copies.
- Fields are united. Where two copies give one field two different values, UOL
  refuses (`UOL-PSBT-011`) rather than pick one, as BIP-174 would allow,
  because a combiner that picks could keep a forged signature or drop a real
  one. Two nonces made for one signer on two machines are such a conflict.
- MuSig2 needs no key to finish: when the merged PSBT holds every partial
  signature, the combiner checks each one, aggregates them, checks the
  signature and the fee, and extracts the transaction.
- FROST finishes with the group's public file: `uol frost finalize group.json
  tx.psbt` checks every share against its signer's key (a bad one is named),
  the signature and the fee, and extracts the transaction.

The proofs: MuSig2 copies signed in parallel and combined into a complete
spend; the same copy twice, conflicting nonces and copies of two
transactions; FROST rounds in parallel, combined and finalised, with a
missing share refused and a bad one named; the CLI end to end; a fuzz target
that combines a PSBT with mutated copies of itself; and on regtest, bitcoind's
own `combinepsbt` merging the same copies into the same fields, then the
spend accepted and mined.

**What it is not.** The combiner does not reconcile conflicts. Round 1 still
closes at the first FROST share, so copies of round 2 must all start from the
same combined round 1.

## 68. Waiting for a transaction: `wait_tx`, with a bound

**What the specification asks.** Requirement 24: asynchrony, streaming and
error handling. Section 62 built the errors.

**What this build does.** `wait_tx(node, hash[, confirmations[, seconds]])`
(`attendre_tx`, `انتظر_المعاملة`) waits for a transaction on the user's own
node: it asks again and again, after 1, 2, 4 and 8 seconds and then every 15,
until the transaction has `confirmations` blocks on top of it (its own block
counts; 1 by default), it failed, or `seconds` have passed (60 by default). It
never waits longer than asked, never more than an hour, and a timeout is an
answer, not a refusal: the map says `confirmed`, `state` (`unknown`,
`pending`, `mined` or `failed`), `confirmations`, `block`, `waited`, `polls`
and `timed_out`, and the program decides what to do. A failed transaction (an
EVM receipt with status 0, a Solana error) ends the wait at once.

Each family is asked what it can answer: EVM nodes the receipt and the height,
Bitcoin, Litecoin and Dogecoin nodes `getrawtransaction`, Solana
`getSignatureStatuses`. A hash of the wrong form for its chain is refused
before any node is asked (`UOL-WAIT-001`), and an answer UOL cannot read is
refused (`UOL-WAIT-002`). It is a read: it runs under `--read-only` and in
modes read and sign, and is refused in audit.

The proofs: every family's answers and the waiting loop with a fake clock
(the pauses, the bound, a failure ending the wait, zero seconds as one look);
the three spellings giving one AST; `examples/wait.uol` on the mock node; on
anvil, one and then three confirmations; on regtest, a transaction seen in the
mempool, then at six confirmations at the right height.

**What it is not.** The program waits: there is no `async` or `await` that lets
it do other work meanwhile. Streams of new blocks and events came after, in
section 71.
A Bitcoin node without `-txindex` cannot find a mined transaction that is not
in its wallet, and reports it as `unknown`.

## 69. The private key stays in `uol-signer`: a seed handle

**What the specification asks.** No variable-time operation on a private key,
mnemonic or seed, and secrets wiped after use (requirements 13 and 23;
amendment 0.1 of [`spec-v1.1.md`](spec-v1.1.md)). Section 45 moved every
operation on a secret into `uol-signer`, but the seed was computed in Python
and each private key came back to Python as bytes it cannot wipe, held by the
transaction builders between derivation and signature.

**What this build does.** `uol-signer` keeps the seed. The sidecar normalises
the mnemonic and the passphrase (NFKD, which the Rust standard library lacks)
and sends them once; `uol-signer` runs BIP-39's PBKDF2 itself and answers a
handle, never the seed. An account is then a public key, an address and a
`Key`: that handle plus a derivation path. Every operation on it (the public
key, ECDSA, Ed25519, the Taproot tweak and BIP-340 signature, and both MuSig2
rounds) names the
handle and the path, and `uol-signer` derives the key for that one operation
in a `Zeroizing` buffer. The derivation answer for a handle carries public
keys only.

A `Key` has no hex form, no string form that shows a secret, and refuses to be
serialised (`UOL-KEY-014`). A key from one curve is refused on the other
(`UOL-KEY-015`). When the last `Key` for a seed is dropped, the sidecar tells
`uol-signer` to wipe it before its next request; at most 256 seeds are open at
once. A handle carries a random tag of the signer process that made it, so if
`uol-signer` restarts, an old handle names nothing in the new one, and the
sidecar refuses it before sending (`UOL-KEY-013`). The HMAC that sealed a
MuSig2 nonce covered data that started with `uol/` only; section 86 removes it,
since the nonce is now sealed inside `uol-signer`.

The proofs: the first BIP-39 vector ("abandon ... about", passphrase TREZOR);
every operation from a handle gives the same bytes as from the key itself, in
Rust and against the Python reference; the NFC and NFD spellings of a
passphrase give one seed; a closed seed and a key from a restarted signer are
refused; an error never echoes the mnemonic. The real-node proofs sign through
handles. Without `uol-signer` built, the Python reference still answers, with
the bytes in a `Key`, and says so in each account's `signer` field.

**What it is not.** The mnemonic still passed through the Python process: it
was the program's input, and Python normalised it. Section 76 keeps it in uol. The secret nonce of a MuSig2
signer was still returned to Python between the two rounds; section 86 keeps it
sealed in `uol-signer`. A FROST share was still read from its file by Python;
section 87 has `uol-signer` read it. A key handle for a hardware device (`key_handle`) is a separate thing
and still has no device adapter.

## 70. Key rotation: `rotate`, with a proof both keys signed

**What the specification asks.** "Key rotation: `wallet.rotate(from=old,
to=new)` with proof of ownership" (requirement 26). Section 59 built the Shamir
backup; rotation was not built.

**What this build does.** `rotate(old, new, chain[, options])`
(`changer_clé`, `بدّل_المفتاح`) runs in sign mode, inside `secure`, and signs
two things without sending either:

- a statement, `UOL key rotation v1`, that names the chain, the old address
  and the new one, signed by the old key and by the new key. Each signature is
  the message signature its chain's wallets already check: EIP-191
  `personal_sign` on EVM chains, BIP-137 on Bitcoin, Litecoin and Dogecoin (the
  header byte says P2PKH, P2SH-P2WPKH or P2WPKH), Ed25519 over the text on
  Solana. Each is checked before `rotate` returns;
- a transaction that sweeps the old address to the new one: every output on
  Bitcoin-family chains, with no change; the balance less the most the fee can
  be on EVM chains, at exactly 21,000 gas, to an account with no code; the
  balance less the fee the node prices on Solana, which closes the account.

The program broadcasts the sweep (`broadcast(node, r["tx"])`), and the
compiler knows that `r["tx"]` was signed in the program, as it knows for
`sign`. `verify_rotation(proof)` (`vérifier_rotation`, `تحقق_من_التبديل`)
checks a proof offline, from public data only: it rebuilds the statement from
the proof's chain and addresses, recovers or checks each signer's key, and
compares it with the address. It runs in every mode and under `--read-only`;
a proof that is not one is refused (`UOL-ROTATE-002`), and one whose
signatures do not hold answers `valid: false` with the reason. The sweep is
also open to any transaction: `"amount": "all"` (`"value": "all"` on EVM).

`options` takes `from_path` and `to_path`, so the old and new keys may come
from one phrase, and any field a transaction takes (`fee`, `max_fee`, ...).
Rotating to the same key is refused (`UOL-ROTATE-004`), as is a sweep with
nothing left after its fee (`UOL-ROTATE-001`) and an EVM sweep with data or to
a contract (`UOL-ROTATE-003`).

The proofs: on bitcoind, a sweep of two outputs is mined and leaves the old
address empty; the BIP-137 signature, given the legacy header, is accepted by
bitcoind's `verifymessage`, and `signmessagewithprivkey` makes the same bytes.
On anvil, both keys' signatures are the bytes of anvil's own `eth_sign`, the
sweep is mined, and `examples/rotate.uol` runs end to end. Every family's
proof is made and checked offline, and changed proofs (swapped addresses, a
rewritten statement, swapped signatures, another chain) do not hold.

**What it is not.** On EVM the sweep caps its fee at `max_fee`, and what the
base fee did not use stays on the old address (the answer says the most it can
be, `left_behind_at_most`). Tokens, NFTs and other assets on the old address
are not moved. A Taproot address has no BIP-137 form, so its proof is BIP-340
under the output key over a tagged hash of the statement: UOL's own scheme,
checked by `verify_rotation` and named `uol-bip340-taproot` in the proof, not
a BIP-322 signature. Social recovery with guardians came after, in section 73.

## 71. Streams of new blocks and events, read by a `for` loop

**What the specification asks.** "async / stream natively: watch on N chains in
parallel, backpressure handled", and cooperative cancellation of long RPC
calls with explicit timeouts (requirement 24). Sections 62 and 68 built the
errors and a bounded wait.

**What this build does.** `stream(nodes, kind[, options])` (`flux`, `تدفق`)
is a value that says what to read, from one node or a list of up to 16, and
for how long: new `"blocks"` on EVM, Bitcoin-family and Solana nodes, or new
`"events"` of one contract (EVM logs, decoded with the event signature the
program gives, as `events()` decodes them). A `for` loop reads it:

```
for b in stream([eth, btc], "blocks", {"count": 100, "seconds": 600}) do
  print(b["chain"] + " " + str(b["height"]))
end
```

The loop asks the sidecar what is new only when it has used the items it
holds, and asks for no more than it still wants, so a slow loop reads slowly
and nothing queues behind it: that is the backpressure. Each ask waits at most
30 seconds for something new (pausing 1, 2, 4 and 8 seconds, then every 15),
and the stream ends after `count` items (10 by default, at most 10,000), after
`seconds` (60 by default, at most an hour), or at a `break`, which stops it
with no call left running. Nodes take turns, so one node's backlog never
crowds out another's. `from` starts at a height, one for every node or one per
chain; without it a stream waits for blocks newer than the tip.

Each block says its chain, height, hash, parent, time and number of
transactions, and `reorg: true` when its parent is not the block the stream
gave before at that height, so a program sees a replaced block as it reads.
A node that answers another block than the one asked is refused
(`UOL-STREAM-003`); a stream that is not one, or out of its bounds, is refused
before anything is asked (`UOL-STREAM-002`), and a family with no stream
(`UOL-STREAM-001`). It is a read: it runs under `--read-only`, in read and
sign mode, and is refused in audit. The interpreter keeps the cursors; the
sidecar keeps nothing between two asks.

The proofs: on bitcoind, three mined blocks come with the node's own hashes,
and after `invalidateblock` and two blocks on another branch the next block is
marked `reorg: true`; the same stream in a program, through the interpreter,
prints the node's hashes. On anvil, two transactions to a contract come as two
blocks with their hashes and parents, and as two decoded events. Every family,
skipped Solana slots, the turns between nodes, the bounds on one ask, a node
that lies about a height and the events never given twice are tested against
scripted nodes; `examples/stream.uol` runs on the mock nodes.

**What it is not.** The program still runs one thing at a time: there is no
`async`, and the loop's body blocks the reading, by design. A stream does not
follow a reorg back to the fork point; it marks the first block that does not
fit, and `reorg(node, ...)` measures the depth. Events are EVM logs only, and
a stream of an address's transactions, or of Solana or Bitcoin events, is not
built. Solana blocks carry no transaction count and are read at the confirmed
level, so a replaced Solana block is not marked.

## 72. Air-gapped EVM signing: ERC-4527 requests and signatures, as QR text

**What the specification asks.** "QR-based signing (EVM/Solana)" beside PSBT
as air-gapped primitives (requirements 15 and 19), and a fully offline mode
whose signed artefact a second, online machine can check. Section 46 built the
PSBT workflow for Bitcoin.

**What this build does.** Three steps, normally on two machines, in the format
that air-gapped hardware wallets read (ERC-4527, as Uniform Resources):

- `sign_request(node, from, tx)` (`demande_signature`, `طلب_توقيع`) runs online
  with no key, in read or sign mode and under `--read-only`: it reads the
  nonce, the chain id and the fees from the user's node, simulates the call for
  its gas, and returns an `eth-sign-request` (`ur:eth-sign-request/...`, the
  text of a QR code) with the unsigned EIP-1559 transaction, the chain id, the
  derivation path (`"path"`, BIP-44 account 0 by default, and the master key
  fingerprint if `"xfp"` names it), the sender's address and a fresh request id;
- `sign(key, chain, {"request": ...})` runs offline with no node (under
  `--airgap`): it decodes the request and signs only an EIP-1559 transfer or
  call, with a recipient and no access list, whose chain id agrees with itself
  and is not a mainnet's, for the address the request names (the key at the
  request's path must be that address), under the same fee ceiling as any send
  (`UOL-FEE-004`). It answers an `eth-signature` with the request's id, and the
  signed transaction too;
- `attach_signature(request, signature)` (`joindre_signature`,
  `أرفق_التوقيع`) joins the two on the online machine: it recovers the signer
  from the signature and requires the request's own address and id, refuses a
  high-s signature, and returns the signed transaction, which the compiler lets
  `broadcast` send, as it does a `sign` result.

Underneath, `sidecar/uol_ur.py` writes and reads deterministic CBOR (the subset
UR types use: no floats, no indefinite lengths, sorted map keys, a depth
bound), Bytewords with their CRC-32, and single-part URs.

The proofs: the Bytewords word list, the worked example (CBOR body, CRC-32,
words and minimal form) and the two single-part `ur:seed` examples of
Blockchain Commons' papers, decoded and encoded back byte for byte; every
letter pair of a minimal Bytewords changed is caught by the checksum. The three
steps give the same signed bytes as signing directly (RFC 6979), the signer
asks no node, and a request for another key, a message, typed data, a legacy
transaction, another chain id, mainnet, a contract creation, an access list or
a fee above the ceiling is refused; a signature from another key, for another
request or high-s is refused at attach. On anvil, a transaction requested,
signed with every node call replaced by a failure, and attached is mined from
the right account, and `examples/airgap.evm.uol` runs end to end.

**What it is not.** Single-part URs only: the animated, fountain-coded QR codes
that long requests need are refused (`UOL-UR-002`). Messages (EIP-191), typed
data (EIP-712), legacy and EIP-2930 transactions and Solana's QR format are not
signed this way. No hardware wallet has been tested against these requests;
they follow ERC-4527's CDDL and the layout of Keystone's registry, and ERC-4527
publishes no test vectors. The QR image itself is drawn by whatever shows the
text.

## 73. Social recovery: a phrase shared among groups of guardians

**What the specification asks.** "Social recovery (Shamir + guardians)
native" (requirement 26). Section 59 split a phrase into one group of shares;
SLIP-39's groups were in `uol-signer` but not in the language.

**What this build does.** `guardians(phrase, plan[, passphrase])` (`gardiens`,
`أوصياء`) splits the phrase's BIP-39 entropy into SLIP-39 groups, one for each
named group of guardians in the plan:

```
@secret let plan = guardians(phrase, {"need": 2, "groups": [
  {"name": "me", "threshold": 1, "count": 1},
  {"name": "family", "threshold": 2, "count": 3},
  {"name": "friends", "threshold": 2, "count": 3}]})
```

Here `threshold` members of any 2 groups give the phrase back, through the same
`shamir_combine` as a plain split, whatever order the shares come in; fewer
give nothing about it, and `shamir_combine` refuses them. A plan has 1 to 16
groups with their own names, each of 1 to 16 members; a threshold of 1 with
several members is refused, as SLIP-39 refuses it, since each member would hold
the whole group (`UOL-SHARE-004`). Before the shares are returned, the
smallest recovery the plan allows is read back. It runs in sign mode, inside
`secure`, and its result must be bound `@secret`, like the phrase.

The proofs: for the plan above, every pair of groups, with every choice of
their members, gives the phrase back, and one member of each, two members of
one group alone, or the owner's share with one friend's do not; a passphrase
is part of the backup; every malformed plan is refused; `examples/guardians.uol`
runs end to end. The share format and the group arithmetic are SLIP-39's, held
to its 45 reference vectors since section 59.

**What it is not.** The plan is made once, on one machine: nothing reminds a
guardian, checks that a share is still held, or replaces one group's shares
alone. The group arithmetic is not constant time (section 59). As in
section 59, what comes back is the BIP-39 phrase, which a SLIP-39 wallet would
read as a seed and derive other keys from.

## 74. The tokens an address holds, from the node's own logs

**What the specification asks.** "Token discovery: by local logs, never by a
third-party API" (requirement 5), and token standards read without an explorer
(requirement 17). Until now a program could read a token it already knew
(`call` with an ABI, section 63) but could not ask what an address holds.

**What this build does.** `tokens(node, address[, options])` (`jetons`,
`رموز`) asks the program's own node. On EVM chains it reads `eth_getLogs` for
every ERC-20 and ERC-721 `Transfer` and every ERC-1155 `TransferSingle` and
`TransferBatch` to or from the address, over a window of blocks: the last
10,000 by default, or `from` and `to`, at most 10,000 per call. Each contract
found is then asked, with `eth_call`, for `balanceOf` and, where it answers,
`decimals`, `symbol` and `name`. A row says the contract, the standard (told
apart by the shape of the log, since ERC-20 and ERC-721 share one event), the
balance (by token ID for ERC-1155), how many transfers came in and went out,
the first and last block, and the IDs seen. `contracts` names contracts the
program already knows, which are read even with no transfer in the window and
marked `known`.

A token's name and symbol are what its contract says about itself, and anyone
can deploy a contract that calls itself by a well-known name and sends it to
thousands of addresses. So each row says `unsolicited: true` when the address
only ever received that token and the program did not name it: the shape of an
airdropped scam token, which asks to be "claimed" on a site. The result says
how the tokens were found (`eth_getLogs on this node`) and that names are as
each contract states them.

On Solana it reads `getTokenAccountsByOwner` for the Token and Token-2022
programs and lists each account's mint, amount, decimals and state; an account
of another owner in the answer is refused. Bitcoin-family chains have no token
standard UOL reads (`UOL-TOKEN-001`). A window outside the rules, more than
1,000 transfers or 100 contracts in it, is refused with the advice to narrow it
(`UOL-TOKEN-002`); an answer UOL cannot read, or a log from outside the window
asked, is refused (`UOL-TOKEN-003`). The address is checked before any node is
asked. It is a read: it runs under `--read-only` and in modes read and sign,
and is refused in audit.

The proofs: the three standards found from scripted logs, both directions,
known and unsolicited contracts, every refused window and every malformed
answer; Solana accounts of both programs; the three spellings giving one AST;
`examples/tokens.uol` on the mock node; on anvil, a token contract deployed by
the test, two transfers made with it, and `tokens` finding it from anvil's own
logs with its balance, decimals and symbol, unsolicited for the address that
only received it and not for the one that sent.

**What it is not.** It sees only the window it reads: a token received before
it and never moved since is missed, unless the program names its contract or
reads earlier windows. A contract that emits no standard `Transfer` event, or
lies in its events, is not seen as it is; the balance comes from `balanceOf`,
not from adding up the logs. No price or value is given, since that would need
an outside source.

## 75. Approvals: who may move the tokens, and a check before granting it

**What the specification asks.** Scam detection native to the language,
without an external API (requirement 22). Section 74 lists the tokens an
address holds; most token thefts do not take them directly, but through an
approval the owner signed, which lets the thief move them later with no new
signature.

**What this build does.** `approvals(node, address[, options])`
(`autorisations`, `أذونات`) reads the node's own `eth_getLogs` for every ERC-20
and ERC-721 `Approval` and every `ApprovalForAll` the address emitted over a
window of blocks (the same window as `tokens`: the last 10,000 by default, at
most 10,000 per call). The latest log for each contract, spender and token ID
is then checked against the contract's current state (`allowance`,
`getApproved` with `ownerOf`, `isApprovedForAll`), so an approval since spent,
lowered to zero, or left behind by a token that changed hands is not listed.
Each row gives the contract, the spender, the amount (ERC-20), the token ID
(ERC-721), whether it is unlimited (2^255 or more, or a whole collection),
whether the spender is a contract, a plain account, or an account that
delegated its code (EIP-7702), the token's symbol as its contract states it,
and `revoke`: the transaction that takes the approval back (`approve` to zero,
`approve` of the zero address for one ERC-721 token, `setApprovalForAll` to
false), ready to sign. On Solana a token account's delegate is the same thing,
read from `getTokenAccountsByOwner`.

The other half is on the way out. Before an EVM transaction is signed, its
calldata is read: `approve` or `increaseAllowance` for 2^255 or more, or a
Permit2 `approve` for 2^159 or more, is refused unless the transaction says
`"unlimited_approval": true` (`UOL-APPROVE-001`); `setApprovalForAll(…, true)`
unless it says `"approve_all": true` (`UOL-APPROVE-002`); and any approval to an
address with no code, or with delegated code, unless it says
`"spender_is_account": true` (`UOL-APPROVE-003`), since an approval to a plain
address is the usual shape of a phishing signature. A revocation is never
refused, and the signed transaction says what it grants under `approval`. The
check runs for local signing and for air-gapped requests alike. Bitcoin-family
chains have no approvals (`UOL-APPROVE-006`); a window outside the rules is
refused (`UOL-APPROVE-004`), as is an answer UOL cannot read (`-005`).

The proofs: every kind of approval found from scripted logs, the spent and
moved ones left out, the three kinds of spender, each revocation encoding
exactly and passing the check; every refusal and every permission that lifts
it, one never standing for another; a Solana delegate; the three spellings
giving one AST; `examples/approvals.uol` on the mock node; on anvil, a token
contract that stores allowances, the refusals, two approvals signed with their
permissions and mined, both listed with the right amount and kind of spender,
then one revoked with the transaction its row carries and no longer listed.

**What it is not.** Approvals emitted before the window are not seen unless an
earlier window is read. An approval granted by an off-chain signature
(EIP-2612 `permit`, Permit2 signatures) is not seen by the check, because UOL
does not sign typed data; once it is used on chain it is in the logs. ERC-20
and ERC-721 share the `approve` selector, so the check cannot tell an ERC-721
token ID of 2^255 or more from an unlimited amount, and asks for the
permission. A contract that does not emit the standard events, or lies in
them, is not listed as it is.

## 76. The phrase stays in uol: the signer runs in the same process

**What the specification asks.** Secrets handled in constant time and wiped
after use (requirements 13 and 23), and a sidecar that never holds a key.
Section 69 kept seeds and private keys inside `uol-signer` behind a handle,
but the BIP-39 phrase itself still went from the program, through the Python
sidecar, to the signer: Python read it, normalised it and passed it on.

**What this build does.** `uol-signer` is now also a library that the `uol`
process links. When `uol run` starts the sidecar, it tells it that the signer
is uol itself (`UOL_SIGNER=uol`): the sidecar sends each signer request back on
its own stdout as `{"signer": ...}` and reads the answer on stdin before it
answers the request it is working on. Before a request leaves uol, every
phrase in it (`mnemonic`, a list of them for MuSig2, `old` and `new` for a
rotation) is checked against the BIP-39 word list and checksum, turned into a
seed in uol, and replaced by `{"seed": "s…"}`, the handle of that seed. One seed
is opened per phrase for the whole run, and every seed is wiped when the run
ends. The sidecar derives, signs and builds transactions from the handle
exactly as before; it cannot ask for the seed or the phrase, because no signer
operation returns either. A phrase with a wrong checksum is refused in uol,
with the sidecar's own message, before anything is sent.

New phrases are made in uol too: `mnemonic(n)` asks the signer, which draws the
entropy from the declared source (the operating system's generator for
`entropy hardware`, a hash of the file for `seed_file`, the test-only
derivation for `deterministic`) and encodes it with the word list. The bytes
are those of the sidecar's reference, checked on the same seed; the sidecar is
told only that a phrase of so many words was made, for the audit log.

Shamir backups are made and read in uol as well: `shamir_split`, `guardians`
and `shamir_combine` never reach the sidecar. The signer splits the phrase's
entropy into SLIP-39 shares with randomness from the operating system, reads
the smallest recovery back before handing the shares out, and turns combined
shares back into the phrase, with the rules and messages the sidecar applied
(`UOL-SHARE-001`, `-002`, `-004`).

The proofs: a program derives and signs while a wrapper keeps every line the
sidecar reads, and no two consecutive words of the phrase are in them, while
the handle is, and the address and signature equal the reference path's
(`UOL_SIGNER=python`), which does see the phrase; a phrase made with
`mnemonic(12)` gives the address the reference gives for the same seed, and
never reaches the sidecar; a phrase with a bad checksum is refused before any
request; a split, a guardian plan and a recovery leave no phrase and no
backup request in the sidecar's input, and every rule of the backups is
refused with its code; the BIP-39 vectors for the word list and checksum in
Rust. Every existing test and real-node proof now runs through this path.

**What it is not.** A phrase kept in uol is not compared
with hd-wallet-lab's derivation, which needs the phrase; that cross-check
still runs on the reference path, and the signer's derivation is held to the
BIP-32 and SLIP-0010 vectors. A non-English or non-ASCII phrase is refused on
this path. The program's own memory still holds the phrase as a string until
the run ends; it is not wiped on each use. The Python bindings and the HTTP
sidecar still accept a phrase, as before.

## 77. What a transaction will move, read from a trace before it is signed

**What the specification asks.** Scam detection native to the language,
without an external API (requirement 22), and a simulation before anything is
sent. The simulation so far said only whether a call reverts; a call that
succeeds can still empty the account, through a contract the program did not
read, and section 75's check on approvals reads only the calldata.

**What this build does.** Before an EVM transaction that carries calldata is
signed, the node runs it once more with `debug_traceCall` and the call tracer,
logs included, against the latest state. The token events in every call frame
that did not revert are read locally: each ERC-20, ERC-721 and ERC-1155
transfer, with `yours: "out"` when it leaves the signing account and `"in"`
when it arrives there, each approval the account would grant, and the native
value passed between contracts. The signed transaction carries them under
`effects`, with how many transfers leave the account, so a program can
compare them with what it meant to do before it broadcasts; the online half of
an air-gapped request carries them too.

An approval the account would grant through another contract (a batch
executor, a router) is not in the calldata, but it is in the trace, and it is
held to the same rules as one in the calldata: unlimited, for a whole
collection, or to an address with no code is refused unless the transaction
says so (`UOL-APPROVE-001` to `-003`). A call that reverts in the trace is
refused (`UOL-SIM-003`), and a trace of more than 2,000 calls is refused rather
than half read (`UOL-SIM-004`).

The proofs: transfers of each standard, in and out, native value between
contracts, frames that reverted left out with everything under them, an
approval granted through another contract refused by each rule and allowed by
its permission, another owner's approval and a revocation not counted, a node
without the debug API, and a trace too large; on anvil, a token transfer's
trace read from the node, with the amount and the recipient leaving the
account, then mined.

**What it is not.** Most public endpoints do not offer `debug_traceCall`;
there the transaction is signed as before and `effects` says it was not
simulated, with the node's answer. The trace is of the latest state: what runs
when the transaction is mined may differ. A token that emits no standard
event, or lies in its events, is not seen as it is, and no price is given.
Nothing is refused because tokens leave the account: that is often the point,
and only the program knows what it meant.

## 78. `checkup`: the scam detector's checks of one address, in one call

**What the specification asks.** Local scam heuristics with no external API
(requirement 22), and a `scam_detector` agent that runs them (Phase 4).
Sections 49, 50, 74, 75 and 77 built the checks one by one; a program had to
know which to call and how to read them together.

**What this build does.** `checkup(node, address[, options])` (`bilan`,
`فحص_أمني`) reads, on the program's own node and with no list from anyone:

- the account's own code: an account that delegated its code under EIP-7702
  is a high finding, since whatever that code allows anyone may do with the
  account's funds, which is how many such accounts are emptied;
- the approvals still in force (section 75): one to an address with no code or
  to a delegated account is high, one to a contract that can destroy itself, be
  replaced or delegate its calls is medium, an unlimited one is medium, and a
  bounded approval to a plain contract, which is how exchanges work, is not a
  finding;
- the tokens sent to it unasked (section 74): one that carries the symbol of a
  token the address really holds is high, the shape of a fake token that leads
  to a site asking for a signature, and any other is low.

Each finding has a severity, what was found, why it matters, and for an
approval the transaction that revokes it. The result counts the findings by
severity, says whether the address is clean, and lists what was checked. It
is a read: it runs under `--read-only` and in modes read and sign, and is
refused in audit; a chain other than EVM is refused (`UOL-CHECKUP-001`).

The proofs: each kind of finding from a scripted node, in order of severity,
each revocation granting nothing, a bounded approval to a plain contract left
out, a delegated account found first; the three spellings giving one AST;
`examples/checkup.uol` on the mock node.

**What it is not.** It is the scam detector's checks, run when the program
asks, not an agent that watches on its own. It sees the window of blocks the
approvals and tokens read (section 74). The severities are a judgement, stated
in each finding's `why`; a medium finding is often harmless. No address is
called malicious: the checkup says what could move the funds, and who.

## 79. Air-gapped Solana signing: Keystone's QR format

**What the specification asks.** An air-gapped workflow for every chain family
(requirement 19). Bitcoin has the PSBT (section 34) and EVM chains ERC-4527
(section 72); Solana had nothing, so a key for it had to sign on a machine with
a network.

**What this build does.** `sign_request`, `sign` with `{"request": ...}` and
`attach_signature` now take Solana too, in the format Keystone wallets read
(their `bc-ur-registry-sol`): a `sol-sign-request` (tag 1101) is a map of the
request id (a UUID, tag 37), the message to sign, the derivation path (a
crypto-keypath, tag 304, `m/44'/501'/0'/0'` by default), the payer's 32 bytes,
the origin and the sign type (1, a transaction); a `sol-signature` (tag 1102)
is the request id and the 64 signature bytes. Online and with no key,
`sign_request` reads a recent blockhash from the user's validator, refuses
mainnet by genesis hash, and compiles the transfer as an online signature
would. Offline and with no node, `sign` decodes the message and signs it only
if it is exactly one System Program transfer from this key's address to
another, then returns the `sol-signature` and the signed transaction. Online,
`attach_signature` checks the Ed25519 signature against the payer and the
request id, and returns the transaction for `broadcast`, which simulates it
and sends it as before.

The proofs: a round trip whose message equals the one an online signature
compiles; the layout of a request, key by key, with its tags; another key,
another request's signature and a zeroed signature refused; a message sign
type, another payer, a cut message, another header and another instruction
refused; mainnet, a zero amount and a sweep refused before anything is
signed; on solana-test-validator, a request signed with the network replaced
by a failure, joined, confirmed, and the recipient credited, and
`examples/airgap.sol.uol` and `examples/send.sol.uol` run end to end.

**What it is not.** Only a SOL transfer is signed offline: no token transfer,
program call, versioned message or message signing (`sign type 2`). A
blockhash expires about a minute after it is read, so the round has to be
quick; durable nonces, which would lift that limit, are not used. The format
was implemented from Keystone's published source and has not been tried with a
Keystone device; a sweep (`"amount": "all"`) is signed online only.

## 80. A local language model, declared like a node, never asked when signing

**What the specification asks.** Language, vision, audio and video primitives
"without an external library" (requirement 2). Specification 1.1 says how that
can hold: a hosted model breaks the rule against third parties, so a model is
local and declared like a node, as a later module.

**What this build does.** `model m = local("http://127.0.0.1:11434")`
(`modèle`, `نموذج`) declares a model served on this machine. The compiler
accepts only this machine (127.0.0.0/8, `::1`, `localhost`), with the same
rules on the address as a node's (no credentials, no hosted provider), and
refuses any other address (`UOL-MODEL-001`). `ask(m, prompt[, options])`
(`demander`, `اسأل`) sends the prompt, with an optional `system` text, to the
model's OpenAI-style chat completions endpoint (`POST /v1/chat/completions`),
which Ollama, llama.cpp's server, vLLM and LM Studio serve, and returns the
answer's text, the model that served it, why it stopped and its token counts,
with `untrusted: true`. Options are bounded (`max_tokens` 1 to 4096, default
512; `temperature` 0 to 2, default 0; `timeout` up to 600 seconds; a prompt
of at most 64 KiB) and checked before anything is sent (`UOL-MODEL-003`); a
model that does not answer, or answers something that is not a chat
completion, is refused (`UOL-MODEL-004`). Redirects are refused. The audit log
records each question by the digests of the prompt and the answer, not their
text.

`ask` is refused by the compiler in sign programs, and in audit programs,
which have no network (`UOL-MODE-003`): a model's answer can be read, printed
and compared, but it never reaches a program that signs, so it never decides
what is signed or where money goes. Its first argument must be a declared
model (`UOL-MODEL-002`).

The proofs: the prompt, the system text and the options as the endpoint
receives them, and the answer marked; only this machine asked; every bad
prompt and option refused before anything is sent; answers that are not chat
completions refused; a model that is not there named; the refusals in sign and
audit programs and for a model elsewhere; the three spellings giving one AST;
`examples/model.uol` against the mock model.

**What it is not.** Text in, text out: no image, audio or video, no tool
calls, no streaming, and no model is bundled; the program's author runs one.
The answer is a model's, which may be wrong, and the result says it is
untrusted. A program cannot pass an answer from a read program to a sign
program except through the person running them.

## 81. Freed memory is wiped, and no other process reads the live memory

**What the specification asks.** Secrets wiped from memory after use
(requirement 13), and no secret that outlives its use.

**What this build does.** `Zeroizing` already wiped the buffers that
`uol-signer` names. It could not reach the copies that ordinary code makes on
the way: a phrase held in a program variable is cloned each time it is read,
written into a JSON request, and copied when a `String` grows, and each copy
went back to the allocator with the phrase still in it.

The `uol` command and the `uol-signer` binary now install one allocator for the
whole process, `ZeroOnFree` (`crates/uol-signer/src/memory.rs`): every block is
overwritten with zeros, by writes the compiler may not remove, before it is
freed, and a block that moves when it grows is wiped where it was. So no freed
copy of a phrase, a seed or a key stays readable in the heap.

The live copies are kept from the rest of the machine on Linux. As its first
step each process sets its core-file limit to zero, so a crash writes no core
file, and marks itself not dumpable, so another process of the same user, a
debugger included, can neither attach to it nor read `/proc/<pid>/mem`. This
never fails a run: where the system refuses, the process runs as before.

The proofs: an allocator that inspects each block it gets back finds every one
zeroed, including the old place of a block moved by `realloc`, and the same
check without the wipe finds the secret still there; from outside, the running
`uol` and `uol-signer` show a core-file limit of 0, and their own parent cannot
open their memory while it can open a plain child's (checked as a non-root
user, since root may read any process).

**What it is not.** Wiping happens when a block is freed: a phrase stays in
memory for as long as the program holds it, and the Python sidecar, which no
longer sees a phrase (section 76), is not hardened in this way. Memory is not
locked, so a live block can still be written to swap. Wiping every block costs a
little time on each free. macOS and Windows get the wipe but not the hardening.
(Section 129 now locks the seeds and shares the signer keeps.)

## 82. Animated QR codes: multi-part URs, with the fountain code of BCR-2020-005

**What the specification asks.** An air-gapped workflow (requirement 19): the
machine that holds the key never touches a network, and what crosses the gap
travels as QR codes.

**What this build does.** Until now UOL read and wrote single-part URs only,
and refused a part of an animated QR code (`UOL-UR-002`). A request larger than
one QR code comfortably holds, or one read by a camera that misses frames,
needs the multi-part form that hardware wallets use: `ur:type/seqNum-seqLen/...`.

`sidecar/uol_fountain.py` implements BCR-2020-005's fountain code as
Blockchain Commons' reference (`bc-ur`) does: the message is cut into equal
fragments; the first parts carry one fragment each, and every later part XORs
several, chosen by xoshiro256** seeded with SHA-256 of the part's number and
the message's CRC-32, a degree drawn by the alias method from weights 1/n, and
a shuffle. Each step is checked against the reference's own test vectors
(`tests/vectors/ur/fountain.json`): the generator, the sampler, the shuffle,
the fragment length, 200 degrees, the fragments of 30 parts, and 20 parts as
numbers and as UR text, byte for byte.

`sign_request` now returns `parts` beside `request`: the request as frames of
`max_fragment` bytes (200 by default, 10 to 2000), every fragment once and then
as many mixed frames again, or the single UR alone when it fits in one.
`sign(phrase, chain, {"request": ...})` and `attach_signature` take either one
UR or the list of frames a camera caught, in any order, repeated or with some
missing. The decoder peels what it can and finishes with Gaussian elimination
over GF(2), so it rebuilds the message as soon as the frames determine it.
Frames of two messages are refused (`UOL-UR-007`), too few frames say how many
fragments are known (`UOL-UR-006`), and the rebuilt message must match the
CRC-32 its frames announce. Bounds are checked first: at most 1024 fragments,
64 KiB and 4096 frames.

The proofs: the reference vectors; decoding in any order, from random subsets,
upper case and with repeats; every refusal; the EVM and Solana requests signed
and attached from their frames; and `examples/airgap.evm.uol`, now passing the
frames, mined on anvil.

**What it is not.** UOL produces and reads the text of each frame: drawing the
QR codes and reading them with a camera is the host's. No hardware wallet has
been tested against these frames, only the reference's vectors.

## 83. A message is signed as each chain's wallets sign one, never as a bare digest

**What the specification asks.** Signing that cannot be turned against the
person who signs (the security model), and output that the rest of the
ecosystem can check (requirement 4).

**What this build did.** `sign(phrase, chain, "<hex>")` signed the bytes almost
as they were: on EVM chains and Bitcoin, a 32-byte payload was signed as a
digest and anything else as its SHA-256; on Solana the bytes were signed alone.
A 32-byte digest is what a transaction's signature covers, and a Solana
transaction's signature covers its message bytes. So a program handed a
transaction's hash, or a transaction's message, as "a message to sign" signed
the transaction without anything to show it: the blind signing that wallets
retired `eth_sign` over. And no wallet could check the result, since no chain
signs messages that way.

**What this build does.** A text payload is a message, signed by
`sidecar/uol_message.py` in the chain's own message format, behind a prefix no
transaction starts with:

- EVM chains: EIP-191 `personal_sign`, a 65-byte `r || s || v` signature, with
  the message hash, that `ecrecover` and every EVM wallet check;
- Bitcoin, Litecoin and Dogecoin: BIP-137, base64 with the header byte of the
  address's kind (P2PKH, P2SH-P2WPKH, P2WPKH);
- Solana: the Solana SDK's off-chain message v0 (`"\xffsolana offchain"`,
  version, format, length, text), whose formats and limits it follows.

There is no way left to sign a bare digest. The keys stay in `uol-signer`;
this module builds what is signed. The result says `"blind": false`.

The proofs: the web3.js documentation's EIP-191 example and the Solana SDK's
own serialization tests, byte for byte; every signature checked from public
data and failing on another message or another key; a 32-byte payload and a
Solana transaction's message shown not to yield a signature over themselves;
anvil's `eth_sign` returning the same bytes as UOL; bitcoind's
`verifymessage` accepting UOL's BIP-137 signature and `signmessagewithprivkey`
making the same bytes.

**What it is not.** A Taproot address had no message signature in this
section's build; section 85 adds BIP-322 for it. EIP-712 typed data is not signed at all. A Solana message must be text, as the
off-chain format asks (`UOL-MSG-002`). This changes the bytes `sign` returns for
a text payload: a program that relied on the old raw signatures gets a
different, checkable one.

## 84. EIP-712 typed data: read, held to one chain, and no silent permits

**What the specification asks.** Signing that cannot be turned against the
person who signs, scam detection before a signature (requirement 22), and
contracts used without an explorer (requirement 17).

**What this build does.** `sign(phrase, chain, {"typed_data": ...})` signs
EIP-712 typed data, the format dApps ask wallets to sign for logins, orders
and gasless approvals. `sidecar/uol_typed.py` parses it and hashes it by the
EIP's own rules: every type and field is checked (atomic types, arrays of any
depth, nested structs, no undeclared field, no missing one), the domain's type
is inferred from its fields when left out (as ethers does), and the digest is
keccak256(0x1901 || domainSeparator || hashStruct(message)), the bytes
`eth_signTypedData_v4` signs.

Two refusals come first, because a typed-data signature moves no gas and
leaves nothing on chain, which is why it is how most wallets are drained now:

- the domain must carry the chain id of the network the key signs for; another
  network's, a mainnet's or none is refused (`UOL-TYPED-002`), since the
  signature could be replayed where the program did not mean it;
- a permit (EIP-2612, DAI's, Permit2's single, batch and transfer forms, or any
  message with a spender and an amount) or a marketplace order lets someone
  else move the signer's assets with no transaction of theirs. It is refused
  unless the program says `"approval": true` (`UOL-TYPED-003`), and an
  unlimited amount also needs `"unlimited_approval": true` (`UOL-APPROVE-001`),
  as an `approve` transaction does (section 75).

The result says what was signed: the primary type, the domain, the spender,
the amount and the deadline, with `"approval"` true or false.

The proofs: the EIP's own Mail example, byte for byte (encoded type, domain
separator, message hash, digest, signature); arrays, bytes and signed integers
encoded by hand and compared; every refusal; a program signing through the
sealed signer; and anvil's `eth_signTypedData_v4` returning the same
signature for the Mail example and for a permit.

**What it is not.** The check reads the message's own fields: an approval
hidden in a type UOL does not recognise and without a spender field is not
caught. Permit2's batch forms are refused or allowed as a whole; their amounts
are not summed. No contract is asked whether the spender is an account.

## 85. BIP-322: a Taproot address signs a message too

**What the specification asks.** Signing on every chain UOL supports, with
Taproot among the Bitcoin specifics (requirement 4), and proofs that anyone
can check from public data.

**What this build does.** BIP-137, the format section 83 signs on Bitcoin, has
no form for a Taproot address. BIP-322 replaces it: the message is proven by
signing a transaction that spends a virtual output locked to the address's own
script, in a pair of transactions that can never be valid on chain.
`sidecar/uol_bip322.py` builds that pair (`to_spend`, version 0, whose input
commits to the tagged hash `BIP0322-signed-message` of the message; `to_sign`,
spending it to `OP_RETURN`) and signs its input as the address would:

- a Taproot (BIP-86) account signs the key path, BIP-340 over the BIP-341 hash
  with `SIGHASH_DEFAULT`, with the tweak done in `uol-signer`;
- a P2WPKH account signs ECDSA over the BIP-143 hash, low-s and RFC 6979, so
  the same key and message always give the same bytes.

`sign(phrase, "btc-...", "<hex>", "m/86'/...")` now returns
`"scheme": "bip322-simple"` and the witness, base64 with the BIP's `smp`
prefix, instead of refusing. A P2WPKH account still signs BIP-137, which
`verifymessage` reads, and adds the same proof in BIP-322's form as
`"bip322"`. `verify` checks both. A malformed proof is refused when it is
read (`UOL-MSG-004`) and never verifies.

The proofs: every vector the BIP publishes (`bip-0322/basic-test-vectors.json`,
copied unchanged into `tests/vectors/bip322/`): the message hashes, the txids
of both virtual transactions, the published P2WPKH and P2TR signatures, which
verify, and the error cases, which do not; UOL's P2WPKH signature for the
BIP's key is the BIP's own signature, byte for byte. A Taproot signature
cannot be compared that way, since BIP-340 mixes in fresh randomness, so it is
checked to verify and to fail on another message or another address.

**What it is not.** Only the simple variant, for single-key P2WPKH and Taproot
key-path addresses. BIP-322's full and proof-of-funds variants, script paths,
multisig, P2SH-wrapped and legacy addresses (BIP-137 still covers those) are
not built. Bitcoin Core has no BIP-322 verifier, so no node checks these
signatures; the BIP's vectors are the outside proof. Litecoin's Taproot and
Dogecoin have no BIP-322 here (`UOL-MSG-003`). A key rotation's proof for a
Taproot address keeps its own scheme (section 70).

## 86. A MuSig2 secret nonce never leaves `uol-signer` in the clear

**What the specification asks.** Secrets handled only by the audited signing
code (requirement 13), and MuSig2 between several signers (requirement 11).

**What this build does.** A MuSig2 secret nonce is as dangerous as the private
key: two partial signatures made with one nonce give the key away (BIP-327).
Until now `uol-signer` made it, handed it to Python, and Python sealed it on
disk by asking `uol-signer` for an HMAC under the key. Python held the nonce in
the clear between the two calls, and the HMAC it could ask for was the very one
that opens a sealed nonce.

Now `musig_nonce_gen` answers only the public nonce and the secret nonce
sealed: XORed with HMAC-SHA256 under the private key over
`uol/musig/secnonce` || public nonce || a counter, inside `uol-signer`. Python
keeps that sealed blob (as a `SealedNonce`, or in the state directory between
the rounds of section 64, in the same bytes as before, so a nonce kept by an
earlier build still opens) and hands it back. `musig_sign` opens it there, and
signs only if it opens to the public nonce it was made with, so a changed or
swapped blob is refused before anything is signed. `uol-signer` remembers the
public nonce of every sealed nonce it has signed with and refuses a second
signature with it, so a copy of the sealed file or object does not sign twice
either. The `keyed_mac` operation is gone: no request can open a sealed nonce
outside `uol-signer`.

The proofs (the seal is ChaCha20-Poly1305 since section 90): in Rust, a sealed nonce opens by hand to the nonce BIP-327's
NonceGen makes, is refused without its public nonce, with another one, or
changed by one bit, and signs once; in Python, every NonceGen vector through
`uol-signer` (opened in the test with the key the vector gives), a sealed nonce
that signs once even from a copy, and the whole two-machine PSBT flow of
section 64 unchanged.

**What it is not.** A nonce in the clear (the BIP's own vectors) is still
taken by `musig_sign`, and only sealed nonces are remembered as used. Without
`uol-signer` built, the Python reference still makes and seals nonces itself.
FROST's secret nonces and its signing share were still in Python here; section
87 moves them too.
The memory of used nonces lasts as long as the `uol-signer` process; between
runs, the state directory's erase-before-use is what stops a second use.

## 87. A FROST signing share and its nonces stay in `uol-signer`

**What the specification asks.** Secrets handled only by the audited signing
code (requirement 13), and k-of-n signing (requirement 11).

**What this build does.** To sign, a FROST signer's share file used to be read
by Python, which parsed the signing share, checked it, sent it to `uol-signer`
for each nonce and each signature share, and got the two secret nonces back in
the clear. Now:

- `uol-signer` reads the share file itself (`frost_share_load`, at most 1 MiB),
  keeps the signing share under a handle, and answers the file without it, with
  the share's public key. Python checks that key against the group's
  commitment, as it checked the share before, so a damaged or foreign share is
  still refused (`UOL-FROST-004`). The handle is closed, and the share wiped,
  when the round ends, whether it signed or refused.
- `frost_commit` answers the two commitments and the two secret nonces sealed
  under the share and bound to the commitments, with the construction the nonce
  files between the rounds always used, so nonces kept by an earlier build still
  open. `frost_sign` opens them only if they open to those commitments, and
  signs with each pair once per signer process, so a copy cannot sign twice.

The proofs: in Rust, a share file whose answer carries neither the share nor
its field, a handle that commits exactly as the share in hex does, sealed
nonces only, and a closed handle refused; in Python, every RFC 9591 vector and
the Taproot vectors (the nonces opened in the test with the share it holds), a
2-of-3 signature made from sealed nonces that verifies, a used, copied or
changed pair refused, a share file read with no share in Python and a changed
one refused, and every flow of sections 65 to 67 (dealer, key generation, PSBT
rounds across machines and in parallel) unchanged.

**What it is not.** A share is still made in Python: by the dealer of section
65, and by the key generation of section 66, which writes each share file. A
signer that is not built leaves the Python reference to read and use the share
as before. The memory of used nonces lasts as long as the `uol-signer` process.

## 88. Bitcoin headers from a checkpoint, on the chain with the most work

**What the specification asks.** Light clients that verify rather than trust
(requirement 16): SPV for Bitcoin, from headers the client checks.

**What this build does.** Section 52's `inclusion` checks that each header above
a transaction's block has its own proof of work and names the one before. A
node that controls what it shows could still serve an easier chain of its own,
or one that left the real chain before the block. Now a program can give a
checkpoint, a block it already trusts:

```
let p = inclusion(btc, txid, {"checkpoint": {"height": 870000, "hash": "0000..."}})
```

`sidecar/uol_headers.py` asks each endpoint of the node for its own chain, from
its tip back to the checkpoint (and the headers the rules read below it), and
holds every header above the checkpoint to the rules Bitcoin Core applies to a
header without its block:

- it names the header before it, and hashes to what the node called it;
- its proof of work meets its own target, no easier than the network's limit;
- its `bits` are exactly what `GetNextWorkRequired` gives: unchanged inside a
  2016-block period, retargeted at a period's start with the time span clamped
  to a quarter and four times two weeks, with testnet's 20-minute
  minimum-difficulty rule, testnet4's retarget from the period's first block
  (BIP-94; a testnet node is told apart by its genesis), signet's limit, and
  regtest's no retargeting;
- its time is after the median of the eleven before it, and at most two hours
  ahead of this machine's clock.

The header at the checkpoint's height must be the checkpoint. Among the
endpoints whose chains pass, the one with the most work wins: the rule that
makes SPV safe with one honest node among several. The transaction's block must
be on that chain, above the checkpoint (`UOL-SPV-009`), and its confirmations are
counted on it. The answer lists each endpoint by host and port, never with its
credentials, with its tip and work or the reason it was set aside, and says
whether they all agreed. A bad checkpoint is `UOL-SPV-007`; no endpoint with a
passing chain is `UOL-SPV-008`, with every endpoint's reason.

The proofs: Bitcoin Core's own difficulty tests (`src/test/pow_tests.cpp`:
`get_next_work`, its pow-limit, lower- and upper-limit, rounding, negative-span
and first-block-time cases, and `PermittedDifficultyTransition`), byte for
byte; testnet's minimum-difficulty rule and testnet4's; header chains ground on
regtest's target and served by fake endpoints, where a longer chain off the
checkpoint is set aside, a fork above it with more work wins, and wrong bits, a
time before the median, a time far ahead and a header that is not the one named
are each refused; on bitcoind, a transaction proven from a checkpoint with the
confirmations counted on the node's best chain, a checkpoint that is not on the
chain and one above the block refused, and a `.uol` program doing the same.

**What it is not.** A block's contents are not checked, nor BIP-34/65/66's
version floors, nor signet's block signature, which is in the coinbase. At most
10,000 headers are read from an endpoint, so an old checkpoint asks for a newer
one. Choosing the checkpoint is the program's trust decision; UOL ships none.
The headers are read one call at a time, so a long range is slow.

## 89. Zero knowledge, first step: Groth16 proofs verified locally

**What the specification asks.** Zero-knowledge proofs (requirement 12): a
`ZKProof` type and circuits such as a proof of reserves, so that a program can
check a claim without the data behind it.

**What this build does.** The first part any of that needs: checking a proof.
`zk_verify(vk, proof, public)` (`vérifier_zk`, `تحقق_من_الإثبات_الصفري`) takes
a Groth16 verification key, a proof and the public inputs in the format snarkjs
writes (`verification_key.json`, `proof.json`, `public.json`; inputs as decimal
strings, since they are larger than an Int, or hex) and answers
`{"valid": true|false, ...}`. It runs in every mode, offline, and holds no
secret.

`sidecar/uol_bn254.py` writes BN254 out in full: G1 over Fq, G2 over Fq2 on the
twist, the optimal ate pairing into Fq12 and its final exponentiation, then the
Groth16 equation e(-A, B) e(alpha, beta) e(vk_x, gamma) e(C, delta) = 1 with
vk_x = IC[0] + sum(input_i IC[i+1]). Before any pairing, every point is checked
to be on its curve, G2 points to be in the prime-order subgroup and every input
to be below the group order, the checks of EIP-196, EIP-197 and snarkjs's
verifier contract. The answer carries the precompile's input bytes for the four
pairs, so the same check can be made on chain.

The proofs: the curve's own laws (generators of order N, a bilinear and not
degenerate pairing); go-ethereum's precompile test vectors for addition,
multiplication and pairing, checked while it was written (not copied here); on
anvil, Ethereum's own ecAdd, ecMul and ecPairing precompiles giving the same
answers as UOL for the same inputs, a valid proof and a changed one; proofs
made with a known trapdoor that verify for their inputs only, under their key
only, and not when A and C swap or C comes from another proof; every refusal
(`UOL-ZK-001` shape, `-002` a point off its curve or subgroup, `-003` another
protocol or curve, `-004` inputs); and `zk_verify` from `.uol` programs in
English and French, in read, sign and audit mode, and `examples/zk.uol`, which
runs with no node.

**What it is not.** No circuit DSL, no prover and no witness: a proof comes
from outside (snarkjs, rapidsnark). Only Groth16 on BN254; PLONK, FFLONK,
STARKs and BLS12-381 are not built. The pairing is pure Python, about a second
per check, and not constant time, which does not matter for public data.
The compiled targets do not have `zk_verify`.

*Update, 28 December 2026.* Groth16 on BLS12-381 is verified too, in
Rust, and EIP-4844's KZG point evaluation under a setup the program
declares (`kzg_verify`, `UOL-ZK-005`): section 138.

## 90. Sealed nonces, authenticated: ChaCha20-Poly1305

**What the specification asks.** Secrets handled only by audited code, with
standard constructions (requirement 13), and MuSig2 and FROST between machines
(requirement 11).

**What this build does.** Sections 86 and 87 keep a MuSig2 secret nonce and
FROST's two nonces sealed inside `uol-signer`, but the seal was UOL's own: the
bytes XORed with an HMAC-SHA256 stream, whose integrity came only from checking,
once opened, that the nonce gave back its public nonce. Now the owner having
said yes to the crate (21 December 2026), `uol-signer` seals with RustCrypto's
`chacha20poly1305` (RFC 8439), an authenticated cipher:

- the key is HMAC-SHA256 of the private key (or the signing share) over the
  label (`uol/musig/secnonce`, `uol/frost/nonces`) and `/aead`;
- the 12-byte nonce is fresh from the operating system, and the label with the
  public nonce (or the two commitments) is the associated data;
- a sealed MuSig2 nonce is 125 bytes, FROST's 92: the nonce, the plaintext and a
  16-byte tag. One changed byte, another key or another public nonce fails to open,
  before any arithmetic, and the check of section 86 still follows.

A nonce sealed by an earlier build (97 or 64 bytes, in a state directory between
the rounds) still opens, once, through the old stream. Any other length is
refused.

The proofs: in Rust, a sealed MuSig2 nonce that opens by hand to BIP-327's
NonceGen output and is 125 bytes, refused without its public nonce, with another
one or one bit changed, and signing once; a nonce sealed the earlier way that
still signs once, and a truncated one refused; in Python, the NonceGen vectors'
public nonces through `uol-signer`, FROST's commitments equal to the
reference's, and every MuSig2 and FROST flow (in one process, across machines,
in parallel) unchanged, with the real-node spends of sections 64 to 67.

**What it is not.** The Python reference, used when `uol-signer` is not built,
still seals with the stream of earlier builds, since the standard library has no
AEAD. The memory of used nonces still lasts as long as the signer process.

## 91. Post-quantum backups: a box sealed to a hybrid ML-KEM-768 vault key

**What the specification asks.** Post-quantum cryptography where it protects
something today (requirement 10), and backups of a phrase that outlive the
machine that made them (requirement 14).

**What this build does.** A backup kept for years is the one thing an attacker
can store now and open later, once a quantum computer breaks elliptic curves.
Now the owner having said yes to the crate (21 December 2026), `uol-signer`
seals text to a vault with RustCrypto's `ml-kem` (FIPS 203), in three builtins:

- `pq_key(phrase[, passphrase])` derives the vault from a BIP-39 phrase: an
  ML-KEM-768 key from HMAC-SHA512 of the seed over `uol/pqbox/ml-kem-768`, and a
  secp256k1 key from HMAC-SHA256 of the seed over `uol/pqbox/secp256k1` and a
  counter. It gives the public key (`uol-pqkey1:` then hex, 1217 bytes) and an
  8-byte fingerprint. The key can be shared; only the phrase opens a box.
- `pq_seal(key, text)` encapsulates to the ML-KEM half, makes an ephemeral
  secp256k1 key for the other half, and derives the box key as HMAC-SHA256 of
  both shared secrets over the key's hash, the ML-KEM ciphertext and the
  ephemeral key, as the IETF's X-Wing and the TLS hybrids combine theirs. The
  text (1 to 4096 bytes) is sealed with ChaCha20-Poly1305 under a fresh nonce.
  It needs no secret and runs in any mode that may hold key material.
- `pq_open(phrase, box[, passphrase])` gives the text and the fingerprint back.
  Another vault, one changed byte or a truncated box is refused with
  `UOL-PQ-004`, before any text is returned.

The box holds while either half holds: a quantum computer that breaks
secp256k1 still faces ML-KEM, and a flaw found in ML-KEM still faces
secp256k1. The phrase and the text never reach the Python sidecar: the three
calls are answered in-process by `uol-signer`, as the Shamir calls are. A read
or audit program may not call them (`UOL-MODE-003`), a sign program only inside
`secure { }` (`UOL-SEC-003`), and what `pq_open` returns must be `@secret`.

The proofs: in Rust, NIST's ACVP vectors for ML-KEM-768 (key generation from
seeds, encapsulation, decapsulation including modified ciphertexts, and the
encapsulation-key check), a box that opens with its vault and is refused with
another phrase, another passphrase, a changed byte or a cut one; end to end,
`examples/pqbackup.uol` sealing and opening a sentence, and the mode, secure-block
and wrong-vault refusals.

**What it is not.** No chain accepts ML-KEM, so this protects backups, not
transactions. A vault has no rotation: a new phrase means sealing every box
again, and nothing lists which boxes exist. `ml-kem` 0.3 is checked against
NIST's vectors, not audited, and is not measured by `uol-ct` yet.

## 92. Ethereum's consensus light client: the sync committee's signature, checked

**What the specification asks.** Light clients that check what a node reports
instead of trusting it (requirement 16), on every chain UOL reads.

**What this build does.** Bitcoin's headers are checked from a checkpoint
(section 88), but an EVM block hash was still taken from the node, so an
`account_proof` proved state against a root the node chose. Ethereum's answer is
the consensus light client: 512 validators, the sync committee, sign each beacon
block header, and the committee for the next 27 hours is proven in the state
they sign. Now the owner having said yes to a BLS12-381 crate (21 December
2026), `uol-signer` follows the light client sync protocol of the consensus
specification, function by function (`initialize_light_client_store`,
`validate_light_client_update`, `process_light_client_update`, the forced update
after a period without finality, and `is_better_update`):

- BLS signatures use zkcrypto's `bls12_381` 0.9 and Ethereum's ciphersuite
  (`BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_POP_`): every key is decompressed,
  on the curve, in the subgroup and not the identity, and the aggregate is
  checked with one pairing product;
- headers, sync committees and execution payload headers are hashed as SSZ
  `hash_tree_root`, in the layout of each header's fork (Capella's execution
  payload, Deneb's blob fields), and Merkle branches are checked at Altair's or
  Electra's generalized indices, padded branches included;
- the signing domain is the fork version at the slot before the signature, with
  the chain's genesis validators root. Mainnet's schedule is built in; any other
  is a configuration of known forks. A fork after Fulu is refused.

Objects are read in the beacon node REST API's JSON (`/eth/v1/beacon/light_client/...`).

The proofs: the 73 BLS cases of `ethereum/bls12-381-tests` that apply
(`FastAggregateVerify`, `Verify`, hash to G2, G1 and G2 deserialization); the 39
light client sync cases of the consensus specification's tests (v1.6.0, minimal
preset), from Altair to Fulu, with forks during a run and stores upgraded with
older data, 129 updates in all, each step checked for the finalized and the
optimistic header, their roots and their execution roots; and refusals of
another trusted root, a committee not in the state, a changed state root, a
changed header, one signer fewer, no signer, a signature from the future and an
execution payload that is not the block's. `tools/lc_vectors.py` turns the
specification's SSZ files into the JSON the tests read.

**What it is not.** No program can call it yet: a beacon node in the language,
and `account_proof` checked against the execution state root of a verified
header, come next. It has not run against a mainnet beacon node (the minimal
preset has 32 committee members, mainnet 512). The pairing is not constant
time, which a verifier, holding no secret, does not need. `bls12_381` is
checked against Ethereum's vectors, not audited.

## 93. `light_client` in the language, and `account_proof` anchored on it

**What the specification asks.** Light clients that check what a node reports
(requirement 16), and direct-to-node reads that need no one's word
(requirement 5).

**What this build does.** Section 92's verifier is now a builtin:

- `beacon-mainnet` and `beacon-devnet` are chain keys for a beacon node (its
  REST API, like every UOL endpoint on the operator's own machine or network).
  Mainnet's fork schedule and genesis are built in and cannot be replaced; a
  devnet brings its configuration in the call.
- `light_client(beacon, root[, {"config": ...}])` (`client_léger`,
  `العميل_الخفيف`) asks the node for the bootstrap of `root`, the updates from
  its period on (at most 128 periods) and the latest finality update, and runs
  the sync protocol on them in `uol-signer`. The current slot is the clock's,
  so an update signed later is refused. An update that tells the store nothing
  new is passed over; any other fault refuses the run, with the code of what
  failed (`UOL-LC-001` to `007`). It gives the finalized and the optimistic
  headers (slot, block root, state root and, after Capella, the execution
  block's number, hash and state root), and how many updates were taken.
- `account_proof(node, address, slots, {"beacon": beacon, "checkpoint": root})`
  runs the light client first, reads the proof at its finalized execution block,
  and refuses (`UOL-PROOF-106`) when the node's block at that number is not the
  one the committee signed, by hash and by state root. `verified` then starts
  with `light_client`.

A program that names a non-beacon node, no configuration on a devnet, one on
mainnet, or a root that is not 32 bytes is refused before the node is asked
(`UOL-LC-008`); a node with no bootstrap for the root, `UOL-LC-009`. Read
programs and `--read-only` runs may call it; audit programs, which have no
network, may not.

The proofs: a beacon node in the tests serves the consensus specification's
Electra case `light_client_sync_no_force_update`, and the program ends on the
finalized and optimistic headers the case expects; the same node serving an
update over another header, or with a finalized header moved by one slot, is
refused (`UOL-LC-006`, `UOL-LC-005`), as is a root it has no bootstrap for; and
`account_proof`'s anchor is read at the verified block number and refused when
the node's block differs or is missing.

**What it is not.** The root is the user's to trust: it must come from a source
they trust and be recent (the weak subjectivity period, a few weeks), as for
every light client. Updates come from one beacon node, so a node that withholds
them can stall the client but not mislead it. There is no forced update after a
period without finality, no persistence of the store between runs, and no
`eth_call` or transaction receipt checked against the verified header yet. It
has not run against a mainnet beacon node.

## 94. Post-quantum boxes and sealed nonces, measured for constant time

**What the specification asks.** Every operation on a secret in constant time
(requirement 13), measured and not assumed.

**What this build does.** Sections 90 and 91 added two operations on secrets
that `uol-ct` did not measure. It now has two more targets, run weekly with the
others at 200,000 measurements:

- `ml-kem-768-decapsulate`: the ML-KEM half of opening a post-quantum box. The
  ciphertext is one made for the fixed key, so class 0 decapsulates it and
  class 1, random keys, takes FIPS 203's implicit rejection, which must cost the
  same. Locally, at 200,000 measurements: |t| 3.05 cropped, 1.02 raw, no leak
  seen.
- `chacha20poly1305-seal`: sealing a MuSig2 nonce under a fixed or a random
  key. Locally: |t| 1.92, no leak seen.

How the first target was built is part of the result. Expanding the key from
the vault's seed inside the measured operation gave |t| 50, and one fixed key
against a pool of random keys gave |t| 170 even on valid ciphertexts: the
first is ML-KEM's key expansion, which samples its matrix by rejection from
`rho`, part of the public key, so its time follows public data; the second is
the cache, one key always warm against 256 that are not. With 256 copies of the
fixed key beside 256 random keys, both classes reach memory alike, and the
difference disappears. Key expansion is therefore not a target: its timing
follows a public value, as FIPS 203 allows.

**What it is not.** Measured on one machine, not proven, and blind to leaks
smaller than the timer resolves, as for every `uol-ct` target.

**Correction, the same day.** The weekly job ran `uol-ct --check` into `tee`
without `pipefail`, so its exit code was `tee`'s and a leak could never fail it.
The job now runs under bash with `pipefail`, and can be started on demand with a
number of measurements and a list of targets. Its first run of the ML-KEM
target on GitHub's runner, at 200,000 measurements, gave |t| 24.1 on cropped
times (raw 2.3), where the development machine had given 3.05. The target mixed
two secrets, the key and whether the ciphertext is valid, so it is now two:

- `ml-kem-768-decapsulate-key`: one ciphertext, made for a third key, so every
  key rejects it; the fixed key against random keys;
- `ml-kem-768-decapsulate-rejection`: the fixed key, decapsulating valid
  ciphertexts against the same with one byte changed.

At 1,000,000 measurements on the development machine, two seeds each: the key
|t| 1.98 and 2.25, rejection |t| 6.19 and 4.34, signs changing between runs.
On GitHub's runner, one run: the key |t| 14.8 (raw 4.54), rejection |t| 23.6
(raw 3.73), both above the threshold of 10, a difference of about 13 ns in
14 µs. RustCrypto's `ml-kem` 0.3.8 computes both the real and the rejection key
and picks one with `ct_select` after a `ct_eq`, with its public matrix cached,
so the code shows no branch on a secret; data-dependent frequency changes
(Hertzbleed) or the runner's own behaviour may explain it, and nothing here
proves either. Until the cause is found, ML-KEM decapsulation is not called
constant time, the targets stay in the weekly job, and the job fails while they
do. Exploiting it would take an attacker who can have the vault open many boxes
of their choosing and time each opening.

## 95. An EVM transaction and its receipt, proven from the block's roots

**What the specification asks.** Light clients and direct-to-node reads that
believe the node on nothing (requirements 5 and 16): "did my payment go
through?" answered by proof.

**What this build does.** `inclusion(node, txid)` proved Bitcoin transactions
only (section 52); an EVM transaction's receipt was the node's word, through
`wait_tx`. Now `inclusion(node, txhash)` on an EVM chain asks the node for the
transaction's block with every transaction in it, and for the block's receipts
(`eth_getBlockReceipts`, or each receipt where a node lacks it), and checks:

- the block's fields hash to its hash;
- each transaction, encoded again from its fields by its EIP-2718 type (legacy,
  access list, EIP-1559, blob and EIP-7702), hashes to the hash the node gave,
  and all of them rebuild the block's transactions root in a Merkle Patricia
  trie keyed by index, so the transaction sits at its index in that block;
- every receipt, encoded again, rebuilds the receipts root, so the status
  (`success` or `reverted`), the gas the transaction used and its logs are the
  block's own.

With `{"beacon": node, "checkpoint": root}`, the consensus light client of
section 93 runs first, and each header from its finalized execution block down
to the transaction's is read, its hash recomputed and linked by parent hash (at
most 8,192 blocks); `finalized` is then true and `verified` starts with
`light_client` and `header_chain`. Codes: `UOL-PROOF-107` (a type or field UOL
does not encode), `108` (the transactions), `109` (the receipts), `110` (the
chain to the verified block).

The proofs: the trie is checked against the Ethereum Foundation's trie vectors
(12 cases); an EIP-1559 transaction encodes byte for byte as UOL's own signer
builds it, by a separate path; on a block made in the tests with one
transaction of each type, every transaction and receipt is proven, and a
changed value, a dropped transaction, a reverted status reported as a success,
a changed log, a missing receipt and a changed header field are each refused;
an anchored proof walks to the verified block and is refused on a forged chain
or a block after it. On anvil (`nodes.yml`), a UOL transfer, a legacy
transaction, one with an access list and a contract creation that logs are
each proven, from Python and from a program.

**What it is not.** Blob and EIP-7702 transactions follow their EIPs but have
not been met on a real node; pre-Byzantium receipts (a state root instead of a
status) and other chains' own transaction types (an OP Stack deposit, for
example) are refused. Without an anchor, the block's place in the chain is the
node's word; with one, it is the sync committee's, on Ethereum only. A Solana
transaction is not proven.

## 96. ML-KEM on GitHub's runner: judged against an A/A control

**What the specification asks.** Constant time measured, not assumed
(requirement 13), and a measurement that can tell a leak from noise.

**What this build does.** Section 94's correction left ML-KEM decapsulation
"not called constant time" after one run on GitHub's runner gave |t| 14.8 for
the key and 23.6 for rejection. To tell a leak from the machine, `uol-ct` now has
`ml-kem-768-decapsulate-control`, an A/A test: both classes are random keys
with a ciphertext each rejects, drawn from the same distribution, so any |t|
it shows is the machine's. Six runs on the runner, 1,000,000 measurements each
(cropped |t|, with raw |t| at most 2.7 in every run):

| run | control | key | rejection |
| --- | --- | --- | --- |
| 1 | 32.6 | 27.4 | 29.9 |
| 2 | 13.7 | 14.1 | 11.3 |
| 3 | 9.3 | 10.1 | 9.8 |
| 4, classes alternating in memory | 9.6 | 8.4 | 11.7 |
| 5, same | 3.1 | 10.3 | 1.9 |
| 6, same | 4.1 | 8.0 | 6.5 |

The control, which has nothing to find, reaches the same values as the two
real targets, and the signs change from run to run. The first three runs kept
each class in its own half of memory, which the control shows to cost up to
|t| 32 by itself; the classes now alternate in memory, and the control's
largest value fell to 9.6. The development machine is quieter but not quiet:
two runs of 1,000,000 measurements, classes alternating, gave the control |t|
4.64 and 8.32, the key 4.36 and 2.98, and rejection 2.23 and 1.87.

So the weekly check judges the two ML-KEM targets against the control run just
before them. A leak is a |t| above 10 and above twice the control's, and it
fails the job; a test that checks itself confirms that the textbook leak of the
early-exit compare is still caught beside a control at |t| 32. When the control
itself is above 10, or the target is above 10 but not twice the control, the
run is printed as "inconclusive", never as a pass, and the job log says so. The
control's own line reads "noise floor".

Nothing here shows that ML-KEM decapsulation leaks, and nothing shows that it
does not: the runner is too noisy to tell a leak smaller than |t| 30 or so, and
the development machine one smaller than about 8. So it is not called constant
time; it is called "no leak seen above the noise", with the noise measured.

**What it is not.** A measurement, not a proof. A leak smaller than the
runner's noise for this operation (about |t| 10 at a million measurements)
would not be seen there; the development machine sees smaller ones.

## 97. The light client keeps what it verified, from one run to the next

**What the specification asks.** Light clients that a user can rely on day
after day (requirement 16).

**What this build does.** Section 93's `light_client(beacon, root)` started from
the trusted root on every run. A root must be younger than the weak
subjectivity period (a few weeks), so a program written with one root stopped
being safe to run a few weeks later, and every run fetched and checked every
period since the root again. Now a run saves the store it verified (the
finalized and optimistic headers, the current and next sync committees, and the
participation counts) and the next run with the same chain and root carries on
from it:

- the file is `lightclient/<first 20 bytes of SHA-256(chain:root)>.json` in the
  user's state directory (`UOL_STATE_DIR`, or `$XDG_STATE_HOME/uol`, or
  `~/.local/state/uol`), written whole and renamed into place, readable by the
  user alone (0600, in a 0700 directory);
- a run that finds it asks the beacon node for no bootstrap, only for the
  updates from the saved finalized header's period on, and checks them as
  before; its result says `"resumed": true`;
- a saved state for another chain, of another version, or whose headers fail
  their checks is refused (`UOL-LC-010`), and `{"fresh": true}` starts from the
  root again.

The proofs: a second run of the same program against the test beacon node ends
on the same verified headers, says it resumed, and never asks for the
bootstrap; the file is 0600; `{"fresh": true}` asks for it again; and a state
file replaced by one for another chain is refused.

**What it is not.** The saved state is trusted as this machine's own record:
someone who can write to the user's state directory can replace it, as they
could replace the program. It is not signed or encrypted. A store that fell
behind by more than 128 periods (about 4.5 months) needs another run to catch
up, and nothing removes old state files.

## 98. A Solana transaction: its signatures proven, its slot and outcome reported

**What the specification asks.** That a program can check what happened on a
chain without taking a node's word for it (requirements 4 and 16).

**What this build does.** `inclusion(node, signature)` on a Solana cluster asks
every endpoint of the node for the transaction at `finalized` commitment, as
base64 bytes, and checks here:

- the bytes are a Solana transaction, legacy or version 0, with lengths in
  their shortest encoding and nothing after the message (`UOL-SPV-010`);
- the message carries exactly as many signatures as its header requires, and
  each is a valid Ed25519 signature by the key it names over the message bytes
  (`UOL-SPV-011`);
- the first signature is the one asked for, so the transaction is the one that
  signature identifies (`UOL-SPV-011`);
- every endpoint that knows the transaction gives the same bytes, the same slot
  and the same outcome (`UOL-SPV-013`); an endpoint that knows nothing, or does
  not answer, is listed and does not count as agreeing.

The answer gives what the signatures prove under `verified` (the signers, the
fee payer, the recent blockhash, the accounts, the lookup tables named and the
instructions, with a system transfer's sender, recipient and lamports spelt
out), and what the endpoints say under `node_reported`: that it was included in
a finalized block, at which slot, whether it succeeded, the fee and the block
time. `endpoints` says how many agreed out of how many were asked.

**What a Solana proof cannot establish, and why.** Bitcoin's proof rests on
work: a header with enough work is expensive to forge, and the merkle branch
ties the transaction to it. Ethereum's rests on the sync committee: 512
validators sign a root from which the block, its transactions and its receipts
are rebuilt. Solana has neither for a client like UOL's:

- a block's hash is a proof-of-history hash over the block's entries, which the
  RPC interface does not serve, and no validator signature covers a root of the
  transactions that a client could check;
- votes are transactions too, so "finalized" means a node counted two thirds of
  the stake voting on the slot; checking that would need the stake of every
  validator for the epoch and every vote, which no light protocol provides.

So a node can still say a transaction is finalized when it is not, place it at
another slot, or report a failure as a success. It cannot change what the
transaction says: a changed amount, recipient or signer breaks a signature.
Several independent endpoints narrow the trust to all of them lying the same
way; they do not remove it. A third argument is refused (`UOL-SPV-014`): there
is no light client to anchor a Solana proof to.

**The proofs.** UOL's own transfer builder and a hand-built version-0 message
with two signers and a lookup table are read back as signed; changing any byte
after the first signature, the second signature, or serving another signer's
transaction is refused; endpoints that disagree on the slot or the outcome are
refused, and a silent or unreachable endpoint is listed. On
`solana-test-validator` a transfer is sent, proven once finalized (its payer,
recipient and lamports read from the signed message), and the same proof runs
from `examples/inclusion.sol.uol` through the language.

**What it is not.** Address lookup tables are named but not read, so an account
loaded through one is not resolved; durable-nonce transactions and
transactions older than an endpoint's history are not distinguished from
unknown ones (`UOL-SPV-012`); and Litecoin and Dogecoin, whose headers follow
other rules, are still refused by `inclusion` (`UOL-SPV-006`).

## 99. The first crypto agent: `reorg_guardian`, with an agent's memory

**What the specification asks.** Agents as first-class values with `memory`,
and seven crypto agents, among them `reorg_guardian(chain)`, which alerts on deep
reorganisations; Phase 4's demonstration has it alert on a reorganisation of
three blocks (requirement 9, Phase 4).

**What this build does.**

- **An agent's memory.** Inside an agent's body, `remember(key, value)`
  (`mémoriser`, `احفظ`) and `recall(key)` (`rappeler`, `استرجع`) keep a map that
  outlives the process: one file per agent name in the user's state directory
  (`agents/<first 20 bytes of SHA-256("agent:" + name)>.json`), written whole and
  renamed into place, 0600 in a 0700 directory, at most 64 KiB. `recall` of a key
  never kept is null. Outside an agent both are refused (`UOL-AGENT-010`): a
  program has no name to file a memory under. A `@secret` cannot be remembered
  (`UOL-AGENT-011`), because the memory is a plain file. (*22 December 2026:*
  neither as the key nor as a value made from it, section 106.) A file that is not this
  agent's memory, too large, or not readable is refused rather than overwritten,
  and so is a write that fails or would pass the limit (`UOL-AGENT-012`).
- **A node passed to an agent.** An agent's parameter typed `node` takes a
  declared node at `spawn`, and the node reads accept it as their first
  argument; an untyped parameter still does not (`UOL-NODE-001`).
- **Agents that ship with UOL.** `reorg_guardian(node, depth)`
  (`gardien_reorg`, `حارس_إعادة_التنظيم`) is written in UOL
  (`crates/uol-core/src/stdlib/reorg_guardian.uol`) and added to a program that
  spawns it without declaring an agent of that name, before the semantic pass:
  it is checked, budgeted and sandboxed like the program's own agents, its mode
  is `read`, and a dump of the program shows its body. A program's own agent of
  the same name wins. Its three names give the same AST.
- **What the guardian does.** Each run reads the node's tip (`tip`), compares it
  with the tip it kept for that chain on its last run (`reorg`, which writes a
  reorganisation to the audit log), keeps the new tip, and returns the height,
  whether the chain reorganised, how deep, and `alert`: a reorganisation of
  `depth` blocks or more, or one deeper than the twelve hashes kept. The first
  run on a chain only keeps the tip.

The proofs: on bitcoind regtest, the guardian run from
`examples/reorg_guardian.uol` in separate processes keeps the tip, finds no
reorganisation, then alerts on the three-block reorganisation that
`invalidateblock` makes; against a node the test rewrites between runs, two
replaced blocks are no alert, three are, a twenty-block fork
is, the alert is not repeated, the memory file is 0600, and a memory file
replaced by another agent's is refused and left as it was. The conformance
tests check the three names, the splice, a program's own agent winning, the
refusals and the typed node parameter.

**What it is not.** The guardian sees what changed between two runs, not while
none is running: how soon it alerts is how often it is run, and UOL has no
clock to run it (section 39; cron or a systemd timer does). It reads one
endpoint, the first that answers, so a node that lies about its chain is
believed, as by `reorg`; `health(node)` compares endpoints. Solana is refused,
as by `reorg` (`UOL-REORG-001`). The memory is trusted as this machine's own
record: whoever can write the user's state directory can change it, and two
programs that spawn agents of the same name share one memory. `plan` and `act`
(*27 December 2026:* built, section 127),
and the six other crypto agents (`watch`, `detect_attack`, `propose_patch`,
`audit_curve`, `scam_detector`, `pqc_migrator`), are not built.

## 100. The second crypto agent: `scam_detector`

**What the specification asks.** `agent scam_detector(address_or_bytecode)`
for address poisoning and malicious bytecode (requirement 9), and a Phase 4
demonstration in which it identifies a look-alike address. Sections 49, 50 and
78 built the checks; section 78 said no agent ran them.

**What this build does.** `scam_detector(node, address, known)`
(`détecteur_arnaque`, `كاشف_الاحتيال`) ships with UOL, written in UOL
(`crates/uol-core/src/stdlib/scam_detector.uol`), and is added to a program as
section 99 describes. One run:

- compares the address with the user's own list (`lookalike`): one that
  resembles a known address without being it is a high finding, named first;
- on an EVM chain, reads the address's code (`inspect`; a contract that can
  destroy itself, be replaced or delegate its calls is a medium finding) and
  runs `checkup` (a delegated account, approvals still in force, fake tokens),
  whose high and medium findings it counts and names;
- gives a verdict: `dangerous` with a high finding, `check` with a medium one,
  `clean` with none, and `unknown` when the code or the checkup could not be
  read, so an address that was not checked is never called clean;
- keeps the verdict for the address in its memory, and says on a later run
  whether it changed and from what.

On a chain other than EVM only the look-alike check applies, and the result
says `evm: false`. The proofs: `examples/scam_detector.uol` on the mock node
names the look-alike, the approval to an address with no code and the unlimited
approval, and is `dangerous`; with the address on the known list the look-alike
is gone and the verdict, still `dangerous`, is not reported as changed; a
Bitcoin address is `clean` with `evm: false`; the three names give one AST.

**What it is not.** It reads what the user's node and list say: a scam that
copies no address the user knows and holds no approval or code is not found.
It does not decide what bytecode does beyond the patterns of section 50, and
it is the agent the specification names run when the program runs it, not on
its own.

## 101. The third crypto agent: `pqc_migrator`, and whose public key is public

**What the specification asks.** `agent pqc_migrator(wallet)`, a post-quantum
migration plan (requirements 9 and 10). A quantum computer able to run Shor's
algorithm would derive a private key from its public key; none exists, no one
can say when one will, and a public key put on a chain stays there. So the
plan starts from one question per address: is its public key already public?

**What this build does.**

- **`exposure(node, addresses)`** (`exposition`, `انكشاف`), a read refused in
  `audit`, answers it per address with a status and the reason:
  - `exposed`: a Solana address (it is the public key), a Taproot address (it
    carries the output key), an EVM account with a nonce above zero (each
    transaction it sent carries a signature its key is recovered from) or whose
    code is an EIP-7702 delegation (it signed the authorization);
  - `not_seen`: an EVM account that has sent nothing;
  - `no_key`: an EVM contract;
  - `unknown`: a hashed Bitcoin, Litecoin or Dogecoin address (P2PKH, P2WPKH,
    P2SH, P2WSH), whose key shows once it spends, which a node without an
    address index cannot tell.

  Only EVM addresses are asked of the node (`eth_getTransactionCount`,
  `eth_getCode`); the others are judged from the address. Each address is
  validated for the node's chain first, and a chain whose addresses UOL does not
  read is refused (`UOL-PQ-005`).
- **`pqc_migrator(node, addresses)`** (`migrateur_pqc`, `مهاجر_ما_بعد_الكم`)
  ships with UOL, written in UOL, and is added to a program as section 99
  describes. It runs `exposure`, keeps each address's status in its memory,
  lists the addresses that became exposed since its last run, and writes a plan:
  move what exposed addresses hold to fresh addresses that have never signed;
  treat `unknown` addresses as exposed if they have ever spent; never reuse an
  address after it spends; keep only what is needed on Taproot and Solana
  addresses, which show their key by design; seal backups to a post-quantum key
  (`pq_key`, `pq_seal`) and sign packages and the audit log with ML-DSA
  (`--strict-pqc`). It moves nothing: each step that spends is the user's.

The proofs: the conformance test reads an exposed account, one never seen and a
contract, a Taproot and a P2WPKH address without asking the node, and a Solana
address; `examples/pqc_migrator.uol` on the mock node; and across processes,
an address whose nonce goes from zero to one between runs is reported once as
newly exposed, and nothing that writes is asked of the node.

**What it is not.** A signature given off the chain (a permit, a login message,
a message signed for a website) shows a key too, and is not visible to a node.
A Bitcoin address that has spent is not found without an index. Moving to a
fresh address hides a key only until that address spends again: it lowers the
exposure, it is not post-quantum security, which no chain UOL reaches offers
yet. No plan can say when a quantum computer will matter, and this one does
not try.

## 102. The fourth crypto agent: `watch`, one wake per change

**What the specification asks.** `agent watch(address, chains)`: read-only
monitoring, one wake per change, merging watchlab (requirement 9). The `watch`
read (section 42) gives an address's balance on each node, once.

**What this build does.** `watch(address, nodes)` (`surveiller`, `راقب`) is
also an agent that ships with UOL, written in UOL
(`crates/uol-core/src/stdlib/watch.uol`). After `agent` and `spawn` the parser
reads the keyword as the agent's name; everywhere else it is the read, which
the agent's body calls. Each run reads the balances, compares each with the
one the agent kept for that chain and address on its last run, keeps the new
ones, and returns the balances, `first_run`, the number of changes and each
change in words (`eth-devnet: 1 -> 2.5 ETH`). It holds no key: the address is
public, and the agent's mode is `read`.

The proofs: across processes, a first run keeps the balance, an unchanged
balance is no change, a changed one is one change, named once; nothing that
writes is asked of the node; the French and Arabic spellings give one AST; a
program that only reads with `watch` carries no agent.

**What it is not.** It wakes when it is run, so it sees the change between two
runs, not each change: a balance that moved and came back between them is not
seen, and how soon a change is reported is how often it runs. Tokens are not
watched (`tokens` reads them); watchlab's streaming is the `stream` read
(section 70), which a program can loop over while it runs.

## 103. The fifth crypto agent: `audit_curve`, a continuous audit

**What the specification asks.** `agent audit_curve(curve)`, a continuous audit
through curvecheck (requirement 9). `audit(curve)` (`sidecar/uol_audit.py`, section 1) computes, with no
network, what the curve's parameters say: a prime field and group order, no
embedding degree up to 64, and the cost of a generic discrete-log attack.

**What this build does.** `audit_curve(curves)` (`auditer_courbe`,
`دقق_المنحنى`) ships with UOL, written in UOL, in mode `audit`, so it runs with
no network. Each run audits every curve named, fails a curve whose field or
order is not prime, which has a small embedding degree, or which offers under
120 bits against a generic attack, and keeps a summary of each report. A report
that differs from the one kept is an alert too: a release of UOL that changed a
curve's parameters or what `audit` computes is noticed, not trusted. A curve
`audit` has no parameters for makes the run fail; it is never a pass.

The agent keeps each summary as text. A map that comes back from `recall` has
its keys in alphabetical order, as its JSON file does, so two maps with the
same fields in another order would not compare equal; text compares as written.

The proofs: two runs pass and the second says the reports match; a kept report
changed as a parameter change would leave it is an alert naming the curve, once;
a curve with no parameters fails the run; the three names give one AST.

**What it is not.** `audit` knows three curves (secp256k1, P-256, ed25519) and
checks their parameters, not the code that signs with them: constant time,
fault attacks and seed provenance are not evaluated (its report says so). curvecheck
was not wired in when this section was written; since section 133 `audit` runs
through it, and the agent's checks are unchanged. A changed report is noticed only when the agent
runs after the change.

## 104. The sixth crypto agent: `detect_attack`, on an account's own signatures

**What the specification asks.** `agent detect_attack(target)`: ECDLP
weakness, replay and malleability (requirement 9). The weakness of a curve is
`audit_curve`'s (section 103); this agent looks at what a key's own signatures
give away, which is where real wallets have lost funds.

**What this build does.**

- **`signatures(node, txhashes)`** (`تواقيع`), a read refused in `audit`, reads
  each EVM transaction on the user's node and reports, most serious first:
  - `nonce_reuse` (critical): two signatures by one sender with the same `r`,
    that is the same ECDSA nonce, from which anyone can compute the private
    key. The key is never computed here; the finding says to move the funds;
  - `shared_nonce` (high): the same `r` across two senders, the sign of a
    random number generator that repeats;
  - `replay` (high): a legacy transaction whose `v` is 27 or 28, signed with no
    chain id (before EIP-155), so it can be replayed on any EVM chain where the
    sender's nonce matches;
  - `malleable` (medium): an `s` above half the group order, a second valid
    signature for the same transaction, which EIP-2 refuses on Ethereum;
  - `invalid` (critical): an `r` or `s` outside the curve's range.
  A transaction the node does not know is refused (`UOL-SCAM-010`), and a chain
  other than EVM too (`UOL-SCAM-011`).
- **`detect_attack(node, txs)`** (`détecter_attaque`, `اكشف_الهجوم`) ships with
  UOL, written in UOL. It runs `signatures`, raises an alert on a critical
  finding, and keeps each finding it reported, so a later run reports only what
  is new while the alert stays.

The proofs: each finding from transactions shaped as a node returns them, in
order of severity, with a typed transaction's parity `v` not taken for a
missing chain id; on anvil, three transactions signed by UOL and a legacy one
signed by anvil give no finding; across processes, a reused nonce and a
transaction with no chain id are an alert, reported once.

**What it is not.** It reads the transactions it is given: an EVM node has no
index of an account's transactions, so finding them is the program's part (its
own history, or `history` with an indexer). Bitcoin and Solana signatures are
not read, a nonce that is biased without repeating exactly is not found, and
signatures given off the chain are not seen.

## 105. The seventh crypto agent: `propose_patch`, which proposes and never applies

**What the specification asks.** `agent propose_patch(program)`, self-repair,
"never self-deploy" (requirement 9); in Phase 4's demonstration an agent finds
a weakness, proposes a patch, and the patch is certified.

**What this build does.**

- **`patch(program)`** (`correctif`, `رقعة`), allowed in every mode and under
  `--read-only` because it writes, runs and asks nothing, takes a path to a
  `.uol` file on this machine (at most 1 MiB, `UOL-PATCH-001` when it cannot be
  read) or the source itself. A path is the usual form, because a program held
  in a string literal is itself held to the egress rule, so an endpoint inside
  it would be refused in the program that holds it. `patch` checks the program
  as `uol check` does and repairs, one refusal at a time and checking again
  after each, only the refusals that have one repair keeping the program's
  meaning:
  - no `mode` (`UOL-MODE-001`): `mode read` is added, the mode with the least
    power; a program that then needs more is refused by the next check, and
    that refusal is left for the person (choosing `sign` is theirs);
  - an EVM destination with no EIP-55 checksum (`UOL-ADDR-003`): the literal is
    replaced by the same address with its checksum, which the refusal names;
  - credentials inside an endpoint (`UOL-SEC-001`): they are removed from the
    URL, and the change says to give them through `UOL_RPC_AUTH`, without
    repeating them.

  It returns the patched source, each change in words, the first refusal found,
  whether the result passes the check, and the refusal it could not repair. A
  failed checksum (`UOL-ADDR-004`) is never repaired: one wrong character is
  what a typo or a poisoned address looks like, and only the person knows which
  address they meant.
- **`propose_patch(program)`** (`proposer_correctif`, `اقترح_رقعة`) ships with
  UOL, written in UOL, in mode `audit`. It runs `patch` and returns a verdict
  (`clean`, `patched`, or `needs you`), the proposal, and `applied: false`.

The proofs: a program with all three defects is repaired in turn and the
result passes the check, with the credentials gone from both the source and
the description of the change; without `mode sign`, the repaired program's
need to sign is left for the person; a failed checksum is left as written; a
clean program is unchanged; the agent reads a file and leaves it as it was; a
missing file is refused.

**What it is not.** The "certify" step of the demonstration is the compiler's
own check of the patched program; `uol certify` remains the person's to run,
and covers only the arithmetic fragment (section 20 and `docs/limits.md`). Three
repairs is a short list on purpose: a repair that changes what a program does
(its mode, a recipient, an amount) is never proposed as mechanical. No agent
generates code.

## 106. A secret stays secret through a copy and through a function

**What the specification asks.** No branch and no memory index on a `@secret`
value, checked statically (requirements 13 and 18).

**What was wrong.** Section 12's checks looked for the secret's own name in a
condition or an index. A copy with no annotation (`let y = s`), an assignment
(`y = s`), a value computed from it (`let n = len(s)`), a loop over it, or a user
function given it as an argument all produced a name the checks did not follow,
so a branch on the secret passed `uol check`. The program below passed until
this change:

```
secure {
  @secret let s = mnemonic()
  let y = s
  if y == "x" then
    print(1)
  end
}
```

**What this build does.** A value made from a secret is a secret, whether or
not it is annotated:

- a `let`, an assignment or a `for` variable whose value is made from a secret
  becomes secret; "made from" covers the name itself, operators, indexing,
  fields, list and map literals, `str`, `int`, `len` and `keys`, and the call
  of a user function given a secret (*22 December 2026:* and `range`,
  `address`, `calldata`, `lookalike` and `patch`, which return their argument
  or an encoding of it; `calldata(sig, [phrase])` in a transaction's `data`
  passed the check of section 107 until then);
- a call of a user function that passes a secret checks the function's body
  again with those parameters secret, so a branch or an index on them inside is
  refused at check time, with a hint naming the function; its result is secret;
- every other builtin is a boundary: what `derive` or `sign` returns (an
  address, a public key, a signed transaction) is public, as before;
- (*22 December 2026:*) a call that returns key material (`mnemonic`,
  `key_handle`, `shamir_split`, `shamir_combine`, `guardians`, `pq_open`) is a
  secret wherever it stands, not only when it is bound straight to an
  `@secret` name. Before, `let w = [mnemonic()]`, a later `w = mnemonic()` into
  a plain name, or `len(mnemonic())` in a condition escaped both the
  annotation rule (`UOL-SECRET-003`) and the branch rule; each is now refused.
- (*22 December 2026:*) a user function that reads a secret it was not given,
  a name from an enclosing scope, directly or through another function it
  calls, returns a secret whatever it is called with. Before, `fn g() return k
  end` with an `@secret` `k` outside it let `if g() == ...` and `balance(node,
  g())` through; both are now refused, the branch with a message naming `g`.

The proofs: the program above, an assignment, a computed value used as an
index, a loop variable, a function that branches on its parameter and a
function's result are each refused; the same functions with public arguments,
and an address derived from the phrase, are not; every example still passes.

**What it is not.** The rule is about names and the values built from them in
the program; what happens inside the sidecar or the Rust signer is section 94's
and section 96's. A name that once held a secret stays secret for the rest of
the check, even after a public value is assigned to it, which can refuse a
program that is in fact safe: the fix there is a new name.

## 107. A secret never leaves for a node, a transaction or an agent

**What the specification asks.** Private keys and mnemonics stay local and are
never transmitted (constraints; requirements 18 and 25).

**What was wrong.** The checks of sections 12 and 106 covered branches and
indexes. Nothing stopped a program from handing the phrase to a node:
`raw_rpc(node, "eth_call", [phrase])`, `balance(node, phrase)`, a transaction
whose `data` was the phrase (public on the chain once signed and sent), or
`spawn agent(phrase)`, which passed it to a body that the agent rules no longer
treated as secret. All of these passed `uol check`.

**What this build does.** A value made from a secret (section 106) is refused
at check time:

- as any argument but the node of a builtin that asks a node or a model
  (`balance`, `raw_rpc`, `quorum`, `history`, `tokens`, `approvals`, `checkup`,
  `inspect`, `inclusion`, `account_proof`, `light_client`, `read_contract`,
  `events`, `wait_tx`, `stream`, `psbt`, `sign_request`, `tip`, `reorg`,
  `health`, `exposure`, `signatures`, `broadcast`, `ask`) and as the nodes of
  `watch` (`UOL-SECRET-004`);
- as the transaction given to `sign` (`UOL-SECRET-004`): what is signed is made
  public;
- as an argument of `spawn` (`UOL-AGENT-006`).

What the phrase is for still works: `sign(phrase, chain, tx)`,
`derive(phrase, ...)`, and `watch(phrase, nodes)`, where the phrase stays here
and only the derived addresses are asked. What a boundary builtin returns (an
address, a signed transaction) goes out as before.

The proofs: each of the five routes above is refused; signing and
broadcasting, reading the balance of a derived address, and watching by phrase
are not; every example still passes.

**What it is not.** `print` still shows a secret on the user's own screen: a
wallet that creates a phrase has to show it once to be written down, and the
terminal is this machine. A program that writes the phrase where the user can
see it can be copied from there; that is the user's screen, not the network.

## 108. A diagnostic, a trace or an agent's report never repeats a secret

**What was wrong.** A refusal at run time quotes the value it refused, which is
what makes it useful: `int(phrase)` was refused with the whole recovery phrase
in its message, on standard error and in `uol run --json`, where a CI log or a
monitoring system would keep it. `uol dbg` printed every binding, `@secret`
ones included (`line 4: let s = sport hamster ...`).

**What this build does.** The interpreter keeps the text of every value bound
under `@secret` in the run (each string of eight characters or more, inside a
list or a map too) and replaces it with `[secret]`, the longest first:

- in the message and the hint of the diagnostic a run ends with, so in the
  terminal and in `--json` alike;
- in each line of the trace `uol dbg` prints, so a copy made from the secret
  shows as `[secret]` with whatever was added to it;
- in the message of a failed agent's report.

The proofs: `int(phrase)` fails with `"[secret]" is not an integer`, in both
output forms, and neither the phrase nor its first two words appear; `uol dbg`
shows `let s = [secret]` and `let y = [secret]!`.

**What it is not.** `print` shows a secret, as section 107 says. Only values
bound with `@secret` are kept: a value the program computes from a secret and
that no longer contains its text (its length, say) is not replaced, and is not
the secret either. A secret shorter than eight characters is not replaced,
because it would blank ordinary words in every message.

## 109. A read program never writes through `raw_rpc`

**What was wrong.** `mode read` promises that a program never broadcasts, and
`broadcast` in a read program is refused (`UOL-MODE-003`). But `raw_rpc`, the
escape hatch of section 29, took any method name, so
`raw_rpc(eth, "eth_sendRawTransaction", [tx])` in a read program passed the
check and reached the node. So did a node-held signature (`personal_sign`), a
Bitcoin wallet call (`sendtoaddress`, `walletpassphrase`) and a devnet control
(`anvil_setBalance`). An agent declared `mode read` inside a sign program could
do the same.

**What this build does.** In a read program, and in an agent that runs in mode
read (its own mode, or the program's when it declares none), `raw_rpc` refuses
a method that changes state, spends, signs or handles keys on the node, with
`UOL-MODE-004`:

- at check time when the method is a literal;
- at run time, before the backend is called, when the program computes it
  (`"eth_send" + "RawTransaction"`).

The list is by prefix and case-insensitive: the EVM's `eth_send`, `eth_sign`,
`eth_submit`, `personal_`, `admin_`, `miner_`, `debug_set`, `engine_`,
`wallet_` and the development chains (`evm_`, `anvil_`, `hardhat_`); the Bitcoin
family's sends, submissions, signatures, wallet and key calls, mining and chain
control; and Solana's `sendTransaction` and `requestAirdrop`. A sign program is
unchanged.

The proofs: six write methods across the three families are refused at check
time, a write in a read agent inside a sign program is refused, a computed write
is refused at run time with the backend never called, the same computed write in
a sign program reaches the node, and five read methods pass.

**What it is not.** The list names what writes; a method it does not know is
let through, as before. The allowlist that would close this for good is the
per-node `allow` clause and `--read-only` of section 34, which stay opt-in until
RFC 0001 is accepted.

## 110. The hosted-provider denylist matches host names, not words

**What was wrong.** Every string literal is checked against the denylist of
hosted providers in the phase 0 specification, and the check was a plain
substring match. GetBlock is on that list, so `"getblock"`,
`"getblockchaininfo"`, `"getblockcount"`, `"getblockhash"` and
`"getblockheader"`, Bitcoin Core's own method names, were refused with
`UOL-SEC-001` wherever they were written: a read program could not ask its own
bitcoind for a block through `raw_rpc`.

**What this build does.** A literal names a provider when the provider's word is
in the host of a URL (`wss://go.getblock.io/...`), or is part of a host name
written outside a URL, followed by `.` or `-` (`eth-mainnet.g.alchemy.com`,
`mainnet.helius-rpc.com`). A word that only contains it names no host and passes.

The proofs: the two URLs the earlier test refused are still refused, and so are
a bare host name, the dash form and a `wss://` URL; the five Bitcoin methods
above pass the check in a read program.

**What it is not.** The allowlist of the specification (loopback and private
addresses only) is what keeps a program on its own node, and it is unchanged. A
provider's bare name with no dot or dash after it, `"infura"` alone, is no
longer refused: it is not an endpoint, and an endpoint that uses it is.

## 111. A node is asked directly, never through a proxy from the environment

**What was wrong.** The sidecar's own HTTP client (the one `raw_rpc`'s direct
path, a local model and the beacon client use) was built with urllib's default
handlers, which read `HTTP_PROXY` and `HTTPS_PROXY` from the environment. The
egress rule checks the node's address, but with a proxy set the call went to
the proxy instead, with the node's credentials from `UOL_RPC_AUTH` in its
headers. urllib's `no_proxy` matches host names, not address ranges, so a node
at `10.1.2.3` was sent through the proxy even where `no_proxy` listed
`10.0.0.0/8`.

**What this build does.** That client is built with an empty proxy table, as
rpc-mesh's transport already was: a node, a model or a beacon endpoint is asked
at the address the program names, or not at all.

The proof: with `HTTP_PROXY` pointing at a closed port and `no_proxy` empty, a
call to a node on 127.0.0.1 is answered by the node; before the change the same
call failed at the proxy.

**What it is not.** A machine whose only way out is a proxy cannot reach a
remote node through it, which is the egress rule's intent: UOL talks to the
operator's own nodes.

## 112. A spending budget per chain: `budget "eth-devnet" 3000000000000000`

**What was missing.** Simulation, fee caps and approval checks bound each
transaction, but nothing bounded a run: a loop, a bug or an agent's advice could
sign one valid transfer after another until the key was empty. Specification
v1.1 lists spending limits per program as missing.

**What this build does.** `budget "chain" amount` (French `plafond`, Arabic
`ميزانية`, the keyword agents already use for their steps) declares the most the
run may sign away on that chain, in its smallest unit: wei, satoshis or
lamports, as a number, or as a string of digits for an amount larger than a
64-bit integer. Each signature is charged, before the program sees it, with:

- the value it moves, as the signer reports it (so a sweep's real amount);
  for a PSBT, the outputs not marked as change;
- the most it can pay in fees: the stated fee on Bitcoin, gas times the
  maximum fee per gas on an EVM chain, and Solana's base fee of 5000 lamports
  per signature.

`sign`, in every form (one key, several keys, a PSBT, an offline request) and
`sign_request` are charged. A signature that would pass the budget is refused
with `UOL-SPEND-001`: the signed transaction is not returned, so it cannot be
broadcast, and `try` does not catch the refusal. On a budgeted chain, a
signature whose amount cannot be read (bytes, EIP-712 typed data) is refused
with `UOL-SPEND-003`, because a limit that cannot be checked is not one. The
declaration is checked at check time: top level only, a known chain key with a
network, a whole number, once per chain (`UOL-SPEND-002`, `UOL-SPEND-004`).

The proofs: on anvil, `examples/budget.uol` sends two transfers of 0.001 ETH
under a budget of 0.003 ETH and the third is refused, and the node's nonce shows
exactly two transactions; in the conformance suite, the fee is counted, a second
signature over the budget is refused, a budget on one chain leaves another
alone, a PSBT is charged its non-change outputs and fee, a sign request is
charged when it is made, bytes are refused on a budgeted chain, and the
declaration's rules hold in all three languages.

**What it is not.** It counts the chain's own coin. A token transfer moves no
native value, so it is charged only its fee; token budgets are not built. The
budget lasts one run: it is not a daily limit kept on disk. A key rotation's
sweep goes to the program's own new key and is not charged.

## 113. The language server speaks the document's language

**What was missing.** `uol lsp` published every refusal in English, so a
program written in French or Arabic was answered in a language its author had
not written it in. `--locale` already explained each refusal in French and
Arabic on the command line; the editor did not.

**What this build does.** The server picks a language for each document: the
document's own when it is written in French or Arabic (the same detection the
compiler reports), otherwise the editor's, read from the `locale` the client
sends in `initialize` (`fr-FR`, `ar-MA` and the like), and English otherwise.
A diagnostic keeps its code and its English detail, because the detail is
generated and the code is what a reader searches for, and adds the meaning of
the refusal in that language on the next line, from the same tables as
`--locale`. A hover on a keyword is introduced in that language too.

The proofs, over the real protocol to the real binary: a French document's
refusal carries the French explanation, an Arabic document's an Arabic one, an
English document gets none unless the editor's locale is French, and then its
refusal and its hover are in French.

**What it is not.** Only the explanation and the hover's wording are
translated; the generated detail stays English. Formatting already kept the
document's language (section 23), and still does.

## 114. Go bindings: `uol.Load` and `module.Call`

**What was missing.** The specification asks for bindings in several host
languages; Python and JavaScript existed, Go was listed as not built.

**What this build does.** `bindings/go` is a Go package (module
`github.com/simomistralii/uol/bindings/go`, no dependency) over the same C ABI
the Python package uses (section on bindings, `docs/bindings.md`). It opens
`libuol_abi` at run time, through `UOL_ABI` or the checkout's `target/debug` and
`target/release`, and calls the same interpreter `uol run` uses, so the codes
are the same: `UOL-ARITY-001`, `UOL-NAME-004`, `UOL-BIND-003` at load for a
module that prints, `UOL-BIND-004` for one with a node, `UOL-BIND-005` for a
function that reaches the sidecar, `UOL-BIND-002` after `Close`. A Go value with
no UOL counterpart (bytes, a struct, a map without string keys, a float that is
not finite, a `uint64` too large for an int) is refused with `UOL-BIND-001`
before the call. Calls into one module are serialised and pinned to one OS
thread for the call and the read of its error, because the library keeps its
last error per thread, so one module can be shared between goroutines.

The proofs: the package's tests run the same seven calls through `uol run` and
compare what it prints with what Go returns, check the codes above, refuse each
value with no UOL type, carry maps and lists both ways, and call one module from
eight goroutines at once; CI runs them under the race detector on every push.

**What it is not.** It is a binding to the interpreter, as the Python one is:
a call is interpreted, not compiled. It uses `dlopen`, so it is for Linux and
macOS; only Linux runs in CI.

## 115. An Int that would pass 64 bits is refused on every target, never wrapped

**What was wrong.** `9223372036854775807 + 1` stopped the interpreter with a
Rust panic in a debug build and, in the release build that users run, wrapped to
`-9223372036854775808` without a word. A sum of amounts that wraps past the top
comes back negative or small, which is the wrong answer a wallet language must
never give. The compiled targets diverged from each other too: C's signed
overflow is undefined behaviour, WebAssembly's `i64.add` wraps, and a JavaScript
number rounds any integer past 2^53 - 1. The smallest Int divided by -1 panicked
even in release.

**What this build does.** Integer `+`, `-`, `*`, `/` and unary `-` are checked.
A result that does not fit in a 64-bit Int is refused with `UOL-RUN-015`, which
`try` catches like any other run-time refusal. The remainder is always defined:
the smallest Int modulo -1 is 0, as in mathematics (C leaves it undefined, so
the C target handles it apart). Each target does the same thing its own way:

- **C:** `__uol_add`, `__uol_sub`, `__uol_mul` and `__uol_neg` check against
  `LLONG_MAX` and `LLONG_MIN` before they compute, without compiler builtins, so
  any C11 compiler takes them, and `__uol_div` refuses the smallest Int over -1.
  The program writes `UOL-RUN-015` to stderr and exits 1.
- **WebAssembly:** the module carries three checked helpers, called for `+`,
  `-`, `*` and negation, that trap where the interpreter refuses; `i64.div_s`
  already traps on a zero divisor and on the one quotient that does not fit.
- **JavaScript:** a number holds an Int exactly only up to 2^53 - 1. An Int
  literal past it is refused at build time (`UOL-CODEGEN-034`), and an Int
  result past it, where both sides are known to be Ints, fails with
  `UOL-RUN-015` instead of being rounded. This target's range is therefore
  narrower than the interpreter's, and it says so rather than printing another
  number.

**What else the WebAssembly target got wrong, found by the same tests.**
`let b = 1 < 2` produced a module no engine accepts (an i32 stored in an i64
local); `not x` compiled to the truthiness of `x`, not its negation; `and` and
`or` evaluated both sides, so `b != 0 and 10 / b > 1` trapped where the
interpreter answers false; and a `let` inside an `if` or a loop shadowed the
outer name for the rest of the program. Each is fixed: a Bool is an i32 while it
is computed and 0 or 1 once stored, `not` negates, `and` and `or` short-circuit,
and a block's names end with the block. What this target would print or compute
differently from the interpreter is now refused instead: printing a Bool (it
would print `1`, `UOL-CODEGEN-012`), arithmetic on a Bool (`UOL-RUN-014`, the
interpreter's own code), giving a Bool to a name that holds an Int, and
comparing a Bool with an Int (`UOL-CODEGEN-025`).

**The proofs.** A conformance test refuses each of the five overflows and checks
the edges that fit. A test builds the same five programs for C and WebAssembly,
runs them, and checks that each prints the line before the overflow and then
fails with the interpreter's code (C) or a trap (WebAssembly). Another checks
the JavaScript literal refusal and the failure past 2^53 - 1, and a third runs
the scoping, short-circuit and negation cases on WebAssembly against `uol run`.

**What it is not.** The JavaScript target still does not check arithmetic whose
types the source leaves unknown (an untyped parameter): it cannot tell an
integral float from an Int there. Amounts larger than an Int, such as wei, are
written as strings of digits, as `tx` and `budget` take them, and are not
affected.

## 116. A program too deep is refused with a code, never a crash

**What was wrong.** A recursion without a case that stops it, such as
`fn f(n: int) -> int` that returns `f(n + 1)`, ran until the stack was gone and
the process aborted with "has overflowed its stack": no code, no line, and the
same abort in a host that loaded the module through the bindings. The debug
build aborted below 200 calls, the release one near 2,000, so the same program
answered differently in the two. A source nested a few thousand deep (`(((...)))`,
or a sum of many thousands of terms) aborted the parser the same way, and
checking 5,000 nested negations took eight seconds. In the C target, two
functions that called each other did not compile, because a body could call only
a function defined above it.

**What this build does.**

- **Calls:** a chain of more than 1,000 user function calls is refused with
  `UOL-RUN-016`, naming the function. The C and JavaScript targets keep the same
  count and stop with the same code (`tests/test_conformance_runtime.py` has the
  case), so a compiled program does not run where the interpreter refuses.
- **Nesting in the source:** a construct nested more than 1,000 deep is refused
  when it is parsed, with `UOL-PARSE-013` and its line and column. Parentheses
  add no level; an operator, an index, a field, a unary minus or `not`, and a
  block do. A chain of one operator counts one level per operator, so a sum of
  more than 1,000 terms is refused too (`a + b + ... + z` up to 1,000 is a
  program). Every pass over the tree (the checks, the types, the interpreter and
  the three backends) is bounded by this, and checking stays fast.
- **Nesting while running:** the interpreter counts the expressions and blocks
  it is evaluating inside one another, calls included, and refuses past 20,000
  with `UOL-RUN-016`. This is the one limit the compiled targets do not share:
  it is reached only by a program that nests hundreds of operators inside each
  of hundreds of nested calls, and a native stack holds that.
- **The stack:** `uol` runs everything on a thread whose stack is reserved at
  one gigabyte (`STACK_BYTES`), and the C library runs each load and each call
  on such a thread too, whatever the caller's thread is (a Go or Python thread).
  The memory is reserved, not used: pages are touched only as deep as a program
  goes. If the machine will not reserve it, the work runs on the caller's thread
  and the limits above still hold. So the debug and release builds refuse the
  same programs, with the same codes.
- **C:** each function has a prototype before any body, so functions may call
  each other in any order.

**The proofs.** The debug binary, whose frames are the largest, refuses an
endless recursion, 1,000 calls, 450 sums nested in each of 999 calls, 20,000
negations, a sum of 100,000 terms and 1,001 nested `if`s, each with its code and
exit status 1, and still runs 999 calls and a sum of 999 terms. The Python
bindings refuse an endless recursion with `UOL-RUN-016`, then keep using the
module, and refuse a deep source at load with `UOL-PARSE-013`. The runtime
conformance table runs `UOL-RUN-015` and `UOL-RUN-016` through the interpreter,
the C binary and node. A test compiles two functions that call each other to C.

**What it is not.** The limits are fixed numbers, not settings. A recursion that
needs more than 1,000 calls is written as a `while` loop.

## 117. The WebAssembly target compiles functions

**What was missing.** Requirement 6 asks for several targets. The WebAssembly
one compiled a program's top level only: any `fn` was refused with
`UOL-CODEGEN-011`, so a recursion, a helper or a `gcd` could not reach it.

**What this build does.** A function declared at the top, with each parameter
and its result declared `int` or `bool`, becomes a WebAssembly function whose
parameters and result are i64s (a Bool is 0 or 1 once stored). Every function's
signature is known before any body is compiled, so functions call each other in
any order and themselves. The same checks as the top level apply inside a
function: checked arithmetic that traps where the interpreter refuses with
`UOL-RUN-015`, short-circuit `and` and `or`, block scoping. A call whose argument
is not of its parameter's declared type, and a `return` of the other type, are
refused with `UOL-CODEGEN-025`. The module keeps one global, the number of calls
running: past 1,000 the call traps, where the interpreter refuses with
`UOL-RUN-016`, and `run` sets it back to zero, so a module run again after a trap
starts clean.

What is refused by code, because the module would otherwise answer differently
from `uol run`:

- a parameter or result with no declared type, or of another type than Int or
  Bool (`UOL-CODEGEN-011`): an i64 needs to know what it holds;
- a function that can end without `return` (`UOL-CODEGEN-011`): the interpreter
  gives it `null`, and an i64 has no null; every path must end with `return`,
  an `if` with an `else` counting when both branches do;
- a function that reads a name of the program's top level (`UOL-CODEGEN-013`):
  the interpreter lets it, a WebAssembly function sees only its parameters and
  its own `let`s;
- a function declared twice (`UOL-CODEGEN-024`; `uol check` now refuses it
  first, with `UOL-NAME-006`, section 119), or inside a block
  (`UOL-CODEGEN-011`).

**The proofs.** `examples/numeric.uol` now has a recursion, two functions that
call each other and a loop inside a function, and the existing test runs it under
node and diffs its output against `uol run`. A test checks that 999 calls run and
1,000 trap where the interpreter refuses, and that each construct above is
refused with its code.

**What it is not.** Strings, floats, lists and maps are still refused
(`UOL-CODEGEN-012`): they need a linear-memory model. The interpreter does not
check a parameter's declared type when it is called (`f(true)` runs with
`n: int`); this target refuses that call when it is built.

## 118. A declared type is checked, not decoration

**What was wrong.** The specification says that implemented types are enforced,
and they were not. `let x: int = "a"` ran and printed `a`. `fn f(n: str) -> int`
took an Int and returned it as an Int. A function declared `-> int` that ended
without `return` gave `null`. A parameter's type was not even checked for being a
type: `fn f(n: foo) -> bar` was accepted. The C target refused most of these
when it was built, the JavaScript target ran them, and the interpreter, which is
the definition, ran them too.

**What this build does.**

- `uol check` refuses an unknown type on a parameter or a result, as on a `let`
  (`UOL-TYPE-001`, `UOL-TYPE-002`).
- The value types `Int`, `Float`, `Str`, `Bool`, `List`, `Map` and `Node` are
  checked when a value is bound: a `let`, every later assignment to that name,
  each argument of a call (from a program or from the bindings) and the result
  of a function, including one with a declared result that ends without
  `return`. A mismatch is `UOL-TYPE-003`, naming the binding, its type and what it
  was given: `x is declared int and is given a Str`. An Int given to a `Float`
  widens to a Float, as `1 + 0.5` does. A new `let` without a type shadows a
  typed one, as any `let` does.
- The nominal types (`Address`, `Signature`, `Transaction`, ...) are not checked
  as values: what they name is checked by the builtins that take them (an
  address is validated by every builtin that reads, signs or sends to one).
- **JavaScript** checks the same bindings at run time with the same code. It
  cannot tell `2.0` from `2`, so a Float given to an Int is refused when the
  program is built, with `UOL-TYPE-003`.
- **C** already refused a mismatch when it was built (`UOL-CODEGEN-025`,
  `-026`); it now widens an Int given to a Float, refuses a `return` of the wrong
  type instead of writing C that the compiler rejects, stops with `UOL-TYPE-003`
  where a function with a declared result ends without `return` (it returned 0),
  and marks each parameter as used, so that a function which ignores one still
  compiles under `-Werror`.
- **WebAssembly** already refused each of these by code (section 117).

**The proofs.** A conformance test refuses the seven mismatches above with their
messages, checks the widening, the shadowing and a nominal type, and refuses a
misspelt parameter and result type. The runtime conformance table runs a function
that ends without `return` through the interpreter, the C binary and node. A test
runs the widening through all three and compares the output.

**What it is not.** A function with no declared result still gives `null` when it
ends without `return`, and the C target, which needs a type, returns 0 there; a
program that relies on either should declare the result.

## 119. A function sees its own names and the program's, never its caller's

**What was wrong.** A function's body was run on top of its caller's scopes, so
a name meant whatever the nearest running caller had bound. With a program-level
`let fee = 1` and `fn f() -> int` returning `fee`, `f()` gave 1 when called from
the top level and 500 when called from `fn g(fee: int)` with `g(500)`. A fee, a
limit or an address read inside a function could silently become the caller's.
The JavaScript and C targets, which scope names lexically, gave 1 both times, so
the interpreter, the definition, disagreed with them. A second `fn` with the same
name also replaced the first without a word, so a call ran code its reader had
not looked at.

**What this build does.** A call sets the caller's scopes aside: the body sees
the program's top level, its parameters and its own `let`s. An assignment to a
top-level name from inside a function still changes it, and the caller's names
are back, unchanged, when the call returns or is refused. `uol check` refuses a
function declared twice with `UOL-NAME-006`, at the second definition.

**The proofs.** A conformance test reads a top-level `fee` from a function called
by one whose parameter is also `fee`, changes a top-level total from inside a
function called by one with a parameter of the same name, and checks that the
caller's names are intact after a refusal caught by `try`. Another refuses the
second definition at its line.

## 120. A range too long to hold is refused before it is built

**What was wrong.** `range(a, b)` builds a list in memory. `range(0,
9223372036854775807)` asked the allocator for more than any machine has and the
process stopped with a panic, and a range of a few hundred million items could
take the machine's memory before anything failed.

**What this build does.** A range of more than 1,000,000 items (`MAX_RANGE`) is
refused with `UOL-RUN-017` before any item is made, in the interpreter and in the
JavaScript target, naming the range and its size. A loop that needs to count
further does it with `while`. The C and WebAssembly targets have no `range`.

**The proofs.** A conformance test refuses the largest range and one item past
the limit, and builds a range at the limit and an empty one. The runtime
conformance table runs a loop over a range past the limit through the
interpreter, the C target and node.

## 121. In C, `type()` evaluates its argument

**What was wrong.** The C target compiled `type(x)` to the name of `x`'s static
type and dropped `x` itself. `type(1 / 0)` printed `Int` where the interpreter
refuses the division (`UOL-RUN-013`), and `type(-1)` produced C that failed to
compile, because the checked negation it called for was emitted but never used.
The differential sweep found it at 400 generated programs (seed 12345).

**What this build does.** `type(x)` compiles to `((void)(x), "Int")`: the argument
is evaluated, with every check it carries, and then the type's name is the
value. Both shrunk programs are kept in `fuzz/cases/` as regression cases, and
sweeps of 400 (seed 12345) and 500 (seed 777) generated programs show no
divergence.

## 122. `uol dbg` is a debugger: breakpoints, stepping, the names in sight

**What was missing.** Phase 5 asks for a debugger. `uol dbg` printed a trace
of every binding after the run: no breakpoint, no pause, no way to look at a
value where it mattered.

**What this build does.** `uol dbg file.uol --break N` (repeat `--break` for
more lines) runs the program and stops before line N. At a stop it reads one
command per line from standard input: `continue`, `step` (into a call too),
`next` (over a call), `print NAME`, `locals` (every name in sight, innermost
first), `where` (the line and the functions running), `break N`, `delete N`,
`quit` (the run ends there, and nothing after that line runs) and `help`. Each
command has a one-letter form. What the program printed since the last stop is
shown with the stop. When the input ends, the program runs to its end, so a
script piped into it never waits. Without `--break`, `uol dbg` prints the trace
as before.

A debugger is a way for values to leave the process, so it sees them through
the same scrubbing as a trace: every secret the program bound, and any value
containing one, shows as `[secret]`, in `print`, in `locals` and in the program
output it relays. A `KeyHandle` shows as its type. The interpreter asks the
debugger before each statement through a small hook (`DebugHook`), so the
language itself carries no debugging code path that a program could reach.

**The proofs.** A test drives a loop that calls a function: it stops at a
breakpoint twice, steps over the call with `next`, steps into it with `step`,
reads a parameter and a local, moves a breakpoint, prints the total and quits
before the final `print`; another runs the same program with empty input to
its end. A test sets breakpoints inside a `secure` block and checks that the
phrase, its copy and the program's output of it all show `[secret]` and that no
two words of the phrase appear anywhere.

**What it is not.** It reads commands from standard input; it does not speak
the Debug Adapter Protocol, so an editor cannot drive it yet. It has no
watchpoints and no conditional breakpoints, and it does not stop inside a
compiled target.

## 123. `try` in the JavaScript target

**What was missing.** `try ... catch` worked in the interpreter only. Every
compiled target refused a program with it (`UOL-CODEGEN-033`), so a program
that handled one refusal and went on could not reach JavaScript at all.

**What this build does.** The JavaScript target compiles `try` to a JavaScript
`try`/`catch`. The catch variable is the interpreter's map: `code`, `message`
and `line`, in that order, so printing it prints the same thing. It is caught
on the same terms: a refusal of an uncatchable group (a secret, a mode, a loop
check, a capability and the rest of the interpreter's list, which the target
reads from the same constant) goes through, and so does any error that is not a
refusal. To give the interpreter's line, a program with a `try` records the line
of each statement it runs and of each `while` condition it checks; a refusal
keeps the line where it was raised, inside a call too, and a refusal after a
call returns has the caller's line. A program without `try` records nothing and
runs as before.

**The proofs.** A test compiles six programs and diffs their output under node
against `uol run`: a division by zero caught where it happens, one inside a
call and one after it, one in a `while` condition, the whole map printed, a
typed function that ends without `return`, and two nested `try`s. Another checks
that a loop invariant that breaks is not caught in either, and that C and
WebAssembly still refuse `try` with `UOL-CODEGEN-033`.

**What it is not.** The message is the target's own words. They are the
interpreter's for the refusals both raise the same way, but not for an Int past
2^53 - 1, which this target refuses with its own explanation (section 115).
C and WebAssembly do not catch yet.

## 124. A Rust target

**What was missing.** Requirement 6 lists Rust among the targets, and `uol
build --target rust` answered `UOL-CODEGEN-000`, an unknown target.

**What this build does.** `uol build prog.uol --target rust --out prog.rs`
writes one Rust source file that needs the standard library and nothing else;
`rustc --edition 2021 -O prog.rs` builds it without a warning. Unlike the C
target, which types every expression before it runs, it carries the
interpreter's dynamic values: the file starts with a prelude that defines a
value (`Null`, `Int`, `Float`, `Bool`, `Str`, `List`, `Map`) and every operation
on it as `interp.rs` defines it. Because the interpreter is itself Rust, the
hard parts match by construction rather than by imitation: `f64`'s own
formatting prints a float, `checked_add` and its siblings refuse an Int past 64
bits (`UOL-RUN-015`, section 115), `str::parse` is `int()`, and an Int and a
Float stay two types at run time, so `7 / 2` is `3` and `7.0 / 2` is `3.5`
without the JavaScript target's static guess (`UOL-CODEGEN-027` has no
counterpart here).

What it compiles: every statement and expression of the fragment with no chain,
no key and no network. That is `let` and assignment, with declared types checked
as the interpreter checks them (`UOL-TYPE-003`, section 118); `if`, `while` with
its invariant and variant checks (`UOL-LOOP-001` to `-003`), `for` over a list,
a map's keys and a string's characters, `break`, `continue` and `return`
anywhere the interpreter accepts them; functions, nested or not, recursive or
not, which see their own names and the program's top-level names and never
their caller's (section 119), and which are callable once their `fn` statement
has run (`UOL-NAME-004` before); lists, maps (in their order, duplicate keys
kept), indexing, fields, every operator, `assert`, `print`, and the builtins
the JavaScript target compiles: `len`, `str`, `int`, `keys`, `type`, `range`
(`UOL-RUN-017` past 1,000,000 items, section 120). `try ... catch` compiles as
it does in JavaScript (section 123): the caught map is the interpreter's code,
message and line, and the groups in the interpreter's `UNCATCHABLE` list go
through. A chain of more than 1,000 calls is refused with `UOL-RUN-016`, and
the program runs on a thread with the 1 GiB stack `uol run` uses, so a
recursion 1,000 deep does not exhaust the native stack.

A refusal at run time is printed the way `uol run` prints it: the same line,
code, message and hint on stderr, with the text of an `@secret` value replaced
by `[secret]`, and exit status 1, after everything the program printed before
it. The tests compare stderr byte for byte, not only the code.

What it refuses at build time, with the codes the JavaScript target uses: a
node or a model (`UOL-CODEGEN-001`), a builtin that needs the sidecar, a node
or a key (`UOL-CODEGEN-002`), an agent or `spawn` (`UOL-CODEGEN-003`), a secure
zone or entropy (`UOL-CODEGEN-004`), `mode sign` (`UOL-CODEGEN-005`) and a
`budget` declaration (`UOL-CODEGEN-006`). One code is new,
`UOL-CODEGEN-035`: the interpreter also stops a program that has more than
20,000 expressions and blocks evaluated inside one another across calls
(section 116). The Rust file counts calls but not that nesting, so the build
computes the deepest nesting the program could reach (the top level's depth,
plus 1,000 times the deepest function body when a function can call itself,
or the heaviest chain of calls when none can) and refuses the program when it
could pass the limit. A recursive function would need a body nested about 20
levels deep for that; such a program is refused rather than allowed to run
where `uol run` would have stopped it.

**The proofs.** The differential sweep (`fuzz/run.py`) runs every generated
program through the Rust target beside C and JavaScript, and a warning from
`rustc` counts as a divergence; 300 cases with seed 12345 and 300 with seed 777
found none. The end-to-end tests build `examples/c.uol`, `pure.uol` and
`numeric.uol` with `rustc` and diff their output with `uol run`, and compare
output, exit status and stderr for arithmetic, loops, functions, strings and
collections, each overflow, a recursion 999 and 1,000 deep, and `try` catching
by code and line. `tests/test_conformance_runtime.py` runs the smallest
program for each runtime refusal through it and compares stderr with `uol
run`'s byte for byte, and compiles every example it can and diffs the output.
The conformance tests check the build-time refusals by code.

**What it is not.** A way to run a wallet: everything that touches a node, a
key or the sidecar is refused, as in every compiled target. `--exports` stays
JavaScript's (`UOL-BIND-006`). A long chain of one operator (`a + b + ...`)
is emitted as a sequence of steps rather than nested calls, because `rustc`
takes minutes over a thousand nested calls; it is evaluated in the same order.

*Update:* the same prelude now runs on the JVM, as `--target java` (section
139), which refuses what this target refuses by the same codes.

## 125. Test networks derive with SLIP-44's coin type `1'`

Before, `derive` on Bitcoin, Litecoin and Dogecoin testnet and regtest used the
mainnet coin type (`m/84'/0'/0'/0/0` on Bitcoin), so one seed had the same keys
on every network. That was a choice, and the specification left it open. Simo
chose the standard on 27 December 2026: SLIP-44 registers coin type `1'` for
every test network, and Bitcoin Core's wallet uses it on testnet and regtest.

Now the default path on those six networks is `m/84'/1'/0'/0/0`
(`m/44'/1'/0'/0/0` on Dogecoin, which has no segwit). A key used on a test
network is then never the key of a mainnet address, so a test that leaks a key
leaks nothing that holds real money. The `abandon ... about` phrase gives
`tb1q6rz28mcfaxtmd6v789l9rrlrusdprr9pqcpvkl`, the vector other wallets publish
for that path, and `bcrt1q6rz28mcfaxtmd6v789l9rrlrusdprr9pz3cppk` on regtest.

**What changes for an existing user.** Every address derived with no path on
those networks changes. Funds at an old address are not lost: `derive(phrase,
"btc-testnet", "m/84'/0'/0'/0/0")` still gives the old key, and `sign` takes
the same path. A path given in the program is used as written on every network;
only the default moved.

**What does not change.** Mainnet paths, and the EVM and Solana test networks,
which keep coin types 60' and 501' because MetaMask, Phantom and the other
wallets of those families do, so an address on Sepolia or Solana devnet stays
the address the same phrase has in those wallets. A Taproot or MuSig path is
always given by the program and is not touched.

Tests: `tests/test_crypto.py` checks the default path and the published
testnet vector on each network, the e2e demo prints the new regtest address,
and `examples/psbt.uol` now spends from it.

## 126. `uol explorer`: the explorer of a program is explorerlab, pointed at its nodes

The specification asks for an explorer generated from `.uol`. explorerlab is
already a block explorer that reads only from the nodes its configuration
names, on the same eleven chains, and holds no key. Simo chose on 27 December
2026 to link UOL to explorerlab first, read-only, and to leave walletlab alone.

`uol explorer prog.uol [--out PATH]` writes an explorerlab configuration from
the program's `node` declarations, and nothing else: each node becomes the
explorerlab network of its family (`btc` is `bitcoin`, `sol` is `solana`), its
URLs then its `fallback` become that network's endpoints, in order, and the
`networks` list holds exactly those networks. `explorerlab serve --config PATH`
then shows the chains the program reads, from the nodes it trusts.

The file names the program it came from (`generated_by`: the file name and the
SHA-256 of its source) and, for each network, the UOL node and chain it came
from. It holds no key, no phrase and no credential: explorerlab reads its node
credentials from its own environment, as `uol run` reads `UOL_RPC_AUTH`, and
the tests check that no example's configuration has a word of one.

Refusals, in a new group explained in French and Arabic:

- `UOL-EXPL-001`: the program declares no node.
- `UOL-EXPL-002`: a node is on a chain explorerlab does not read (none of
  UOL's eleven families is, today; the check is there for the next one).
- `UOL-EXPL-003`: two nodes are on one explorerlab network, such as Sepolia and
  a devnet; explorerlab shows one node set per network, so the second is
  refused by line rather than dropped.

What it is not: the network a node declares is not passed on, because
explorerlab asks the node itself what it is, and a mismatch between the two is
for `uol doctor`; and explorerlab's pages are its own, not pages UOL generates.
The wallet UI half of Phase 2 is still missing.


## 127. `plan` and `act`: an agent proposes, the program decides, then it acts

**What the specification asks.** Agents are values with a lifecycle, `plan`,
`act` and `memory` (section 8 of `phase0-spec.md`), and specification 1.1
limits them to `read` and `audit`: a signature an agent proposes needs a human
confirmation outside the agent. Memory was built (section 99); `plan` and
`act` were design.

**The syntax, and why.** Two builtins, not keywords:

```
let p = plan(spawn triage(2))      // planifier(lance ...), خطط(أطلق ...)
if p["status"] == "proposed" and len(p["steps"]) <= 3 then
  let r = act(p)                   // agir(p), نفّذ(p) / نفذ(p)
end
```

`plan` is a word programs already use as a variable (`pqc_migrator`,
`examples/guardians.uol`), and a keyword would have taken it from them; a
builtin is a name only where it is called. `plan`'s one argument must be a
`spawn` (`UOL-AGENT-014`), so the agent, its arity and the secrets it may not
be passed are checked exactly as for a spawn, and the three languages give one
AST (`Call(PLAN, [Spawn ...])`, `Call(ACT, [...])`). No new AST node, no
section inside the agent's body: an agent proposes by returning its steps, the
way it already returns a value.

**What `plan` does.** It runs the agent's body once in the usual sandbox (fresh
scope, the agent's budget, its mode, no nesting, its prints captured), with one
more limit: a proposing agent may read its memory and may not write it
(`remember` is `UOL-AGENT-020`). An agent in mode `sign` does not plan
(`UOL-AGENT-021`). What the body returns must be a list of steps, each a map
with a text `action` and a list `args` and nothing else; anything else fails
the proposal as a value, like any failing agent (`UOL-AGENT-018`). The result
is a map: `plan` (its number in this run), `agent`, `mode`, `budget`,
`status` (`proposed`, `failed`, or `skipped` when the run's `--agent-steps` is
spent), `steps`, `digest`, `proposal_steps`, `output` and `error`. The digest
is the SHA-256 of the plan's number, agent, mode, budget and steps written
unambiguously (lengths before every string, sizes before every list and map,
a map's order and any repeated key kept). The interpreter keeps its own copy of
every proposed plan, out of the program's reach.

**The decision** is the program's own code: it reads the plan and calls `act`
or does not. Neither `plan` nor `act` runs in an agent's body
(`UOL-AGENT-013`, at check time; and at run time in a function an act step
calls).

**What `act` enforces**, every refusal by code, each written to the run record:

| rule | refusal |
| --- | --- |
| the value is a plan this run proposed, not yet acted (a plan is acted once) | `UOL-AGENT-015` |
| the plan was not changed after it was proposed: its digest is recomputed from what the program hands back and compared with the one kept; the steps run are the kept ones, never the value handed in | `UOL-AGENT-016` |
| no step signs, broadcasts or touches key material (`sign`, `sign_request`, `attach_signature`, `broadcast`, `rotate`, `psbt`, `musig_key`, `mnemonic`, `derive`, key handles, Shamir, post-quantum keys), and no step is above the agent's mode (an `audit` agent's plan does not read a node) | `UOL-AGENT-017` |
| a step names one of the program's functions, with its arity, or a builtin on `act`'s list (the reads, `audit`, `patch`, `lookalike`, the pure builtins, `remember` and `recall`); a function is read with every function it calls, and one that spawns is refused | `UOL-AGENT-018` |
| the plan's steps fit the agent's budget | `UOL-AGENT-019` |

The first four are checked for every step **before the first step runs**: a
plan that would be refused at step 3 does not run step 1. A function's text is
read for the builtins it calls; while the steps run, every builtin they reach
is checked again against the same rule, so a check of text is not the only
wall. The steps run in order, in the agent's sandbox (fresh scope, the agent's
name for `remember`/`recall`, its mode for `raw_rpc`'s read table, its prints
captured), with the agent's budget: each step costs one, plus the statements of
the function it calls. When the budget runs out the plan stops there,
`status: "stopped"` with `UOL-AGENT-019`, and nothing after that step runs; a
step that fails stops the plan the same way with its own code. Both are values
the program branches on, as an agent's failure is; the refusals in the table
above, which no step has passed, are errors it can catch with `try`. `act`
returns `plan`, `agent`, `status` (`acted`, `stopped`, `skipped`), `done`,
`steps`, `results` (each step's value), `output` and `error`. Proposal and plan
each have the agent's budget, and both count toward `--agent-steps`.

**The record.** Every run in the lifecycle (`uol dbg`, `uol run --json`,
`--agent-record`, `uol agents`) now has a `phase`: `spawn`, `plan` or `act`,
and an act entry names its step (`1/2 note`). A proposal is one entry
(`proposed` or `failed`), each step one entry (`acted` or `stopped`), a plan
refused before it ran one entry (`refused`, with its code). A record written
before this has no phase, and `uol agents` reads it as spawns. The hash-chained
audit log (`--audit-log`) still records what the sidecar does, each node read
of an act step included, and has no entry of its own for a step.

**Scheduling, honestly.** `act` is a bounded, deterministic schedule of one
plan's steps: in order, one at a time, within a budget. That is all: there is no
queue of plans, no clock, no concurrency, and no messages between agents; one
agent's report can be passed to the next `spawn` or `plan` as an argument,
which is the program carrying it, not a message. Those stay missing.
(*Later the same day:* messages and a bounded schedule in rounds, section 128;
a clock and concurrency stay out.)

**What it is not.** An approval is the program's code, run by whoever runs
the program: `act` does not ask a person, it records. A person approves a plan
by reading it before the program acts it (`uol run` prints whatever the
program prints) or by writing the program so that it acts only plans it can
check. A plan's steps are the agent's; an agent still writes no code (section
105). The compiled targets refuse `plan` and `act` with `UOL-CODEGEN-003`, as
they refuse an agent.

## 128. Messages between agents, and a bounded, deterministic schedule

**What the specification asks.** Agents with a lifecycle that runs, not only
once per `spawn`: section 127 left "no queue of plans, no clock, no
concurrency, and no messages between agents" open, and `progress.md` listed
"agent scheduling and messaging" as missing from phase 4. Specification 1.1
keeps agents to `read` and `audit`: a signature stays outside them.

**The syntax, and why.** Three builtins, not keywords:

```
send("collector", 42)                       // envoyer, أرسل / ارسل
let inbox = receive()                       // recevoir, استقبل
let s = schedule([spawn watcher(h, 5), spawn collector()], 6)   // ordonnancer, جدول
```

`send`, `receive` and `schedule` occur in this repository only in comments, but
a keyword would have taken the words from every program that uses them as a
name (section 127 found `plan` used that way); a builtin is a name only where
it is called. `schedule`'s first argument is a list of `spawn`s written where
it is called, as `plan`'s is a `spawn`, so every agent, its arity and the
secrets it may not be passed are checked as for a spawn, and the three
languages give one AST (`Call(SEND, ...)`, `Call(RECEIVE, [])`,
`Call(SCHEDULE, [List[Spawn ...], ...])`). No new AST node and no new
statement.

**Messages.** `send(to, value)` puts a value in the mailbox of `to`: an agent
of this program, by name, or `"program"`, the program's own mailbox (no agent
may take that name, `UOL-AGENT-023`). `receive()` takes every message waiting
for the agent running, or for the program when the program calls it, in the
order sent, each `{from, value}`, and empties the mailbox. Within one run only:
mailboxes are not written to disk (an agent's memory is, section 99).

| rule | refusal |
| --- | --- |
| a message carries no `@secret` and nothing made from one (checked when the program is checked), no text that holds a secret this run bound, no key handle and no stream (checked when it is sent) | `UOL-AGENT-022` |
| it goes to an agent of this program or to `"program"`, by a name that is text | `UOL-AGENT-023` |
| a mailbox holds at most 16 messages, delivered or waiting to be; a message's value is at most 4096 bytes, written as a plan's digest writes it | `UOL-AGENT-024` |
| no message is sent by or to an agent in mode `sign`, and such an agent neither receives nor joins a schedule | `UOL-AGENT-025` |
| an agent that proposes a plan neither sends nor receives: it only reads (it may propose a `send` step, sent when the program acts the plan) | `UOL-AGENT-020` |

A message costs its sender one step of its budget, on top of the statement that
sends it; the program has no budget and pays nothing. Every message is in the
run record as its own entry: phase `message`, the sender as `agent`
(`program` for the program), `to <recipient>` as `action`, `sent` with the
value shown and secrets scrubbed, or `refused` with its code and no value
(`--agent-record`, `uol agents`, `uol dbg`, `--json`).

**When a message arrives.** A message is delivered when its sender's turn
ends: at the end of a `spawn`, at the end of an `act`, at the end of a
schedule's round, and at once when the program sends. So an agent does not
read in round 2 what another sent in round 2, whichever of the two runs first:
the order of agents within a round changes the order of their prints, never
what their mailboxes hold. A message sent before an agent fails or runs out is
still delivered: it was sent, and the record says so.

**The schedule.** `schedule(spawns, rounds)` checks every agent first (known,
its arity, not in mode `sign`, each named once since its mailbox is keyed by
its name, 1 to 16 agents, 1 to 100 rounds; `UOL-AGENT-004`, `-005`, `-025`,
`-026`), evaluates their arguments once, in order, in the program's scope,
then runs round after round: in each, every agent still running gets one turn,
in the order written, and the round's messages are delivered when it ends. A
turn is the agent's body run once in the usual sandbox (fresh scope, its mode,
its name for `remember`/`recall` and for its mailbox, no nesting, its prints
captured). The agent's budget covers all its turns: one that runs out is
`stopped` (`UOL-AGENT-001`) and gets no more, one that fails is `failed` with
its own code, and the others go on, as an agent's failure never stops the
program. `--agent-steps` is counted across turns; when it is spent, the agents
left are `skipped` (`UOL-AGENT-009`). The schedule ends after `rounds` rounds,
or earlier when no agent is still running. It returns `rounds` (how many ran),
`messages` (how many were sent during it) and `agents`, a map from each name, in
the order written, to its `status` (`finished`, `stopped`, `failed`,
`skipped`), `turns`, `steps`, `value` (what its last turn returned), `output`
(its prints, every turn) and `unread` (messages left in its mailbox) and
`error`. Each turn is one record entry, phase `schedule`, action
`round 2/3`, status `ran`, `stopped`, `failed` or `skipped`.

State across turns is what the agent keeps: its memory (`remember`/`recall`,
written to disk), or a message it sends itself, read in its next turn. A turn's
local names do not survive it.

**Deterministic.** No clock, no thread, no randomness: one process runs one
turn at a time, in a fixed order, and the mailboxes are lists in sending order.
The same program, with the same answers from its nodes, gives the same output
and the same record; a test runs a schedule twice and compares both.

**Time-based scheduling belongs to the host.** There is no `every 10 minutes`.
A language that keeps time would need a process that stays up, a clock it
trusts, a policy for a run that overruns the next one, for a machine that
sleeps, and for a run missed while it was down; and a program would no longer
end, so it could not be certified, compared run to run, or bounded by a step
budget. cron, a systemd timer or a service already does each of these, and does
them better: run `uol run program.uol` from it, and the agents' memory carries
what one run tells the next (sections 39 and 99).

**Plans and acts.** Neither `send` nor `receive` runs while an agent proposes
(above). An act step may be `{"action": "send", "args": [to, value]}` or
`{"action": "receive", "args": []}`, or call a function that sends: the program
approved the step by reading it, the step sends as the agent that proposed it,
under the same rules and the same cost, and what it sends is delivered when the
plan ends. `schedule` is not an action `act` runs (`UOL-AGENT-018`), and, like
`plan` and `act`, it is the program's alone (`UOL-AGENT-013`, in an agent's
body when the program is checked, and when it runs).

**Why a message cannot lift an agent above its mode.** A message is a value,
and UOL has no value that is code or authority: no function value, no
`eval`, and the two values that carry authority, a key handle and a stream,
are refused in a message, as is anything secret. A message can change which
branch an agent's own body takes, never which builtins that body calls, and
every builtin is checked against the mode of the agent whose body calls it:
when the program is checked (`UOL-MODE-003`), and while it runs (`raw_rpc`'s
read table, an act step's ceiling). So an `audit` agent that asks another
`audit` agent to read a node gets nothing: the second agent's body cannot read
a node, and the program is refused before it runs. An `audit` agent that asks a
`read` agent gets the read only if that agent's body, written in the program and
checked under `read`, chooses to read on such a message; the read is then the
`read` agent's, with the authority the program gave it by declaring it `read`
and scheduling it, exactly as if the program had spawned it with the request as
an argument, and the record names the agent that read. What all the agents of
a run can do together is the union of what their own bodies may do under their
own modes, each no more than the program's (`UOL-AGENT-002`). Messages
neither reach nor leave an agent in mode `sign`, so no chain of messages ends
in a signature (specification 1.1, section 9).

What a message does carry is information: an `audit` agent may be told what a
`read` agent read. A mode limits what an agent does, not what it is told; the
program could pass the same value as a `spawn` argument.

**What it is not.** Not concurrency: turns run one after another in one
process, and a turn that waits on a node waits for everyone. Not a clock, as
above. Not durable: a mailbox lives for one run, and nothing resumes a
schedule after the process ends. Not between processes or machines. `--read-only`
refuses all three builtins, as it refuses `spawn` (`UOL-RPC-022`). The
compiled targets refuse `send`, `receive` and `schedule` with
`UOL-CODEGEN-003`, as they refuse `plan`, `act` and an agent. And an agent
still writes no code (section 105).

## 129. The seeds and shares the signer keeps are in locked memory

**What the specification asks.** Secrets wiped from memory after use and kept
from the rest of the machine (requirement 13); `progress.md` listed "locked
memory" as missing from phase 3. Section 81 wiped every freed block and kept
the live ones from other processes, and said what was left: memory is not
locked, so a live block can be written to swap.

**What this build does.** The secrets that live longest in `uol-signer` are
the ones it keeps under a handle: the 64-byte seed of each open phrase (section
69) and each FROST signing share read from its file (section 87), held from the
moment they are opened until they are closed or the run ends. They now live in
one pool (`crates/uol-signer/src/locked.rs`):

- 640 slots of 64 bytes, one per secret, room for every seed and every share
  the signer may keep open at once (256 of each) and 128 to spare: 40 KiB,
  rounded up to whole pages;
- mapped on its own (`mmap`), so no other data shares its pages, locked
  (`mlock`), so the kernel never writes them to swap, and marked
  `MADV_DONTDUMP`, so a core file leaves them out even where the core-file
  limit could not be set to zero;
- mapped and locked once, at the first secret it holds, and never unmapped. A
  pool, rather than one lock per allocation, because several small secrets
  share a page and per-page lock counts are easy to get wrong; a pool locks
  each page once and never unlocks it.

A slot is owned by one `Locked<N>` value, which reads as `[u8; N]`, cannot be
cloned, and wipes the whole slot (with the same volatile writes as section 81)
before the slot is given back. `open_seed` and `load_share` copy the secret into
a slot and drop the copy they were given, which `Zeroizing` wipes.

**When locking fails.** `mlock` is refused when `RLIMIT_MEMLOCK` is smaller
than the pool (`ulimit -l`; many systems allow 64 KiB or 8 MiB, root with
`CAP_IPC_LOCK` any amount), or by the system. The pool is then still mapped on
its own and still left out of core files, but it is never claimed as locked:

- the first secret placed in it prints one warning on stderr, naming the size,
  the error and the limit;
- `uol doctor` prints `locked memory: yes, ...` or `locked memory: no (why)` as
  its first line, `uol run --json` carries `locked_memory` (`locked`,
  `no_dump`, `bytes`, `in_use`, `required`, `detail`), and so does the signer's
  `version` answer;
- by default the program still runs: a machine with a small limit still signs,
  and says so;
- with `uol run --require-locked-memory`, or `UOL_REQUIRE_MLOCK=1` for any
  process that holds the signer, a program in `mode sign` is refused before it
  runs, and no seed or share is placed in memory that is not locked:
  `UOL-KEY-017`, explained in French and Arabic as every `KEY` code is. A
  program that holds no secret runs as before.

**Off Linux.** The pool is heap memory and is reported as not locked ("memory
locking is implemented on Linux only"); the strict mode refuses there.

**The proofs.** In `uol-signer`'s own tests: the pool's mapping in
`/proc/self/smaps` has every page counted under `Locked:` and the flags `lo`
(locked) and `dd` (not dumped), and `VmLck` counts it, whenever the limit allows
the pool; a secret reads back, and its slot is all zero once it is dropped; and
the test binary runs itself again as a child under a one-page limit, without
`CAP_IPC_LOCK` (dropped from the bounding set, so root cannot lock past the
limit), where the pool reports `mlock refused 40960 bytes ... RLIMIT_MEMLOCK is
4096 bytes`, the strict mode refuses to open a seed with `UOL-KEY-017`, the
lenient mode opens one and signs with it, and the warning is printed once. From
outside (`tests/test_locked_memory.py`): a signing program runs with
`locked_memory.locked` true and no warning, `uol doctor` and the signer say so,
and under the same one-page limit the program still signs with one warning and
`locked: false`, while `--require-locked-memory` and `UOL_REQUIRE_MLOCK=1` refuse
it with `UOL-KEY-017` before anything is derived, and a read program still
runs.

**What it is not.** Only the seeds and shares kept under a handle are locked.
The working copies made during one derivation or one signature (a derived
private key, an HMAC state, a secret nonce opened from its seal, the scalar
inside `k256`) live on the stack or the heap for that operation; they are wiped
(`Zeroizing`, section 81) but not locked. A phrase the program holds is a string
in the interpreter's heap until the run ends (section 76), and so is a phrase
in a request line: wiped when freed, not locked. The Python sidecar's memory is
not locked, and it never sees a phrase or a seed in `uol run`, but it does on
the reference path (`UOL_SIGNER=python`). Locked pages still go into a
hibernation image, and a virtual machine's memory can be swapped by its host;
neither is in a process's reach. macOS, Windows and Linux on other
architectures get the pool unlocked, and say so.

## 130. A ctgrind-style check: memcheck sees every branch and index on a secret

**What the specification asks.** Constant time for everything that touches a
secret (requirement 13), checked with dudect and ctgrind (phase 3).
`progress.md` listed "ctgrind-style tracing of secret-dependent branches and
memory" as missing. Section 63 built the dudect half, a timing test, which is
statistical and sees a leak only when it is larger than the machine's noise.

**What this build does.** Adam Langley's ctgrind (2010) turns Valgrind's
memcheck into a constant-time checker: memcheck already reports every
conditional jump and every memory address computed from memory that was never
written, so marking the secret's bytes as *undefined* makes it report every
branch and every load or store whose address depends on the secret, wherever it
happens, in this crate or a dependency, on the one run it watches.

- **The marks.** `crates/uol-signer/src/ctgrind.rs` issues memcheck's client
  requests with no new dependency: `core::arch::asm!` emits the magic sequence
  of `valgrind.h` for x86-64 Linux, four rotations of `rdi` that add up to two
  full turns (`rol rdi, 3; 13; 61; 51`) followed by `xchg rbx, rbx`, with the
  request block's address in `rax` and the default answer in `rdx`. The codes
  are memcheck.h's: `MAKE_MEM_UNDEFINED` (`0x4d430001`), `MAKE_MEM_DEFINED`
  (`0x4d430002`), `GET_VBITS` (`0x4d430008`), and `RUNNING_ON_VALGRIND`
  (`0x1001`). On the bare processor the sequence does nothing and answers the
  default, which a unit test checks. Only x86-64 Linux is supported: the
  binary refuses to run elsewhere rather than issue requests that would
  silently do nothing (aarch64's sequence exists, but could not be tested here).
- **The binary.** `uol-ctgrind` (next to `uol-ct`) runs one target per process:
  it marks the secret bytes undefined, runs the operation once, checks with
  `GET_VBITS` that the secret reached the result (so a target with nothing to
  report did compute on the marked bytes; it exits 4 otherwise), then marks the
  result defined. ECDSA is the exception: `sign_ecdsa` declassifies the
  signature itself, and the reports its suppressions name show the secret
  reached the signing; the runner fails when one of them stops matching. With `--require-valgrind` it exits 3 when not under Valgrind.
  The targets are every operation `uol-ct` times and a few more: ECDSA and
  BIP-340 signing, the BIP-86 Taproot tweak, Ed25519 signing, BIP-32 (hardened
  and normal steps) and SLIP-10 derivation, ML-DSA-65 signing, FROST's commit
  and signature share, MuSig2's nonce generation and partial signature, ML-KEM-768
  decapsulation with implicit rejection (the decryption key, `z` and the
  ciphertext's validity secret; the key rebuilt from its expanded form so only
  `dk_pke` and `z` are marked, not the public matrix seed), the
  ChaCha20-Poly1305 nonce seal, and the locked pool's copy and wipe (a slot must
  read back all defined zeros after the wipe, or reading it is reported).
- **The controls.** An early-exit compare (a branch on the secret) and a read
  of a 256-byte table at a secret index must be reported, or the run saw
  nothing; a constant-time compare must not be.
- **The runner.** `tools/ctgrind.py` builds the binary in release mode, as
  shipped, with debug information for the stack traces
  (`CARGO_PROFILE_RELEASE_DEBUG=true`, in `target/ctgrind` so `target/release`
  is not touched; no profile is changed), runs each target under
  `valgrind --tool=memcheck --error-exitcode=99` with `tools/ctgrind.supp`, and
  passes only if both controls are reported, ML-DSA's reports all lie inside the
  `ml-dsa` crate, every other target reports nothing, and every suppression in
  the file was used. `tests/test_ctgrind.py` runs it when valgrind is installed
  and skips otherwise. The 17 runs take about 11 seconds here, 25 with a fresh
  build.

**What it found, and what was done.**

- *In uol-signer's own code*: no branch or index on a secret in the arithmetic,
  but branches on values that are public by design, derived from a secret: whether
  a key, a share or a nonce is a valid scalar (BIP-32, FROST, MuSig2, Taproot,
  the share loader; the caller refuses an invalid one, so it publishes that bit
  anyway), and the y parity and length of a public key or commitment as `sec1`
  encodes it. They are not hidden by suppressions: the code now marks each such
  value public at the place it becomes public, with `ctgrind::declassify` (the
  idea of BoringSSL's `constant_time_declassify`), so the check still sees
  anything else. On the bare processor `declassify` is the same few
  instructions that do nothing. The uses are: `secret_scalar` (one constant-time
  range check whose answer alone is declassified, replacing seven
  `Option::from(Scalar::from_repr(..)).filter(..)` chains and BIP-32's three
  `scalar_from` calls, whose branches were on the secret), `is_nonzero` (a derived BIP-32 key, a Taproot tweak, a MuSig2
  nonce), `point_bytes` (a point is declassified before it is encoded; it
  encodes public keys, public nonces and commitments only), and the ECDSA
  signature and recovery id once made. `compressed` now goes through
  `secret_scalar` and `point_bytes`; `sign_ecdsa` and `sign_schnorr` build their
  key with `secret_scalar` and `NonZeroScalar::new(d).unwrap_or(one)`, which
  selects without a branch, instead of `try_from`, whose `Option` branched in
  `elliptic-curve`. The answers and the errors are unchanged, which the
  existing vector tests check.
- *In the dependencies*: twelve branches in ECDSA signing (`k256` 0.13.4,
  `ecdsa` 0.16.9, `rfc6979` 0.4.0, `elliptic-curve` 0.13.8, `subtle` 2.6.1) and
  two in BIP-340 signing (`k256`), none of them in the field or scalar
  arithmetic, the scalar multiplication or the inversion. Each is suppressed by
  one entry naming the exact source line of the branch, the frames that called
  it and the signer function it was reached from (`tools/ctgrind.supp`); none
  covers a whole function or crate, and a version bump moves the lines, so the
  entries stop matching and the check fails until the code is read again:
  - RFC 6979's loop that rejects an HMAC_DRBG candidate outside [1, n)
    (`rfc6979` `src/lib.rs:82`): it reveals whether a candidate was rejected,
    probability about 2^-128 for secp256k1, nothing about the nonce kept;
  - the nonce checked below n, not zero and invertible (`ecdsa`
    `src/hazmat.rs:109`, `235`, `242`): it always is;
  - r and s checked below n and not zero (`ecdsa` `src/lib.rs:251`, `252`,
    `254`), s tested high for the recovery id (`k256` `src/ecdsa.rs:193`) and
    low-s normalisation (`ecdsa` `src/lib.rs:319`, `321`, `323`): r, s and the
    recovery id are the published signature;
  - BIP-340's nonce parsed as a non-zero scalar and s checked not zero (`k256`
    `src/schnorr/signing.rs:110` and `127`): a 2^-128 event, and the published
    half of the signature.
  
  Ed25519 (`ed25519-dalek` 2.1.1, `curve25519-dalek` 4.1.3), ML-KEM-768
  decapsulation, ChaCha20-Poly1305, HMAC-SHA-512 and SHA-256 report nothing.
- *ML-DSA-65*: 61 branches and 2 indexes, all inside `ml-dsa` 0.1.3, as in
  section 63 not failed: the rejection loop of signing (`src/signing.rs:356`
  to `366`), the rejection sampling of the secret vectors when the key is
  expanded from its seed (`src/sampling.rs:39`; `mldsa_sign` expands the key on
  each call), and work on values the signature publishes: the challenge
  (`sample_in_ball`, whose two indexes are at the published challenge's
  positions), the hint and their encodings. FIPS 204 accepts this design; the
  check only makes sure nothing is reported outside that crate.
- The "possible leak" ECDSA showed in the timing test (section 63, |t| 5 to 6)
  has no branch or index behind it beyond the list above, all on public or
  2^-128 events; the timing test cannot tell where a difference comes from, and
  this check cannot see one that comes from instruction timing.

**Where it runs.** On every push and pull request, as the `ctgrind` job of
`.github/workflows/ci.yml`, beside `core` and not in it: it installs valgrind
with apt and runs `python3 tools/ctgrind.py`, which should take about a minute
with the build (25 seconds here; the job's own time is not yet measured). It
is deterministic, so unlike the timing test it needs no quiet machine. The job
pins Rust 1.97.0, since the check reads this compiler's output and the
suppressions name the frames it produces; moving the pin means running it again
and reading what it reports.

**What it cannot see.**

- Instructions whose time depends on their operands: a division, a
  multiplication on some processors, a variable shift on some others. memcheck
  only reports where a secret decides a jump or an address; `k256` and
  `curve25519-dalek` avoid such instructions on secrets by design, which is
  their claim, not this check's.
- Paths the chosen inputs did not take: one secret per target, one run.
  A branch taken only for some keys is seen only when the run takes it (memcheck
  reports the branch as it is evaluated, whichever way it goes, so a branch that
  is reached is seen for any input; one that is never reached is not).
- Other compilers and other targets: what is checked is the x86-64 code of
  Rust 1.97.0 at `opt-level = 2` with debug information, which is not meant
  to change the code generated. aarch64, another compiler version or another optimisation level
  can introduce a branch that was not there.
- What memcheck itself does not track precisely: it approximates the
  definedness of some operations (it can miss a dependency through a few
  instructions it models loosely), and the cache and the branch predictor's
  state are outside what it sees.
- Code that is not a target: the Python reference path (section 45), and
  SLIP-39's GF(256) arithmetic, which is known not to be constant time
  (section 59).
- Values declassified on purpose: a mistake in choosing what `declassify`
  marks public would hide a real leak, which is why each use is listed above
  and each one publishes a value the protocol publishes anyway.

## 131. Coverage-guided fuzzing, on stable Rust with no fuzzing library

**What the specification asks.** Production hardening before any production
use, parser fuzzing first among it (`spec-v1.1.md`, step 9). Section 55 built a
mutation fuzz of every parser of outside bytes, in Python, and the differential
sweep (`fuzz.md`) checks that the targets agree. Both are blind: neither learns
which inputs reached code that no input had reached before. `progress.md` listed
"coverage-guided fuzzing" as missing from phase 6.

**The constraint.** The usual tools are `cargo fuzz` (libFuzzer, through
`libfuzzer-sys`) and `afl.rs`. Both are new dependencies, and `cargo fuzz` needs a
nightly compiler for `-Zsanitizer`. The owner approves every dependency, and
the toolchain is stable 1.97.0. So this build uses what stable rustc already
carries: LLVM's SanitizerCoverage pass, and a loop written here.

**How coverage is collected.**

- *The flags.* Stable rustc accepts LLVM passes and LLVM options:
  `-C passes=sancov-module -C llvm-args=-sanitizer-coverage-level=3
  -C llvm-args=-sanitizer-coverage-inline-8bit-counters
  -C llvm-args=-sanitizer-coverage-trace-compares`, checked on 1.97.0 here
  (no `-Z` flag is involved). Level 3 puts an 8-bit counter on every edge of
  the control-flow graph, incremented inline; trace-compares calls a function
  before every integer comparison and every `switch`. UOL's crates are also
  compiled with `-C overflow-checks=on -C debug-assertions=on`, so an overflow
  that a release build would wrap is a finding, as it is in `target/debug/uol`.
- *Only UOL's code.* `tools/covfuzz.py` is also the build's rustc wrapper
  (`RUSTC_WRAPPER`): it adds the flags when the crate is `uol_core`,
  `uol_signer`, `uol_abi` or the targets' library, and to nothing else. The
  dependencies are compiled as usual, and so is the fuzzing loop, so the
  coverage it reads is the targets' and not its own branches. 50,685 counters
  in all. The build goes to `target/covfuzz` (`CARGO_TARGET_DIR`), about 20
  seconds from nothing here; `target/release` and `target/debug` are never
  touched, no profile or Cargo configuration changes, and
  `crates/uol-covfuzz` is a workspace member left out of `default-members`, so
  `cargo build` and `cargo test` do not build it. Its dependencies are UOL's
  crates and `serde_json`: `Cargo.lock` gains the crate itself and nothing else.
- *The callbacks.* No libFuzzer runtime is linked; `crates/uol-covfuzz/src/main.rs`
  defines what the instrumented code calls. `__sanitizer_cov_8bit_counters_init(start, end)`
  is called by each instrumented module before `main` with its counter array,
  and the loop keeps the list. `__sanitizer_cov_trace_const_cmp{1,2,4,8}(constant, value)`
  and `__sanitizer_cov_trace_switch(value, cases)` put the constant (a case, for
  a switch) in a 1,024-slot table the mutator draws from: libFuzzer's "table of
  recent compares", reduced to its constants. `__sanitizer_cov_trace_cmp{1,2,4,8}`
  are empty, and `__sanitizer_cov_pcs_init` is defined so a build with
  `-sanitizer-coverage-pc-table` still links.

**The loop.** AFL's and libFuzzer's, written out:

- *Corpus and feedback.* The seeds run first and all of them are kept. Then an
  input is picked (half the time among those this run added), mutated, and
  run in-process; the counters are cleared before and read after, each one
  into AFL's hit-count buckets (1, 2, 3, 4-7, 8-15, 16-31, 32-127, 128+), and
  the input is kept when it sets a bucket of a counter that no input set
  before. "Edges" below counts the counters ever non-zero.
- *Mutations.* One to eight stacked: a bit flipped, a byte set at random or to
  an interesting value, a byte moved by up to 35, a span deleted, random bytes
  inserted, a span copied elsewhere, two spans swapped, a splice with another
  input of the corpus, and a token inserted or written over: half the time a
  constant the code compared the input with (as its bytes, as the character it
  encodes, or in decimal), otherwise from the dictionary. The dictionary is the
  target's grammar (every keyword and built-in in English, French and Arabic
  from `keyword.rs`, punctuation, JSON's tokens, address prefixes, path
  syntax) and the words and quoted strings of the seeds.
- *Findings.* A panic is caught with `catch_unwind` (the build is
  `panic=unwind`) and named by its location. The rest kills a process, so the
  loop runs in a forked child, and the parent watches it through memory both
  share: the input being run, when it started, and the coverage so far. An
  abort, a stack overflow (named from the message Rust's guard-page handler
  prints, by running the input again alone), one allocation over 512 MB (a
  global allocator that records the size and aborts, like libFuzzer's
  `-malloc_limit_mb`), a resident size over 2 GB and an input that runs over 3
  seconds are findings. The child is then started again from the corpus on
  disk, with the coverage kept. Each target runs on the stack its real caller
  gives it: 1 GB for what `uol` runs (its `main` runs everything on a thread
  that size), 8 MB for what `uol-signer` and a host of the C ABI run.
- *Minimising.* In forked runs of one input, keeping the same signature: the
  shortest end that still fails, then the shortest start of that, then chunks
  removed by halves down to one byte. The input is saved in
  `fuzz/crashes/<target>/` with a `.txt` naming the signature and the detail.
  A signature listed in `fuzz/crashes/known.json` with a reason is reported
  as known and does not fail the run; the file is empty.

**The targets.** Twelve Rust readers of input UOL did not write:

| target | what one input is |
| --- | --- |
| `parse` | source text, through the lexer and the parser (and the keyword surfaces) |
| `analyze` | source text, through the parser, the standard agents and the checks |
| `fmt` | source text that parses, through `uol fmt`'s properties: what is printed parses back to the same canonical AST, keeps every comment's text in order, and prints the same again |
| `lsp` | a whole language-server session: framed JSON-RPC messages through `serve` |
| `abi` | a module's source for `uol_module_new`, or a call's JSON arguments for a function of `examples/bindings.uol` |
| `address` | an address and a chain: `validate`, Bech32, Base58, look-alikes |
| `nodes` | a `nodes.toml` file |
| `signer-text` | a derivation path (then derived on both curves), hex, a BIP-39 phrase, a SLIP-39 share, a curve name |
| `slip39` | SLIP-39 shares to combine |
| `signer` | one request line of `uol-signer`'s protocol, through `handle` (the two requests that open a file named in them are skipped) |
| `pqbox` | a post-quantum box to open with a vault's phrase, or a vault key to seal to |
| `beacon` | a beacon node's light client data: a bootstrap and updates checked by sync committee signatures |

The language server is part of the `uol` binary, so its one file is compiled
into the targets' library too; `run` now hands stdio to a `serve` that takes any
reader and writer, which is the only change it needed. The seeds are the
repository's own: `examples/`, the standard agents and `fuzz/cases/` for the
source targets, sessions built from twelve examples for `lsp`, every word of
the examples and address tests that `validate` accepts for some chain, the
SLIP-39 and light-client vectors in `tests/vectors/`, and requests and boxes
built from a test phrase.

**The budgets.** Every push runs only the fast half of `tests/test_covfuzz.py`
(the wrapper's choices, the state of `fuzz/crashes/`; no build), so `core`
takes the time it took. With `UOL_COVFUZZ=1` the test builds the fuzzer, replays
every saved input and fuzzes each target for 2 seconds; the weekly fuzz workflow
does that, then gives each target 4 minutes, three at a time, with the run
number as the seed. Here each target ran guided and blind for 3 minutes, four
at a time, after the runs of 1 to 5 minutes that found what is below.

**Guidance against blind mutation.** The blind baseline is the same binary with
`--blind`: the same seeds, mutator, dictionary, time and seed, but the corpus
never grows and the compared constants are not used, which is what
`fuzz/parsers.py` does. Coverage is counted the same way.

*From the repository's seeds*, 3 minutes each, seed 7, four runs at a time on
four cores (`python3 tools/covfuzz.py --compare --seconds 180 --seed 7`). "Seeds
reach" is the edges the seeds alone set; the comparison that matters is what
each mode reached beyond them:

| target | seeds reach | guided | blind | beyond the seeds, guided / blind | execs/s guided / blind | corpus guided |
| --- | ---: | ---: | ---: | --- | --- | ---: |
| `parse` | 884 | 1623 | 1572 | +739 / +688 (1.1 x) | 6295 / 8072 | 1047 |
| `analyze` | 2775 | 3893 | 3854 | +1118 / +1078 (1.0 x) | 8195 / 6543 | 1908 |
| `fmt` | 2080 | 2863 | 2834 | +783 / +748 (1.0 x) | 5557 / 2968 | 1414 |
| `lsp` | 3093 | 4503 | 4467 | +1410 / +1374 (1.0 x) | 12229 / 7470 | 1835 |
| `abi` | 2105 | 3509 | 3267 | +1404 / +1157 (1.2 x) | 20299 / 37942 | 2259 |
| `address` | 383 | 552 | 548 | +169 / +165 (1.0 x) | 10654 / 14703 | 525 |
| `nodes` | 186 | 366 | 318 | +180 / +132 (1.4 x) | 70214 / 107919 | 417 |
| `signer-text` | 422 | 565 | 556 | +143 / +134 (1.1 x) | 14860 / 16673 | 590 |
| `slip39` | 454 | 525 | 517 | +71 / +63 (1.1 x) | 13979 / 9854 | 335 |
| `signer` | 1678 | 2395 | 2287 | +717 / +609 (1.2 x) | 20207 / 29533 | 1007 |
| `pqbox` | 903 | 1020 | 995 | +117 / +90 (1.3 x) | 33447 / 9952 | 213 |
| `beacon` | 1093 | 1561 | 1538 | +468 / +445 (1.1 x) | 1577 / 915 | 696 |

Guided reached 7,319 edges beyond the seeds, blind 6,683: 10 % more, between
1.0 and 1.4 times per target. That is a modest gain, and the reason is
measurable: the seeds are real programs, sessions and vectors (702 inputs
across the twelve targets), and the
blind baseline is not naive (it inserts the grammar's tokens and splices seeds
together), so most of the reachable code is a few mutations from a seed. Blind
mutation reaches, for instance, the refusals of the parser within seconds. What
guidance adds is the code behind two or more steps: an input kept for reaching
a new refusal is mutated again. The largest gains are where structure has to be
built up (`nodes`: 1.4 times; `abi`, `signer`: 1.2). The five findings above
came from guided runs; the baseline ran only after they were fixed, so this
says nothing about whether it would have found them too.

*From one empty input*, 2 minutes each, the same seed, the dictionary of the
grammar only (`--empty-seed`):

| target | seeds reach | guided | blind | beyond the seeds, guided / blind | execs/s guided / blind | corpus guided |
| --- | ---: | ---: | ---: | --- | --- | ---: |
| `parse` | 73 | 1430 | 1179 | +1357 / +1106 (1.2 x) | 30409 / 151990 | 1519 |
| `analyze` | 200 | 1830 | 1593 | +1630 / +1393 (1.2 x) | 30131 / 158120 | 1719 |
| `fmt` | 334 | 2245 | 1921 | +1911 / +1587 (1.2 x) | 10552 / 73077 | 1851 |
| `lsp` | 21 | 529 | 62 | +508 / +41 (12.4 x) | 35959 / 299915 | 492 |
| `abi` | 2 | 2727 | 2238 | +2725 / +2236 (1.2 x) | 33307 / 59632 | 1913 |
| `address` | 2 | 429 | 421 | +427 / +419 (1.0 x) | 13047 / 69639 | 324 |
| `nodes` | 30 | 382 | 221 | +352 / +191 (1.8 x) | 86820 / 271352 | 581 |
| `signer-text` | 2 | 438 | 404 | +436 / +402 (1.1 x) | 14428 / 13535 | 573 |
| `slip39` | 24 | 192 | 192 | +168 / +168 (1.0 x) | 14967 / 16437 | 325 |
| `signer` | 15 | 531 | 434 | +516 / +419 (1.2 x) | 225644 / 302579 | 827 |
| `pqbox` | 2 | 29 | 29 | +27 / +27 (1.0 x) | 284974 / 294482 | 4 |
| `beacon` | 15 | 473 | 413 | +458 / +398 (1.2 x) | 213639 / 306348 | 875 |

Guided reached 10,515 edges, blind 8,387: 25 % more, with the language server
the clearest case (508 edges against 41): a session is framed, and blind
mutation of an empty input almost never writes a `Content-Length` header that
matches its body, while guidance keeps the first input that does and builds
on it. Where an input is short and flat (`address`, `slip39`, `pqbox`), the two
are equal: there is nothing to build up. Blind runs are up to five times faster
here, because its inputs stay a few tokens long; guidance spends that speed on
longer inputs and still reaches more. These are one seed and one machine; the
weekly run's statistics (`target/covfuzz/runs.json`, in the artifact) add a
point each week.

**What it found, and what was done.** All in UOL's own code; nothing in a
dependency. Each minimised input is in `fuzz/crashes/`, and each fix has a test
that failed before it.

- *The language server trusted `Content-Length`* (`lsp`, an allocation over the
  limit, 29 bytes: `Content-Length:4294967295`, two line breaks). `read_message`
  allocated the client's length before reading the body, so a large one
  aborted the server ("memory allocation failed"). It now reads at most what
  arrives (`take(len).read_to_end`), and a length over 32 MB ends the session.
  `tests/test_lsp.py` sends three such lengths and the saved input.
- *`uol fmt` printed another program, four ways* (`fmt`). Its round-trip check
  refused to write each time, so no file was damaged, but these sources could
  not be formatted:
  - a field access, `m.i`, printed as `m["i"]` (`m.i\nif 7 then t((0))end`): on
    a value that is not a map the first is null and the second an error, so
    they are different programs;
  - `print(1==1)//` then `>l` on the next line printed as `print(1 == 1 > l)`:
    the printer gave equality and ordering one precedence where the parser
    gives equality less, so the parentheses it needed were dropped;
  - a string with a line break in it swallowed the statement's trailing
    comment (`@t#"` / `let n="` / `"`, and `t//` / `/"` / `"`): the printer puts
    the comment at the end of the statement's first line, which was inside the
    string;
  - an annotation's string argument kept in Rust's `{:?}` form (`@t("\x03")`
    became `\u{3}`, as does an Arabic vowel sign), which UOL's lexer reads as
    `u{3}`.

  The fixes: a field prints as a field; the precedence table is the parser's;
  `lexer::quote` writes a string with exactly the escapes the lexer reads
  (`\\`, `\"`, `\n`, `\r`, `\t`, `\0`) and every other character as it is, and
  the printer and the parser's annotations both use it. With them, the same
  classes before the fuzzer reached them: an operand of `-`, `not`, `[...]` and
  `.` that binds less tightly keeps its parentheses (`-(a + b)` printed as
  `-a + b`), a float is written with a point and no exponent (`1e16` read back
  as `1` and a name `e16`), and the strings of `budget`, `node`, `model` and
  `entropy` are quoted like any other. `conformance.rs` formats each case and
  every input in `fuzz/crashes/fmt/` back. Annotation strings in `uol ast` now
  differ from before for control characters and combining marks only.
- *Nothing* in the other ten targets in the budgets above: no panic, abort,
  overflow, over-sized allocation or slow input in the parser, the checks, the
  C ABI, addresses, `nodes.toml`, the signer's texts and protocol, SLIP-39, the
  boxes or the light client.

**What it cannot do.**

- *No sanitizer.* AddressSanitizer, MemorySanitizer and UBSan need
  `-Zsanitizer`, which is nightly. A memory error in `unsafe` code (the C ABI,
  the locked memory, `ctgrind`'s requests) that does not crash is not seen;
  safe Rust's bounds checks and the overflow checks are what make most bugs
  crash here.
- *The dependencies are not instrumented.* Coverage inside `serde_json`,
  `k256`, `bls12_381` and the others does not guide it, and a finding there
  would be documented, not patched; there was none.
- *No structure.* The mutator works on bytes. A JSON target spends most of its
  inputs in `serde_json`'s refusals, and the light client's signature checks
  are reached only from inputs close to the vectors. Byte comparisons through
  `memcmp` (string equality, keyword matching) are not traced; the
  dictionary stands in for them.
- *No corpus kept between runs* beyond what is committed: the corpus is in
  `target/covfuzz/corpus/`, and the weekly run starts from the seeds again.
- *One process per target, on Linux.* It uses `fork`, `mmap` and `/proc`; there
  is no parallel fuzzing of one target and no persistent mode across machines.
- *Greedy minimisation*, and signatures by panic location, so two bugs that
  fail the same assertion are one finding until the first is fixed (the
  formatter's four took four runs).
- *Two documented `fmt` limits are left out of its properties*: a comment that
  followed code on a statement's second or later line moves to its own line
  (`UOL-FMT-003` refuses that, as section 23 says), so only the comments'
  text and order are checked; and a line that mixes keywords of two languages
  makes the printer guess the language of a block's closing word from the whole
  line, which a second formatting can guess differently, so idempotence is not
  checked on such sources.
- *The Python sidecar's parsers* are not in it; `fuzz/parsers.py` covers them,
  blind.

## 132. Dotted constructors are sugar, and five declared types check their contents

**What the specification asks.** Its examples write `Node.rpc(url)`,
`EntropySource.hardware()`, `EntropySource.seed_file(path)`,
`EntropySource.deterministic(seed)`, `Wallet.from_mnemonic(...)` and
`sign(KeyHandle.software_export())`, while its grammar has no method calls
(issue #6, listed under "Contradicts itself" in `progress.md`). Specification
v1.1 §3 settles it: the canonical spellings are the ones the grammar has, and
the dotted constructors are sugar for them. Requirement 3 also lists typed
values; this build had six value types checked and every other name either
nominal (`Address`, accepted, not checked) or a documented refusal
(`UOL-TYPE-002`).

**The sugar.** The parser rewrites each dotted form into the canonical one
before anything else sees it, so there is no new path in the checks, the
interpreter or a backend, and `uol ast` prints the same bytes for both
spellings:

| dotted | where it stands | canonical AST of |
| --- | --- | --- |
| `node eth = Node.rpc(url) chain ... network ... fallback [...] allow ...` | a node declaration | `node eth = rpc(url) ...`, the clauses in any order |
| `let eth = Node.rpc(url) ...`, `let eth: Node = Node.rpc(url) ...` | a statement | the same node declaration |
| `EntropySource.hardware()`, `.seed_file("path")`, `.deterministic("seed")` | a statement of its own, `@test-only` before it if it needs one, or after `entropy` | `entropy hardware`, `entropy seed_file("path")`, `@test-only entropy deterministic("seed")` |
| `Wallet.from_mnemonic(phrase, chain[, path])` | an expression | `derive(phrase, chain[, path])` |
| `KeyHandle.software_export(handle)` | an expression | `software_export(handle)`, refused by `uol check` as before (`UOL-KEY-002`) |

An entropy source's method is its kind, so `EntropySource.quantum()` is
`entropy quantum` and is refused by the same check (`UOL-ENTROPY-003`). The
specification's `KeyHandle.software_export()` passes no handle; written that
way it is refused for its arity, as `software_export()` is.

**Three languages.** Type names are English in every language (`Int`,
`Address`), and the dotted types keep their English names everywhere; each
also has a French and an Arabic name, like a keyword. `Node` is also every
spelling of the `node` keyword, which the lexer already reads as that keyword,
so `عقدة.rpc(...)` and `nœud.rpc(...)` are `Node.rpc(...)`. `rpc` stays `rpc`, and
the entropy kinds stay English, as they are in `entropie hardware`.
`from_mnemonic` and `software_export` take the builtins' own spellings. `uol
keywords` lists them.

| type | English | French | Arabic |
| --- | --- | --- | --- |
| node | `Node` | `Nœud`, `Noeud` (and `nœud`) | `عقدة` (the keyword) |
| entropy source | `EntropySource` | `SourceEntropie` | `مصدر_العشوائية` |
| wallet | `Wallet` | `Portefeuille` | `محفظة` |
| key handle | `KeyHandle` | `PorteClé`, `PorteCle` | `مقبض_مفتاح` |
| `from_mnemonic` | `from_mnemonic` | `depuis_mnémonique`, `depuis_mnemonique` | `من_عبارة` |
| `software_export` | `software_export` | `export_logiciel` | `تصدير_برمجي` |

**What is refused.** Only `Type . method (` is read as sugar, so a field access
(`m.f`, `Wallet.x` on a map named `Wallet`) is what it was. A dotted type with a
method it does not have (`Wallet.generate(12)`, `Node.local(...)`), and a
constructor where its canonical form cannot stand (`print(Node.rpc(...))`, a
`Node.rpc` with no name, `let s = EntropySource.hardware()`, `node e =
Wallet.from_mnemonic(...)`, `let e: Int = Node.rpc(...)`), are `UOL-PARSE-014`,
whose hint names the type's constructors or the place it stands. Any other
`x.f(...)` is a method call, which UOL does not have: `UOL-PARSE-007` as before
(section 5), now with a hint that lists the dotted constructors.
`AuditLog.export()` is one of those: the audit log is exported by the CLI
(`--audit-log`, `uol audit verify`), not by the language.

**`uol fmt` prints the canonical spelling.** It prints the AST, and the AST
holds no trace of the sugar; the keywords of the line keep their language
(`soit eth = Nœud.rpc(...) chaîne ...` prints as `nœud eth = rpc(...) chaîne
...`). The round trip it promises, parse(source) = parse(fmt(source)), holds
because the printed text is the canonical spelling of the same AST; the
coverage fuzzer's `fmt` target checks it on every input that parses, and its
dictionary now has the dotted names.

**Five declared types that check their contents.** `Hash`, `GenesisHash`,
`Finality`, `Network` and `Amount` are checked where a value is bound (a `let`,
an assignment, an argument, a result), as `Int` is, and the contents too:

| type | a value fits when it is | was |
| --- | --- | --- |
| `Hash`, `GenesisHash` | a Str of 64 hex digits, with or without `0x` | `Hash` unknown (`UOL-TYPE-001`), `GenesisHash` `UOL-TYPE-002` |
| `Finality` | `pending`, `confirmed(n)` (n from 1), `safe`, `finalized`, `unfinalized` or `rooted`: what a balance's `finality` and `finality_detail` hold | `UOL-TYPE-002` |
| `Network` | `mainnet`, `testnet`, `regtest`, `devnet`, or a network a chain names for itself (`sepolia`, `holesky`, `amoy`, `fuji`, `gethdev`, `local`), lower case | `UOL-TYPE-002` |
| `Amount` | an Int that is not negative, or a Str of digits with at most one point (a balance's `amount` and `raw`); never a Float | unknown |

Anything else is `UOL-TYPE-003`, saying what was wrong: `h is declared Hash and
is given a Str that is not 32 bytes of hex`, `a is declared Amount and is given
a negative Int`. The rules are in `typing.rs` (`is_hash32`, `is_finality`,
`is_network`, `is_amount_text`); the JavaScript and Rust targets emit the same
checks with the same messages (JavaScript refuses a Float given to an `Amount`
when the program is built, as it does for an `Int`), and C and WebAssembly,
which have no such types, refuse a program that declares one
(`UOL-CODEGEN-021`; WebAssembly refuses the strings they hold, `UOL-CODEGEN-012`,
or the result type, `UOL-CODEGEN-011`). `examples/typed_values.uol`
runs the same through the interpreter, JavaScript and Rust.

**What stays as it was.** `Address`, `Signature`, `PublicKey` and the other
nominal types are still not checked as values. An address is valid or not for
a chain, and a declared `Address` carries no chain, so the honest check is the
one every builtin that reads, signs or sends to an address already makes
(section 40); a check against "some chain" would accept a Bitcoin address where
an Ethereum one was meant. `ChainId`, `FeeRate`, `EntropySource`, `PSBT`,
`ZKProof` and the rest of the owner's list are still `UOL-TYPE-002`: a `ChainId`
is a number on EVM chains and a genesis hash elsewhere, and a `FeeRate` has a
unit per family, so each needs a decision, not a shape. *Update:* section 136
made those decisions: an address can now be bound to a chain
(`Address[btc-regtest]`) and is then checked as a value, by the rules of
section 40, while a bare `Address` stays as described here; `Signature`,
`ChainId` and `FeeRate` are checked with their contents. No operator was added:
the specification's crypto operators are builtins here (`sign`, `derive`,
`broadcast`), and `+` on two `Amount`s is Int or string addition as for any
value.

**The proofs.** `conformance.rs`: the canonical AST for six dotted sources in
English, French and Arabic against one canonical program, and for the other
entropy sources and every spelling of `KeyHandle.software_export`; `uol fmt`'s
output and its round trip; twelve refused dotted calls with their codes and
messages; field access and a map named `Wallet` unchanged; every dotted type
with its three names; the shaped types accepted and refused sixteen ways, and
their predicates at the edges; the JavaScript and Rust checks emitted and C's
refusal. `tests/test_dotted.py` does the same through the `uol` binary,
`examples/dotted.uol` included, and the runtime conformance table runs
`examples/typed_values.uol` through every target.

## 133. `audit(curve)` runs through curvecheck, and the two audits must agree

**What the specification asks.** `curvecheck` is the standard library's backend
for the curve audit (section 1, specification v1.1's table of labs: "SafeCurves
audit, `audit(curve)`"), and `audit_curve` is "a continuous audit via
curvecheck" (requirement 9). Until now `audit` was UOL's own narrow check
(`sidecar/uol_audit.py`): curvecheck was believed unpublished, and nothing
called it.

**Vendored, at a pinned commit.** curvecheck is the owner's lab, standard
library only, and is vendored as rpc-mesh, registry-lab and indexer-lab are:
`vendor/curvecheck` at `6d75c8cb86bb3250ed8f22be2732ca7ce760fe6a` (0.1.1), with
its `LICENSE`, its tests and its `pyproject.toml`, without `docs/assets/` and
`tools/` (`vendor/VENDOR.md` says why the pin is there). It is in fact on PyPI
now (0.1.1); it is vendored anyway, so that the audit always runs through it,
offline, at a commit UOL names, rather than through whatever is installed. No
personal address is in the copied tree. `sidecar/uol_labs.py` adds
`vendor/curvecheck/src` to `sys.path` as `uol_mesh.py` and `uol_indexer.py` do
for theirs, and reads the pin from `vendor/VENDOR.md`, so the backend it reports
cannot name another commit than the one the table pins. `uol sbom` lists the
four vendored labs as components, each with its commit (it listed none before).

**What runs.** For a curve curvecheck carries, `audit(curve)` runs the built-in
checks on UOL's parameter table and curvecheck's whole verdict on curvecheck's
own transcription of the standard (`curvecheck.resolve`, `verdict.build`), then
compares every property both compute:

| property | built-in | curvecheck |
| --- | --- | --- |
| the parameters | p, n, h (and a, b for a short Weierstrass curve) in UOL's table | the published values it carries |
| `prime_field` | Miller-Rabin on p | its `field` criterion |
| `prime_order` | Miller-Rabin on n | `order_is_prime` (part of its `base` criterion) |
| `embedding_degree_le_64` | the smallest k <= 64 with p^k = 1 mod n, for a prime order | its embedding-degree search, which runs to 10,000 |
| `security_bits_rho` | log2(sqrt(n)), one decimal | log2(n)/2, one decimal; one rounding step (0.1) apart is the same answer |

Any difference is `UOL-AUDIT-001`, naming the curve, the property and both
answers, and the audit returns nothing: either UOL's table or one of the two
computations is wrong, and an audit that picked one would hide which. This is
the rule `wallet.derive` follows with hd-wallet-lab (section 1). The code is in
a new group, `AUDIT`, because no existing group is about a curve audit; it has
its French and Arabic explanation in `locale.rs`, as every group does.

The result keeps every field it had and adds `backend` (`"curvecheck 0.1.1 @
6d75c8c"`, `"uol builtin"` when curvecheck does not carry the curve or is
missing) and `curvecheck`: which properties were compared and agreed, all
thirteen criteria with their status (base point, CM discriminant, rigidity,
ladder, twist, complete formulas, Elligator, anomalous, supersingular, beside
the ones UOL also checks), the failed and partial ones, the cost in its own
model (0.886 sqrt(n) additions, `rho_bits`), its embedding degree up to 10,000,
whether a seed applies and whether the X9.62 derivation reproduces it (P-256:
it does), its conclusion (only for the published curve, never for a changed
parameter set), and what it does not check. The note that sent the reader to
curvecheck for constant time was wrong, and is gone: curvecheck judges
parameter sets, not code, and the note now says neither evaluates
implementations.

**Which curves.** curvecheck carries P-256, P-384, P-521, secp256k1, Curve25519
and Ed25519. UOL signs with secp256k1 and Ed25519 and audits P-256, so all
three run through it; `curve25519` is audited by curvecheck in its own
Montgomery shape, and by the built-in table's single entry for both. BN254
(`zk_verify`) and BLS12-381 (the light client) are pairing curves: curvecheck
does not carry them, and neither does the built-in table, so `audit` still
refuses them as unknown curves. *Update, 27 December 2026:* the built-in table now carries both (section 135). Their embedding degree is 12 by design, and a
SafeCurves-style audit would fail them on transfer; auditing them needs other
criteria, and is not done.

**`audit_curve`.** The agent is unchanged: it calls `audit`, which now runs
through curvecheck, so a disagreement makes its run fail with the code, and its
pass criteria (prime field and order, no small embedding degree, 120 bits) are
the properties both audits agree on. It does not fail a curve on curvecheck's
own criteria: secp256k1 fails four of them (its discriminant, the ladder,
complete formulas, Elligator) by SafeCurves' definition, and those are reasons
to prefer another curve for a new protocol, not weaknesses that a continuous
audit should alert on every run. They are in each run's `audit` result for a
program that wants them.

**The proofs.** `tests/test_curvecheck.py`: the vendored copy is the one
imported, at the version its `pyproject.toml` gives; the backend names it at
the pinned commit, for each curve and in `uol_labs.status()`; every
shared property is compared; curvecheck's published verdicts reach the result
(secp256k1 fails exactly `disc`, `ladder`, `complete` and `ind`, P-256's seed
derives, Ed25519 passes all thirteen); `curve25519` is audited as Curve25519;
two broken parameter sets given to both audits are flagged by both on the same
property (a composite group order, and a prime order dividing p - 1, whose
embedding degree is 1); a disagreement forced on each compared property, and a
UOL table that is not the published curve, are refused with `UOL-AUDIT-001`;
the built-in alone says `uol builtin`; the SBOM carries the four labs at their
pins; and a UOL program reads curvecheck's verdict through the sidecar. The
`audit_curve` example and its end-to-end tests pass unchanged. curvecheck's own
suite, run from the vendored copy with `pytest`, passes 127 of its 167 tests;
the other 40 are its four figure tests and its README-link test, which need the
omitted `docs/assets/` and `tools/` (they pass in the upstream checkout at the
same commit), and its 35 end-to-end tests, which run an installed package by
design and are not run here. It is not part of UOL's suite, which is unittest,
as the other vendored labs' suites are not.

**What it is not.** curvecheck checks published parameters against published
values and its criteria; it does not recount group orders at these sizes, and
it does not audit an implementation. Nothing here checks BN254 or BLS12-381.

## 134. Capabilities per function and per agent, and the secure zone

**What the specification asks.** "Annotations and zones: `@secret`,
`@capability(wallet.sign)`, `@zone(secure)`", for a language in which "a
program states what it is allowed to do" (`SPEC.md` sections 1 and 2). Until
now a program stated it once, with its mode, and an agent had a mode ceiling of
its own. `@capability(wallet.sign)` was compared with the mode
(`UOL-CAP-001`), any other name in it was accepted unread, and a function could
do whatever its program's mode allowed. Section 12 said that `@zone(secure)` "is
parsed and recorded": it was not parsed. `secure` is a keyword, the annotation
reader took no keyword, and the line was refused with `UOL-PARSE-010`. That
sentence was wrong.

**Nine capabilities, from one table.** The set is closed; any other name is
refused (`UOL-CAP-002`).

| capability | what it allows | builtins | modes that allow it |
| --- | --- | --- | --- |
| `net.read` | asking a node | `balance`, `watch`, `raw_rpc`, `quorum`, `psbt`, `tip`, `reorg`, `health`, `inspect`, `inclusion`, `account_proof`, `light_client`, `read_contract`, `events`, `wait_tx`, `stream`, `sign_request`, `tokens`, `approvals`, `checkup`, `exposure`, `signatures` | read, sign |
| `net.write` | changing state on a node | `broadcast`, and `raw_rpc` with a method that writes | sign |
| `wallet.sign` | making a signature | `sign`, `rotate` | sign |
| `key.derive` | deriving from key material it is given | `derive`, `key_handle`, `software_export` (always refused), and `watch` given a phrase | every mode |
| `key.material` | splitting, combining, sealing or opening key material | `shamir_split`, `shamir_combine`, `guardians`, `pq_key`, `pq_seal`, `pq_open` | sign |
| `entropy` | drawing fresh key material from the declared source | `mnemonic` | read, sign |
| `model` | asking the local model | `ask` | read |
| `agent.spawn` | starting an agent | `spawn`, `plan`, `act`, `schedule` | every mode |
| `fs` | this machine's files | `remember`, `recall` (an agent's memory), `history` (the local index), `patch` (which may read a file) | every mode |

Every other builtin is pure: it computes on its arguments and touches no node,
key, model, file or agent. `crates/uol-core/src/capability.rs` holds the two
tables, each builtin's effects (`of_builtin`) and each mode's refusal of each
effect (`Cap::refusal`), and the mode check is now read from them:
`Mode::forbidden`, which `UOL-MODE-003` and an act step's ceiling use, is the
first effect of the builtin that the mode refuses, with the reason it gave
before. Before the hand-written table was removed, a test compared it with the
derived one for every builtin in every mode, and the two agreed on every pair,
reasons included, so no program's mode check changed. The modes column records
what the modes already allowed, not a new policy: a read program could already
call `mnemonic`, and an audit program `derive`, `history` and the agents.
`history` is `fs` and not `net.read` because it reads the local index and never
asks a node.

**Syntax.** `@capability(net.read, wallet.sign)` before `fn` or `agent`;
repeated annotations are joined, and `@capability()` declares no effect at all.
The names are English in every language, as `@secret` and the type names are.
A part that is a keyword is read as the keyword's canonical name, so
`agent.lance` and `agent.أطلق` are `agent.spawn`, `modèle` is `model`, and
`@zone(sécurisé)` and `@zone(آمن)` are `@zone(secure)`: the three surfaces give
one AST. The annotation reader took neither a comma nor a keyword before. An
annotated `fn` now also takes `-> Type`, which only an unannotated one took:
both are read by one function now.

**Checked before the program runs.**

- Each capability listed must be one the ceiling allows: the program's mode for
  a function (or a `let`), the agent's own mode for an agent. Otherwise
  `UOL-CAP-001`, which generalises the old check, naming the unit, the
  capability, the mode and why.
- The checker infers what every function and agent needs: the effects of each
  builtin it calls; `net.write` for a `raw_rpc` whose method is written in the
  program and writes; `key.derive` for `watch` given a phrase written in the
  program or `mnemonic()`; `agent.spawn` and everything the agent needs for a
  `spawn`; and everything a function it calls needs, through any depth of calls
  and through recursion (a fixpoint). A unit that declares `@capability(...)` and
  needs more is refused with `UOL-CAP-003`, naming it, the builtin and the calls
  that reach it: `fn outer calls balance through middle -> inner, which needs
  capability net.read, and it declares fs`. A spawner answers for its agents:
  the agent's own ceiling still holds inside it.
- A unit with no `@capability` keeps the rule it had, its mode alone, so every
  existing program checks and runs as before; the program's own statements are
  bounded by the mode, as always. A strict variant in which an undeclared
  function may do nothing was not added: the mode already bounds it, and
  `uol describe` shows what each one needs.

**Checked as it runs.** The interpreter keeps the declared sets of every
function and agent that is running, and each builtin call must be inside all of
them (`UOL-CAP-004`), as must a `raw_rpc` method that writes, `watch` given a
phrase, and a `spawn`. The checker has already proved most of this; the run
catches what it cannot see: a method or a `watch` argument computed at run
time, and the steps of a plan. `act` checks every step of a plan, before the
first one runs, against the capabilities of the agent that proposed it, a
builtin step by its effects and a function step through its body as `act`
already reads it for the mode, and the steps run inside the agent's set: a plan
does no more than its agent. A function called from another language through
the bindings runs inside its own set. The `CAP` group was already one `try`
cannot catch.

**`@zone(secure)`.** A function marked `@zone(secure)` is a secure zone. Its
body is checked as the inside of a `secure { }` block (key material needs no
inner block, and `try` still does not mix with it, `UOL-TRY-001`), and it may be
called only from a secure zone: inside `secure { }`, or from another
`@zone(secure)` function. A call from anywhere else is `UOL-CAP-005`, when the
program is checked, and when it runs for a call the checker does not see, from
another language through the bindings. It is not sugar for a body wrapped in
`secure { }`: a plain function with a secure block inside can be called from
anywhere, so its caller does not show that key material is handled, while a
zone function makes every call site show it. A zone on a `let` or an `agent`,
or any zone other than `secure`, is `UOL-CAP-006`. The compiled targets refuse a
program with one (`UOL-CODEGEN-004`, as for a secure block), the bindings refuse
to load one (`UOL-BIND-004`), and an act step never calls one (`UOL-AGENT-017`,
as for a function that opens a secure block). `examples/capabilities.uol`
derives an address in one.

**The compiled targets.** They compile programs with no node, no key, no model
and no agent, and refuse every builtin with an effect, so a capability is
vacuous there: an annotated function compiles to exactly what the unannotated
one does, which a test compares for all four targets, and no annotation makes a
target accept what it refused.

**Reading it.** `uol describe` prints, for the program and for each function and
agent, what it declares (or the mode that bounds it) and what it needs, each
need with the calls that reach it. `uol check --json` has the same as a
`capabilities` array: `kind`, `name`, `line`, `declared` (`null` when nothing is
written), `mode`, `needs` (capability to calls) and `zone`.

**The proofs.** Eight conformance tests (a declared capability allows the call;
a missing one is refused with the function and the builtin, through two
functions, recursion, an agent spawned and a written `raw_rpc` method; a
capability above each mode, and an unknown one; a computed method, a computed
phrase and a plan's step refused as they run; the zone, statically, at run time
through the bindings, under `try` and in all four targets; the same AST in
three languages; the report of the example), `tests/test_capabilities.py`
(the same through the command line, `describe`, `check --json`, `fmt`, and the
example run), and the unit tests of `capability.rs`.

**What it is not.** The checks are the interpreter's, not the operating
system's: the sidecar, which asks the nodes, and the signer run with the rights
of the run, so a bug in these checks is not stopped by a second wall. `Capability` and `SecureZone` are still type names refused with
`UOL-TYPE-002`: a capability is an annotation, not a value that can be passed,
narrowed or revoked. A capability names no target: `net.read` is every node the
program declares, and `fs` names no path. A function with no `@capability`, and
the program's own statements, are bounded by the mode only. What the checker
infers from an argument it infers from what is written; a computed one is
refused when it runs, after the statements before it have run.

## 135. BN254 and BLS12-381 in the curve audit, as pairing curves

Until now `audit("bn254")` and `audit("bls12_381")` were refused as unknown
curves, though UOL verifies with both: BN254 for Groth16 proofs (`zk_verify`)
and BLS12-381 for Ethereum's sync committee (`light_client`). curvecheck does
not carry them, so the built-in table does, alone (`backend: "uol builtin"`).

Their parameters are computed in the table from each family's defining
polynomials and seed (BN with u = 0x44e992b44a6909f1; BLS12 with
x = -0xd201000000010000, the G1 group), not copied as long constants, and the
tests compare the results with the published p, r and cofactor, and check
that BLS12-381's G1 order h * r equals p + 1 - t.

The audit computes what it computes for every curve: a prime field, a prime
order, the generic rho cost, and the embedding degree, which is 12 for both. On
any other curve a small embedding degree is a weakness. Here it is the point:
the pairing is what verification uses. So these entries say so
(`pairing_friendly: true`), check that the computed degree is the one the table
declares (a difference is `UOL-AUDIT-001`), and give the security that matters
for a pairing curve, the discrete log in the degree-12 extension field, as a
**published estimate, not a computation**: about 100 bits for BN254 and about
117 to 120 for BLS12-381 (Barbulescu and Duquesne, 2019, after the special
tower number field sieve). The rho figure, about 127 bits, is reported as for
every curve and is not the binding one.

The `audit_curve` agent, which flags an embedding degree up to 64, still flags
both when it is given them: it audits curves for signing, and neither is a
curve UOL signs with. The report says that too.

## 136. Four more declared types: an address bound to a chain, a signature, a chain key, a fee rate

**What was asked.** Section 132 checked five types whose contents need no
decision, and left `Address`, `Signature`, `ChainId` and `FeeRate` out because
each needed one (see its last paragraphs). The decisions, made for the owner:
an address is checked only against a chain the program names; a signature is
what `sign` returns; a chain id is the registry's chain key, not the EVM
integer, which the Bitcoin family and Solana do not have; a fee rate is never
a number without its unit. Requirement 3 lists typed values, and these four
were the ones a program handles most.

**`Address[chain]`.** A declared type may now be written `Address[chain]`,
with a chain key in the brackets: `let to: Address[btc-regtest] = ...`, `fn
pay(to: Address[eth-sepolia]) -> Str`. A value fits when it is a Str that
`address::validate`, the function every builtin that reads, signs or pays an
address applies before the sidecar sees it (section 40), accepts for that
chain: the Bech32 or Bech32m checksum and the network's prefix, the
Base58Check checksum and the network's version bytes, the EIP-55 checksum of a
mixed-case EVM address, 32 bytes of Base58 for Solana. Anything else is
`UOL-TYPE-003`, and the message names the chain and carries the address
check's own code and words: `to is declared Address[btc-mainnet] and is given
a Str that is not an address on btc-mainnet (UOL-ADDR-002: "bcrt1q..." is a
btc-regtest address, used on btc-mainnet)`.

| written | `uol check` says |
| --- | --- |
| `Address[btc-regtest]`, `Address[eth-sepolia]`, `Address[sol-devnet]`, ... | accepted: every key of the Bitcoin family, the EVM chains and Solana that a node's `chain` clause takes |
| `Address[btc]` | `UOL-CHAIN-005`: a family is not a chain, as everywhere else |
| `Address[eth-moon]` | `UOL-NODE-003`, with the list of chains |
| `Address[beacon-mainnet]` | `UOL-TYPE-004` (new): a chain key, but one whose addresses this build has no rules for |
| `Address [btc-regtest]` | a parse error: the `[` must follow `Address` with no space |

The brackets are read only right after `Address`, with no space between, so a
function's result type is never confused with a list its body starts with;
the chain is names joined by `-`, as the keys are written, and `uol fmt`
prints the type as it was written. A bare `Address` is unchanged: nominal,
checked by the builtins that take it, for the reason section 132 gives.

The check is the one for reads, not the stricter one for the destination of a
signature: an all-lowercase EVM address is a valid address on its chain and
fits `Address[eth-sepolia]`; `sign` still refuses it as a recipient
(`UOL-ADDR-003`), as before. The type says the address is well formed for its
chain, not that it is safe to pay; a Solana address still has no checksum to
catch a typo with (section 40).

**`Signature`.** The value `sign` returns, in each of its forms, read from
the sidecar (`uol_message.py`, `uol_typed.py`, `uol_tx.py`, `uol_btc.py`,
`uol_sol.py`, `uol_psbt.py`, `uol_airgap.py`, `uol_airgap_sol.py`) and
checked against real signatures in the tests. It is a Map, and one
of:

| form | what `sign` returns it for | it fits when |
| --- | --- | --- |
| a signed transaction | a transaction map, signed by one key or by several (MuSig2), an air-gapped request; `attach_signature` returns one too | `signed_locally` is `true` and `raw_tx` is the transaction's encoding: hex (`0x` optional, even length) or, when `encoding` is `"base64"` (Solana), base64 |
| a signed PSBT | a map with a `psbt`, signed offline (complete or not) | `signed_locally` is `true`, there is no `raw_tx`, and `psbt` is base64 starting `cHNidP8` (the magic `psbt\xff`) |
| a message signature | a hex payload, EIP-712 typed data | `scheme` is `eip191-personal-sign` or `eip712` and `signature` is `0x` and 65 bytes of hex; `solana-offchain-v0` and 64 bytes of hex; `bip137` and 65 bytes of base64 (88 characters); `bip322-simple` and `smp` and the base64 of a one-item witness of 64 bytes |

Anything else is `UOL-TYPE-003`, saying which part was wrong: a Str, a Map
that is none of the three, a `raw_tx` or `psbt` in the wrong encoding, a
signature not in the form of its scheme. A bare hex string is never a
`Signature`, because `sign` never returns one. What is *not* checked: that the
signature verifies, against which key, and over what. That needs the message
and the key and is what `verify_rotation`, `bip322` verification and the
nodes do; a `Signature` is the shape of a signature, not a proof of one. The
rotation proof `rotate` returns is not a `Signature` either: it holds two.

**`ChainId`.** A Str that is one of the chain keys a node's `chain` clause
takes (`interp::CHAINS`: `btc-regtest`, `eth-sepolia`, `sol-devnet`,
`beacon-mainnet`, ...), in lower case, as `Network` is. Not the EVM integer
(`11155111`), which is `is given an Int`; a family alone (`eth`) and a
network alone (`sepolia`) are `not a chain this build knows`.

**`FeeRate`.** What the fee builtins take and report is a number whose unit
is in its key's name: the Bitcoin family's `fee_rate` (a Float, sat/vB) and
`max_fee_rate`, an EVM transaction's `max_fee_per_gas` (wei, as text), and
Solana's 5000 lamports per signature. A `FeeRate` makes the unit part of the
value: a Map with a `unit` from a closed list and a `value`.

| unit | family | value |
| --- | --- | --- |
| `sat/vB` | Bitcoin, Litecoin, Dogecoin | a number or amount text, not negative; fractions allowed |
| `gwei/gas` | EVM, as people write it | the same |
| `wei/gas` | EVM, as the builtins write it | a whole number |
| `microlamports/cu` | Solana's compute-unit price | a whole number |
| `lamports/signature` | Solana's base fee | a whole number |

A bare number is refused as `a number with no unit`, a Str (`"12 sat/vB"`) as
a Str, another unit with the list of units. A Float is taken because the
Bitcoin family's own `fee_rate` is one, and it is judged by its value, not its
type: a Float that is whole fits a whole unit. This is deliberate, because
JavaScript has one number type and cannot tell `2.0` from `2`; judging by type
would make the targets disagree. Amount text (`"30000000000"`) is the exact
way to write a large rate. What is not checked: that the rate suits the chain
the program then pays on (a `sat/vB` rate given to an EVM transaction), or
that it is sane; the fee bounds of section 41 still do that when a
transaction is signed.

**The targets.** The interpreter, the JavaScript target and the Rust target
check `Signature`, `ChainId` and `FeeRate` by the same rules, with the same
messages, the texts coming from one set of constants in `typing.rs`
(`SIG_NOT_A_SIGNATURE`, `FEE_NO_UNIT`, ...) and the lists (`CHAINS`,
`SIGNATURE_SCHEMES`, `FEE_UNITS`) written into the emitted code from the same
constants; the Rust target's refusal is byte for byte the interpreter's. Neither
compiled target carries the address rules (Bech32, Base58Check with SHA-256,
EIP-55 with Keccak-256), and checking something weaker would accept an address
the interpreter refuses, so both refuse a program that declares
`Address[chain]` anywhere, by a new code, `UOL-CODEGEN-036`, whose hint says to
run it with `uol run`. C refuses all four as it refuses section 132's types
(`UOL-CODEGEN-021`). WebAssembly now refuses a `let` that declares any of the
nine shaped types (`UOL-CODEGEN-011`), as it already refused them as a
parameter or a result: before, it compiled `let a: Amount = -1` as if the
annotation were not there, and printed `-1` where the interpreter refuses.

**What is still not checked.** A bare `Address`, `PublicKey` and the other
nominal types; an agent's parameters, whose declared types are not checked at
all (an `Address[chain]` there is `UOL-TYPE-001`); an address literal is
checked when the program runs, not by `uol check` (the literal `to` of `sign`
is, as before). `PSBT`, `ZKProof`, `EntropySource` and the rest of the owner's
list (32 names) are still `UOL-TYPE-002`, and there are still no crypto
operators.

**The proofs.** `conformance.rs`: values of each form accepted, sixteen
refused with what was wrong, the chain in the brackets refused three ways by
`uol check`, the parse rule and `uol fmt`, the predicates at their edges (a
multi-byte character given as a BIP-137 signature is refused, not sliced);
the JavaScript and Rust checks emitted with every marker filled in, C's and
WebAssembly's refusals, and `UOL-CODEGEN-036` from the JavaScript target, its
module form and the Rust target. `tests/test_typed_values.py` does the same
through the `uol` binary, with real signatures from `sign` on Ethereum,
Solana and Bitcoin (BIP-137 and BIP-322), and a Rust-compiled refusal compared
byte for byte with the interpreter's. `examples/typed_values.uol` now uses
`ChainId`, `FeeRate` and `Signature` and runs the same through the interpreter,
JavaScript and Rust in the runtime conformance table;
`examples/typed_addresses.uol` runs in the interpreter and is refused by code
by every compiled target.

## 137. `uol dap`: the debugger, driven by an editor over the Debug Adapter Protocol

**What was missing.** Phase 5 lists "a debugger inside the editor (DAP)".
`uol dbg --break` (section 122) stops, steps and shows the names in sight, but
it reads commands typed on standard input, so an editor could not drive it.

**What this build does.** `uol dap` is a Debug Adapter Protocol server on
stdio. It is the debugger of section 122 with another front: the interpreter
asks a `DebugHook` before each statement, as it asks `uol dbg`'s console, and
there is no second interpreter path. The engine gained two fields in what it
shows at a stop (`DebugView`): how many of the names in sight belong to the
outermost scope, and the agent whose body is running. Nothing else in the
interpreter changed. Messages are framed by `Content-Length` as the language
server's are, and read by the same reader, hardened in section 131 against a
length it has not received: `lsp::read_frame` gives the body, the server
parses it. A body that is not JSON is skipped with a note on `stderr`; framing
that cannot be read past (a missing or absurd length, the end of the input)
ends the session, and with it the run.

- *Requests.* `initialize` (it advertises only what is below: configuration
  done, evaluate for hovers, terminate; conditional, hit-count and function
  breakpoints, log points, set variable, step back, restart and exception info
  are advertised `false`), `launch` (`program`, the path of a `.uol` file;
  `stopOnEntry`; `noDebug`, which runs it with no hook; `nodes`, a
  `nodes.toml`), `setBreakpoints`, `setExceptionBreakpoints` (answered with no
  filter: a refusal always stops), `configurationDone`, `threads` (one),
  `stackTrace`, `scopes`, `variables`, `continue`, `next`, `stepIn`,
  `stepOut`, `pause`, `evaluate`, `terminate` and `disconnect`. Any other,
  `attach` included, is answered `success: false` with a message that names it.
- *Order.* `launch` reads and checks the program (`analyze`, as `uol run`
  does), answers, then sends `initialized`; breakpoints follow; the program
  runs at `configurationDone`. A launch the checks refuse is answered
  `success: false` with the refusal, its code and, in French or Arabic, what
  the code means. A request that needs a stopped program while none is
  stopped, or a launched one before `launch`, is answered `success: false`.
- *Breakpoints.* A line breakpoint is verified when its line holds a statement
  the debugger is asked about (every statement but a function's own `fn`
  line, in every block, read from the program as written, without the standard
  agents `analyze` adds); any other line is answered `verified: false` with
  the reason. One file is debugged, the launched program: a breakpoint in
  another file is answered unverified. A breakpoint does not fire twice in a
  row on the same line, as in `uol dbg`; unlike `uol dbg`'s `next`, a step
  that runs into a breakpoint stops there.
- *Stepping.* `next` stops at the next statement at the same call depth or an
  outer one, `stepIn` at the next statement anywhere, `stepOut` at the next
  statement in an outer call: all three are the hook's choice from the depth
  the engine reports, which is why they needed nothing new in the engine.
- *Pause.* Requests are read by a thread of their own, and the hook takes
  those that arrived before each statement: `pause` stops the program before
  its next statement (reason `pause`), `terminate` and `disconnect` end it
  there, and `setBreakpoints` takes effect while it runs. A builtin that waits
  (a node call, `wait_tx`) is not interrupted; the pause comes after it.
- *The stack.* One frame per user function running, innermost first, then the
  program. The innermost frame's line is the stop's; each outer frame's is
  the line of its call, which the hook records from the line and depth the
  engine reports before every statement. A frame inside an agent says so; one
  inside a standard agent has no source, because its lines are those of the
  standard library's text, not of the program.
- *Scopes and values.* Two scopes, as the engine sees them: `Locals`, the
  names of the innermost frame's own scopes, and `Globals`, the program's top
  level (inside an agent, `Agent NAME`, its own scope; an agent never sees the
  program's names). An outer frame shows only the outermost scope, because a
  caller's own names are set aside during a call (section 119) and the engine
  does not show them. Each value is the one line `print` would show; a list or
  a map is not expandable.
- *Evaluate.* It reads one name in sight and answers its value; anything else
  is refused, `success: false`, "evaluate reads one name in sight; it does not
  run expressions". An expression could call a builtin (a node, the signer)
  from the editor, so none is evaluated.
- *Events.* `initialized`, `stopped` (reason `entry`, `breakpoint`, `step`,
  `pause` or `exception`), `output`, `exited` (0 at the end of the program or
  when the editor ended it, as `uol dbg`'s `quit` exits 0; 1 after a refusal)
  and `terminated`.
- *Output.* What the program printed arrives as `output` events, category
  `stdout`, at each stop and at the end. It does not arrive line by line as it
  is printed: the hook is told what was printed only when it stops, and adding
  a callback per `print` to the engine would be a second path for values to
  leave it.

**A refusal.** A refusal the run does not catch is a `stopped` event with
reason `exception`, its description `CODE: message` and its text the whole
refusal (line, code, message, hint) with what the code means under it in
French or Arabic; it is also written as an `output` event, category `stderr`.
The editor can ask for the stack (one frame, at the refusal's line); the
scopes are empty, because the run has already unwound when the hook could
see it. Any resume, `terminate` or `disconnect` then ends the run: `exited` 1
and `terminated`. A refusal a `try` catches is not a stop. Under `noDebug` a
refusal is the `stderr` output and `exited` 1, with no stop.

**The locale.** As the language server's (section 113): a program
written in French or Arabic has its refusals explained in that language, and a
program in English in the editor's `locale` from `initialize` when that is
French or Arabic. The adapter's own messages ("the program is not stopped")
are English.

**Secrets.** Exactly `uol dbg`'s scrubbing, because it is the same view: every
value the hook sees went through the interpreter's `scrub`, so a phrase or any
value containing one is `[secret]` in `variables`, in `evaluate`, in the
`output` events (at a stop and at the end, `unshown_output` scrubs the same
way) and in a refusal, and a key handle is `KeyHandle`. Under `noDebug` the
output comes from the same `unshown_output`.

**Robustness.** Unknown commands, requests in the wrong order, missing or
mistyped arguments, a body that is not JSON, messages that are not requests,
a second `initialize` and a second `launch` are each answered or skipped, and
the session goes on. The end of the input, at any point, ends the run and the
session, exit code 0. The reader is the language server's, with its limit of
32 MB per message.

**Fuzzing.** The adapter is the thirteenth target of the coverage-guided
fuzzer (section 131), `dap`: one input is a whole session of framed requests,
read without a thread (so a run is deterministic and `pause` is read only at
a stop) and run against a fixed program that has a function, a loop, a
secret and a refusal at its end, whatever path the launch names. Its seeds
are four sessions that stop, step in and out, evaluate, pause, terminate,
disconnect and run with `noDebug`. FUZZRESULT

**The editor.** No VS Code extension or npm package is shipped. VS Code needs
an extension to register a debugger type even for an adapter that is a
program; with one that declares `"program": "uol", "args": ["dap"]`, the
`launch.json` in `docs/guide.md` (Commands) debugs the open file.
Editors that take an adapter command directly (nvim-dap, dape) need only
`uol dap`. No editor runs in the tests; the protocol does.

**The proofs.** Rust tests in `crates/uol-cli/src/dap.rs` drive whole sessions
through `serve`: a stop on entry, a verified and an unverified breakpoint, a
stop at the breakpoint with the globals read, a step into a function with both
frames and their lines, `evaluate` of a parameter, a step out, the output and
`exited` 0; a `secure` block with a phrase, where `variables`, `evaluate`, the
output and the exception stop show `[secret]` and no message holds the phrase;
early, malformed and unknown requests answered `success: false`, a body that
is not JSON skipped with one note; a launch refused with its code; `evaluate`
of a call refused. `tests/test_dap.py` drives the `uol` binary over pipes: a
whole session (initialize, launch with `stopOnEntry`, breakpoints, continue to
a breakpoint, stack trace, scopes, variables, step in, step out, next,
continue to the end, `exited` 0, `terminated`); `noDebug`; the phrase of a
real `mnemonic()` never appearing in any byte the adapter wrote, a key handle
shown as `KeyHandle`; a refusal as an exception stop at its line, then
`exited` 1, explained in French for a French editor; `pause` of a running loop
and `terminate`; malformed framing and early requests; and sixty mutated
sessions, as `fuzz/parsers.py` mutates, each ending with exit code 0 and no
panic.

**What it is not.** No conditional, hit-count, function or data breakpoints
(watchpoints), no log points, no `setVariable`, no `restart`, no `attach`, no
`exceptionInfo`, no expandable values, no evaluation of expressions, no
breakpoints in a standard agent's source, no debugging of a compiled target,
one thread, and output at stops rather than as it is printed.

## 138. Zero knowledge on BLS12-381: Groth16, and EIP-4844's KZG point evaluation under a declared setup

**What the specification asks.** Zero-knowledge proofs (requirement 12), and,
in specification 1.1, section 12: "EIP-4844 blobs rest on the KZG ceremony, a
trusted setup. 1.1 allows it only when it is declared, like any other
verifying key." Section 89 verified Groth16 on BN254 only.

**What this build does.** Both run in Rust, in the interpreter's crate
(`crates/uol-core/src/zk.rs`), with zkcrypto's `bls12_381` 0.9, the crate the
light client already uses (section 92); `uol-signer` re-exports it, so no
crate and no feature was added. They hold no secret, so they are not in the
signer: written there first, the new code moved the compiler's inlining of
`k256`'s ECDSA signing (another split of the crate into code units), and the
ctgrind check of section 130 no longer matched its judged branches. Out of
the signer, the signer's binary is built as before, and the check passes
unchanged.

- *Groth16 on BLS12-381.* `zk_verify(vk, proof, public)` reads the key's
  `curve`. snarkjs's `bls12381` (also `bls12_381`, `bls12-381`, in any case)
  is verified in Rust, in the interpreter's own process; `bn128`, `bn254`,
  `alt_bn128` or no curve goes to the BN254 verifier of section 89, unchanged;
  any other curve is refused before either is asked (`UOL-ZK-003`), as is a
  proof that names another curve than its key. The format is snarkjs's, as
  for BN254: coordinates as decimal strings (or 0x hex, or small JSON
  numbers), affine with z = 1 or [1, 0], `[0, 0]` for the identity, G2 as
  `[[x.c0, x.c1], [y.c0, y.c1]]`. Every coordinate must be below p, every point
  on its curve and in the prime-order subgroup, G1 included (BLS12-381's G1
  has a cofactor, BN254's does not), each refused with `UOL-ZK-002` and the
  name of the point; every public input below r (`UOL-ZK-004`); IC one point
  more than the inputs, at most 64, and `nPublic`, when given, equal to it
  (`UOL-ZK-001` or `-004`). The check is snarkjs's equation,
  e(-A, B) e(alpha, beta) e(vk_x, gamma) e(C, delta) = 1, as one multi-Miller
  loop and one final exponentiation. `vk_alphabeta_12`, which snarkjs also
  writes, is not read. The answer is `{"valid", "protocol": "groth16",
  "curve": "bls12381", "public_inputs"}`; unlike BN254's it carries no
  precompile input, since EIP-2537's pairing precompile has not been tried.
- *KZG point evaluation.* `kzg_verify(setup, commitment, z, y, proof[,
  versioned_hash])` (`vérifier_kzg`, `تحقق_من_إثبات_الالتزام`) is the
  consensus specification's `verify_kzg_proof`: the commitment and the proof
  are 48-byte compressed G1 points in the subgroup (the point at infinity,
  `0xc0` and zeros, included), z and y 32-byte big-endian field elements below
  the BLS modulus, all `0x` hex, and the answer is whether
  e(C - [y]G1, -G2) e(proof, [tau]G2 - [z]G2) = 1. With a versioned hash, it
  must also be EIP-4844's `0x01 || sha256(C)[1:]` (`valid` is then both,
  `opens` the pairing alone and `versioned_hash_matches` the hash alone); the
  answer always carries the commitment's versioned hash.
- *The setup is declared.* UOL builds no setup in. `setup` is the program's
  value, a map `{"protocol": "kzg", "tau_g2": "0x..."}` (a `curve`, when named,
  is BLS12-381; other entries, such as where it comes from, are the program's
  own), and `[tau]G2` must decompress, be in the subgroup, and be neither the
  identity nor the generator. `uol check` refuses, with `UOL-ZK-005`, a
  `kzg_verify` with four arguments (no setup), a first argument written as
  anything but a map, and a setup written in the program without
  `"protocol": "kzg"` or without `tau_g2`; a setup computed as the program runs
  is checked then, with the same code. The mainnet ceremony's `[tau]G2`,
  public data, is `tests/vectors/kzg/mainnet-setup.json`, with its source:
  `g2_monomial[1]` of `presets/mainnet/trusted_setups/trusted_setup_4096.json`
  in ethereum/consensus-specs (CC0 1.0), whose `g2_monomial[0]` is checked to be
  the crate's G2 generator. `examples/kzg.uol` declares it.

Both are verifiers of public data: nothing in them is secret, so neither needs
constant time, as section 89 says of BN254. Both run in every mode, offline, under `--read-only`, and in an
agent's `act` step, as `zk_verify` always has; they declare no capability. The
compiled targets refuse both, as they refuse `zk_verify` (`UOL-CODEGEN-002`).
The French and Arabic explanation of the `ZK` group now names both curves and
the declared setup.

The proofs:

- *KZG.* The 122 `verify_kzg_proof` cases of the consensus specification's
  tests (ethereum/consensus-spec-tests at `bc5c1a7f`, the v1.6.0-beta.0 test
  release, MIT; the generators are the specification's, CC0), gathered
  unchanged by `tools/kzg_vectors.py` into `tests/vectors/kzg/`: the 54 that
  verify do, the 48 that do not do not, and the 20 with invalid inputs (a
  commitment or proof not on the curve, not in the subgroup, of the wrong
  length; z or y not below the modulus) are refused with `UOL-ZK-001`, `-002`
  or `-004`, under the mainnet setup. A case of degree above zero does not
  open under another setup (the constant polynomials, whose proof is the point
  at infinity, open under any). A toy setup with a known tau commits to a
  polynomial in the test and opens it at its point only. Through the binary:
  one case of each kind, in English, French and Arabic, in every mode and
  under `--read-only`, the versioned hash right and wrong, and every
  `UOL-ZK-005` refusal of `uol check`, including
  `examples/refused/kzg-without-setup.uol`.
- *Groth16.* No snarkjs BLS12-381 proof could be had without running snarkjs,
  npm code that is not run here. So `crates/uol-core/tests/zk.rs` holds a
  Groth16 of its own, from the paper: the R1CS of x^3 + x + 5 = y (x private,
  y public, with the two constraints snarkjs adds for public signals), its
  QAP by Lagrange interpolation over five points, a setup whose trapdoor
  never leaves the setup function, and an honest prover that sees only the
  proving key and the witness. Its key and proof, in snarkjs's JSON, are
  `tests/vectors/groth16-bls12-381/cubic.json`, which the test makes again and
  compares; Python checks, with its own integers, that every point in it is
  on BLS12-381 and written in snarkjs's order. The proof verifies for y = 35
  only; another proof of the same statement, and one for x = 4, y = 73, verify
  for theirs; a cheating prover's proof for y = 36 with x = 3 does not; nor
  does any proof under another setup's key, any of A, B, C, alpha, beta,
  gamma, delta or an IC point replaced by its double, A and C swapped, or A
  at infinity. Refused by code: a coordinate moved off the curve or equal to
  p, a point on the curve but outside the subgroup in G1 and G2 (from
  ethereum/bls12-381-tests' deserialization cases), in the proof and in the
  key, IC one point too long or empty or more than 65, `nPublic` against IC,
  too few or too many inputs, an input equal to r, an input that is not a
  number, malformed points, another protocol, another curve, and a key with
  no curve. Through the binary: `zk_verify` on the same files in English,
  French and Arabic, in every mode, the same refusals, an unknown curve
  refused before any verifier, and `examples/zk_bls.uol`.

**What it is not.** Still no circuits in the language, no prover, no witness
and no `ZKProof`, `Circuit`, `Witness`, `Prover`, `Verifier` or
`VerifyingKey` type (they stay `UOL-TYPE-002`): a proof comes from outside.
The Groth16 test proof was made by UOL's own test prover, not by snarkjs, so
snarkjs's BLS12-381 output is matched by its documented format and not yet by
one of its files. No PLONK, FFLONK or STARK; no blob-level KZG
(`verify_blob_kzg_proof`, batches, computing a commitment from a blob), which
needs the setup's 4,096 G1 points; no check that a declared setup is the
ceremony's (that is the program's declaration to make). `bls12_381` is checked
against Ethereum's vectors, not audited, and its pairing is not a precompile's:
nothing here has run against EIP-2537 or the point-evaluation precompile
(0x0a) on a node.

## 139. A Java target, the first on the JVM

**What was missing.** Requirement 6 asks for Kotlin among the targets, and
`--target kotlin` is refused by name (`UOL-CODEGEN-030`) because there is no
Kotlin toolchain here to run a backend with (section 30). A JDK is here:
`javac` and `java` are on the machine and on GitHub's Ubuntu runners. So the
JVM half of the work can be done and run, in the JVM's own language, while the
Kotlin half waits for its toolchain.

**What this build does.** `uol build prog.uol --target java --out prog.java`
writes one Java source file declaring `final class UolProgram`, which imports
nothing outside `java.*` and builds with `javac -Xlint:all` without a warning;
`java -cp DIR UolProgram` runs it, or `java prog.java` from JDK 11, and the
class is package-private so the file may have any name. It is the Rust target
(section 124) carried over: a prelude defines the interpreter's value (`Null`,
`Int` as a `long`, `Float` as a `double`, `Bool`, `Str`, `List`, `Map` in its
order with duplicate keys kept) and every operation on it as `interp.rs`
defines it, with the same codes, messages, hints and lines. An Int past 64 bits
is refused (`Math.addExact`, `subtractExact`, `multiplyExact`, and `MIN / -1`
checked by hand: `UOL-RUN-015`); `/` and `%` truncate as Rust's do; a declared
type is checked where the value arrives, with messages built from the same
constants in `typing.rs` (`UOL-TYPE-003`, sections 118, 132 and 136, `Hash`,
`GenesisHash`, `Finality`, `Network`, `Amount`, `ChainId`, `FeeRate` and
`Signature` included); a function sees its own names and the program's
(section 119); `try` is Java's own `try`, so `break`, `continue` and `return`
leave it as they leave any block, and the groups in the interpreter's
`UNCATCHABLE` list are thrown on; a chain of more than 1,000 calls is
`UOL-RUN-016`, on a thread with the 1 GiB stack `uol run` uses; `range` is
refused past 1,000,000 items (`UOL-RUN-017`). A refusal at run time prints the
interpreter's line, code, message and hint on stderr, `@secret` texts scrubbed,
and the process exits 1.

**Where Java is not Rust.** The Rust target matches the interpreter by
construction, because both are Rust. Java's standard library answers
differently in five places, and the prelude does the interpreter's work itself
rather than approximate it:

- *A Float.* Rust's `f64` `Display` prints the shortest digits that read back
  as the same double, in plain notation: `0.30000000000000004`,
  `1000000000000000000000` for `1e21`, `0.0000001` for `1e-7`, `-0` for
  negative zero, `NaN`, `inf`, `-inf`, and a subnormal as a long run of zeros.
  `Double.toString` writes `1.0E21` and `-0.0`, and before JDK 19 not always
  the shortest digits. The prelude rounds the exact value
  (`new BigDecimal(d)`) to 1, 2, ... 17 significant digits, keeps the
  candidates (nearest, below, above) that `Double.parseDouble` reads back as
  the same double, takes the closest, and prints it with `toPlainString`. Two
  equally close candidates are broken away from zero, as Rust's `flt2dec`
  breaks them; nearest-even would have printed `233115890514796.12` where the
  interpreter prints `233115890514796.13`. 404,014 doubles (random bit
  patterns, random values in several ranges, every power of two from 2^-1074,
  the edge cases) printed the same as Rust prints them when the formatter was
  written, and the tests print 6,000 more through `uol run` and the JVM on
  every run.
- *A character.* The interpreter's `len`, indexing and `for` over a Str count
  Unicode scalar values (`chars()`); a Java `String` counts UTF-16 units, so an
  emoji would be two. The prelude walks code points. Two texts compare by code
  point, as Rust compares their UTF-8 bytes, where `String.compareTo` would put
  U+FFFF after an emoji.
- *`int()`.* Rust's `trim` removes the Unicode `White_Space` characters
  (no-break space included, U+001C excluded) and `parse::<i64>` takes an
  optional sign and ASCII digits. `String.strip` trims other characters and
  `Long.parseLong` reads Arabic-Indic and other digits. The prelude writes both
  out.
- *A text in a message.* `int("x")` refuses with the text quoted by Rust's
  `{:?}`, which escapes control characters, combining marks and every
  character Rust does not consider printable as `\u{301}`. The table of what
  to escape is taken, when the file is built, from the interpreter's own
  standard library (`char::escape_debug`, which a unit test compares with
  `{:?}` on a `str`), as ranges of code points.
- *Output.* `System.out` encodes with the JVM's default charset; the prelude
  writes UTF-8 bytes to the file descriptors itself.

**What the JVM cannot hold, and the new code.** A JVM method holds 64 KiB of
bytecode, a class 65,535 constants, and `javac` parses a file recursively, so
a few hundred nested calls overflow its own stack (300 did, on this machine's
JDK 21 with its default stack). The build does not leave those to fail in
`javac`: top-level statements are spread over methods of about 20,000
characters (every statement takes fewer bytes of bytecode than characters of
Java, so that bound is safe); an expression deeper than 40 is written one step
per statement, each step in a temporary, in the interpreter's order (the call
check before a call's arguments, the right side of `and` and `or` only when the
left lets it); and what is still past a limit is refused with
`UOL-CODEGEN-037`: a statement or a function of more than 50,000 characters of
Java, more than 60,000 constants, or blocks nested more than 200 deep. Every
other refusal is the Rust target's, by its code: a node or a model
(`UOL-CODEGEN-001`), a builtin that needs the sidecar, a node or a key
(`-002`), an agent, `spawn`, `plan`, `act`, `send`, `receive` or `schedule`
(`-003`), a secure zone, a `@zone(secure)` function or entropy (`-004`), `mode
sign` (`-005`), `budget` (`-006`), the interpreter's nesting across calls
(`-035`), and `Address[chain]` (`-036`), whose address rules no compiled target
carries.

**The proofs.** `tests/test_java_target.py` builds every example and every
refused example with both the Rust and the Java target: Java compiles exactly
what Rust compiles, refuses the rest by Rust's code, and prints, writes to
stderr and exits as `uol run` does; it then compares stdout, stderr and the
exit status for arithmetic, floats at their edges, texts with accents, emoji
and Arabic, `int()` on each kind of whitespace and digit, each overflow, a
recursion 999 and 1,000 deep and one caught, `try` with jumps out of it,
scoping, a 200-term sum and a 120-deep expression, every runtime refusal, every
declared type that refuses and some that fit, an `@secret` text kept out of a
refusal, and a program of 6,000 statements. `tests/test_conformance_runtime.py`
runs the smallest program for each runtime refusal, every example and every
refused example through it beside C, JavaScript and Rust, stderr compared byte
for byte. `fuzz/run.py` runs every generated program through it, with a `javac`
warning and any difference on stderr counted as divergences: 500 cases on seed
7 and 500 on seed 11 found none. The JDK on GitHub's Ubuntu runners is the one
CI uses; where there is none, the tests skip and the sweep leaves the target
out and says so.

**What it is not.** Kotlin: `--target kotlin` is still `UOL-CODEGEN-030`, and
requirement 6 does not move for this (`progress.md`), because the
specification lists Kotlin, not Java, and a JVM file nobody wrote in Kotlin is
not a Kotlin backend. What it does give a Kotlin backend is the part that is
the same on the JVM: the values, their formatting and the limits, already
matched with the interpreter and run in CI. Nor is it Android: the class runs
on a JVM and has not been run on ART. A wallet still does not run here:
everything that touches a node, a key or the sidecar is refused, as in every
compiled target, and `--exports` stays JavaScript's (`UOL-BIND-006`). The
fuzz harness and the tests remove `JAVA_TOOL_OPTIONS` and its siblings from the
JVM's environment, because a JVM that finds one writes a "Picked up" line to
stderr, which a program's own refusal cannot be told apart from by bytes alone.

## 140. An OCI target: the Rust target's static executable in a reproducible image

**What was missing.** Requirement 6 lists OCI among the targets (section 4),
and `--target oci` answered `UOL-CODEGEN-000`, an unknown target.

**What this build does.** `uol build prog.uol --target oci --out DIR` compiles
the program with the Rust target (section 124), links the file with the
machine's own `rustc` into a static Linux executable, and writes an OCI image
layout as the image specification v1.1 defines it: `oci-layout`, `index.json`
and `blobs/sha256/`, holding an image manifest, an image config whose
`Entrypoint` is `["/uol-program"]`, and one gzip'd tar layer that holds the
executable alone, at `/uol-program`, mode 0755, owned by 0. The config runs it
as user 65534 (nobody), because the program reads and writes no file, from
`/`. `--out FILE.tar` writes the same layout as one tar with Docker's
`manifest.json` beside it, the form `docker load` reads; the image is named
`uol-program:latest`. Nothing in the image but the executable: no shell, no C
library, no certificate store.

**Static, and how.** This machine's `rustc` (1.97.0) has one target installed,
`x86_64-unknown-linux-gnu`; `x86_64-unknown-linux-musl` is not, and installing
it would be a download. The host's own target with `-C
target-feature=+crt-static` links glibc's static library into a static-pie
executable that starts with no loader: the build checks the ELF has no
`PT_INTERP` header and refuses it otherwise, and the tests run it in a root
that holds nothing else (`chroot` into the extracted layer) and in Docker.
Using the host target always, rather than musl where it happens to be
installed, keeps one program at one digest on every machine with the same
`rustc`. The program the Rust target emits uses the standard library alone and
no name resolution, so glibc's caveats for static linking (NSS, `dlopen`) do
not reach it. The link needs `libc.a` (`libc6-dev` on Debian and Ubuntu, which
GitHub's runners have).

**Reproducible, and how.** `rustc` runs on a file always named `main.rs`,
under the crate name `uol_program`, in a fresh temporary directory remapped to
`/uol` (`--remap-path-prefix`), with no symbols and no debug information
(`-C strip=symbols -C debuginfo=0`), so neither the program's path nor the
build's appears in the executable; the directory is removed afterwards. The
layer's tar and the layout's tar are POSIX ustar with entries sorted, owners 0
with no names, and every mtime 0, or `SOURCE_DATE_EPOCH` when it is set; the
config's `created` is the same epoch in RFC 3339. Every JSON file is written
with its keys sorted and no whitespace. The gzip header has no name, no time
and the OS "unknown". `examples/pure.uol` built from the repository, from a
copy under another name in another directory, and with another `TMPDIR`,
`HOME` and locale gave the same manifest,
`sha256:ca547eb6cdbdf5ee4b71b76292645815f881f9606e407637bc4d20793335f62b`,
and every blob byte for byte; with `SOURCE_DATE_EPOCH=1798416000` it gave
`sha256:c28018504448307b5439a35e1f46a8f32b928dd37f564efb944dbfcbb4c9c446`, the
executable unchanged. The claim is the one specification 1.1 makes of any
build (`progress.md`): the same digests for the same program, the same `rustc`
and the same architecture. Another `rustc` emits other code, so the manifest
and the config name it (`io.github.simomistralii.uol.rustc`), beside the UOL
version and the SHA-256 of the program's source; no annotation carries a path,
a host name, a user or a time other than the epoch. A second machine with the
same `rustc` was not available to build on; the tests vary everything a second
machine would vary that does not change the toolchain.

**No dependency.** The workspace has no tar or gzip crate, and this target adds
none. `uol_core::oci` writes the ustar headers, the CRC-32, and a gzip member
whose deflate stream is stored blocks of at most 65,535 bytes (RFC 1951,
section 3.2.4): valid gzip that every reader takes, compressing nothing, so
the layer is the executable plus at most 2 KiB of tar headers and padding,
5 bytes per 64 KiB and 18 bytes of gzip (1,415,296 bytes for `examples/pure.uol`,
whose executable is 1,413,552). `gzip -9` would make that layer 636,425 bytes; a
compressor is not written here, because a smaller layer is not what the
specification asks and a compressor of our own is more code to trust.

**What it refuses.** What the Rust target refuses, by the same codes, before
anything is linked. `--target oci` with no `--out` is `UOL-CODEGEN-014`, as for
WebAssembly. One code is new, `UOL-CODEGEN-038`, for what the machine cannot
do, each with its own message: no `rustc` on `PATH`; a host other than x86_64
or aarch64 Linux (the image is built for the host's architecture; there is no
cross build and no index of several platforms); a link that fails, with the
end of `rustc`'s output and the package that holds `libc.a`; an executable that
still asks for a dynamic loader; an `--out` directory that already holds files,
which is not written over; and a `SOURCE_DATE_EPOCH` that is not a number of
seconds a ustar header can hold.

**The proofs.** `crates/uol-core/src/oci.rs` tests the CRC-32 against its check
values, reads its own gzip back across block boundaries with an independent
reader, checks a tar header field by field and its checksum, the canonical
JSON, the RFC 3339 dates, the ELF check, and that a layout's blobs are named by
their digests and agree with each other. `tests/test_oci_target.py` checks the
layout with Python's `json`, `gzip` and `tarfile`: every digest and size, the
media types, the canonical JSON, the diff ID against the decompressed layer,
the one entry of the layer; builds the same program twice from different
places and compares every byte; builds every example and every refused example
with the Rust and the OCI target, which refuse the same programs by the same
codes; runs the executable from the layer and compares stdout, stderr and the
exit status with `uol run` (a recursion 999 deep, a refusal, an overflow,
accents and emoji); runs it alone in an empty root as user 65534; and, when a
Docker daemon is reachable, loads the tar and runs the image with `--pull never
--network none`, compared with `uol run` the same way. Docker 29.10.1 loaded it
as `uol-program:latest` and ran it here; the test is skipped where no daemon
answers, and nothing is ever pulled.

**What it is not.** Not a wallet in a container: everything that touches a
node, a key or the sidecar is refused, as in every compiled target, so the
image has no network to want. Not a multi-platform image: one architecture,
the host's, and only x86_64 has been built and run. Not Kotlin or Swift, which
are still refused by name. No base image is used or pulled; a program that
needed one (certificates, a time zone database) is not one this target
compiles.
