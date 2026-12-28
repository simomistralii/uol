# UOL specification: addendum of 20 December 2026

This file records the requirements added after Phase 1 shipped. The tokens in
section 2 are the project owner's own wording and are contract. Section 3 lists
syntax this build had to design because the requirement named a concept but not
a spelling; those are marked **designed-not-specified** and the owner's later
wording wins.

Section 1 of the original specification stays in `docs/phase0-spec.md`.

## 1. Why this addendum exists

Phase 1 proved the language works across human languages and talks to nodes.
The addendum makes the *safety* properties part of the type system and the
compiler instead of a matter of programmer discipline: a program states what it
is allowed to do, secrets are marked and cannot flow into control flow, entropy
has to be declared, and everything the runtime returns carries its finality and
its network.

## 2. Requirements, in the owner's words

> Annotations and zones: `@secret`, `@capability(wallet.sign)`, `@zone(secure)`.
> `@secret` is mandatory for any sensitive value, and the compiler rejects any
> access to a `@secret` value inside a conditional branch or an array index.

> Modes: `read | sign | audit`. A program declares its mode; the compiler
> rejects any primitive outside that mode, so broadcast is illegal in read and
> the network is illegal in audit.

> Entropy: `EntropySource.hardware()`, `EntropySource.seed_file(path)`,
> `EntropySource.deterministic(seed)` which must be marked `@test-only`. No
> implicit `os.urandom` or `/dev/urandom` anywhere, and key generation without a
> declared source fails to compile.

> Finality and network: `Finality` is `unfinalized | finalized | rooted`.
> `Chain.network` is `mainnet | testnet | regtest | devnet`, and it is a
> first-class selector, not a string.

> `KeyHandle`: opaque, never serialisable, never importable, pointing at a
> device. The spec forbids `sign(KeyHandle.software_export())` under
> `--secure-mode`.

> Other named tokens: `threshold(k, n, participants)` for MuSig2 and FROST;
> `circuit proof_of_reserves { ... }` as an embedded DSL for ZK circuits;
> `AuditLog.export()` producing a tamper-evident hash-chained file; and the CLI
> flags `--strict-pqc`, `--require-proof`, `--reproducible`, `--airgap`,
> `--fuzz`, `--lang`, `--locale`.

> Type names he requires as first class: `PSBT`, `TxBuilder`, `FeeRate`,
> `GasEstimate`, `ComputeBudget`, `MerkleProof`, `Header`, `SPVProof`,
> `InclusionProof`, `ChainId`, `GenesisHash`, `Fork`, `ForkPoint`,
> `ThresholdSignature`, `MuSigNonce`, `FROSTNonce`, `ShamirShare`, `ZKProof`,
> `Circuit`, `Witness`, `Prover`, `Verifier`, `VerifyingKey`, `EntropySource`,
> `CSPRNG`, `Seed`, `Capability`, `SecureZone`, `KeyHandle`, `AuditLog`,
> `SignedPackage`, `SBOM`, `Provenance`, `Reorg`, `Finality`, `SyncState`,
> `NodeHealth`.

> Types you do not implement must still exist as documented refusals with an
> error code, not as missing names that make a program fail to parse with a
> confusing message.

## 3. What this build decides, and how it is marked

**designed-not-specified**: the owner named the concept; the spelling below is
this build's, chosen to fit the existing grammar, and is written down here so it
can be argued with rather than discovered.

| requirement | spelling in this build | status |
| --- | --- | --- |
| execution mode | `mode read` / `mode sign` / `mode audit` as the first statement | implemented |
| annotation | `@secret let x = ...` and `@secret fn f(...)` | implemented; scope of enforcement in `docs/deviations.md` |
| capability | `@capability(net.read, wallet.sign) fn f(...)` or before `agent`; nine names, `@capability()` for none | implemented, checked statically through calls and at run time (`docs/deviations.md` section 134) |
| zone | `@zone(secure) fn f(...)`: its body is a secure zone, called only from one | implemented (`docs/deviations.md` section 134) |
| entropy source | `entropy hardware` / `entropy seed_file("...")` / `@test-only entropy deterministic("...")` | implemented |
| network selector | `network testnet` on a node, and a `Network` type on results | in progress |
| finality | `Finality` value on every returned block, header and transaction | done for node reads |
| key handle | `key_handle("device", "label")`, opaque and non-serialisable | implemented; no device adapter yet |

## 4. Mode semantics

A program that does not declare a mode is refused (`UOL-MODE-001`). An unknown
mode is refused (`UOL-MODE-002`). A builtin outside the declared mode is refused
(`UOL-MODE-003`).

| mode | may read the network | may sign | may broadcast |
| --- | --- | --- | --- |
| `read` | yes | no | no |
| `sign` | yes | yes | yes |
| `audit` | no | no | no |

`audit` exists so a program that inspects keys, curves and proofs can be run on
a machine with no network at all, and so that "this program cannot move money"
is a property a reader can check by reading one line.

## 5. Type names

Every name in the owner's list is recognised by the type checker, on a `let`,
a parameter and a function's result alike. The value types (`Int`, `Float`,
`Str`, `Bool`, `List`, `Map`, `Node`) are enforced where a value is bound: a
`let`, a later assignment to it, each argument of a call and what a function
returns, including a function with a declared result that ends without a
`return`. A value of another type is refused with `UOL-TYPE-003`; an Int given
to a `Float` widens, as arithmetic does. `Hash`, `GenesisHash`, `Finality`,
`Network` and `Amount` are checked the same way, and their contents too: 32
bytes of hex, a finality word, a known network, an amount that is not negative
and never a Float (`docs/deviations.md` section 132). So are `ChainId` (a chain
key a node may name), `Signature` (the map `sign` returns, by its shape),
`FeeRate` (a value with one of five units, never a bare number) and
`Address[chain]`, an address bound to a chain and checked by that chain's
address rules (section 136). The nominal types (a bare `Address`,
`PublicKey`, ...) name what a value is for; the builtins that take one check its
contents. Types that are recognised but not implemented are refused
with `UOL-TYPE-002`, whose message says the type exists in the specification and
is not implemented in this build. `uol types` prints the two lists.

## 5b. Numbers: int and float (designed-not-specified)

UOL has two number types and one rule about mixing them, decided deliberately
rather than inherited from the first interpreter:

* **Arithmetic widens.** `Int op Float` is `Float`, for `+ - * / %`. `1 + 2.5` is
  `3.5` and `7.0 / 2` is `3.5`.
* **Two ints stay integers.** `7 / 2` is `3` and `7 % 3` is `1`. Integer division
  truncates toward zero, and division or modulo by zero is `UOL-RUN-013`.
* **An Int is 64 bits, and it never wraps.** A result outside
  -9223372036854775808 to 9223372036854775807 is refused with `UOL-RUN-015`, on
  every target (deviations section 115): a sum of amounts that wrapped would come
  back negative. Amounts larger than that, such as wei, are strings of digits.
* **Comparisons compare numerically across the two.** `1 == 1.0` is `true`,
  `1.5 > 1` is `true`. Comparisons are not a place to be clever: a number is a
  number.
* **Strings compare with strings, and only with strings.** `"a" < "b"` is `true`;
  `1 == "1"` is `false`, because two values of different types are never equal.
* **What has no meaning is refused**, with `UOL-RUN-014`: `true + 1`, `"a" - 1`,
  `true < false`. Refusing is not the same as being unhelpful: it is the
  difference between a language and a shrug.

Printing follows section 7b, so `0.5 + 0.5` prints `1` while `type()` still says
`Float`.

A compiled target has to reach the same answers. C can, because it has both
types. JavaScript cannot tell `7.0` from `7` at run time, so the JavaScript
target decides integer versus float division from the inferred type of each side
(`crates/uol-core/src/typing.rs`); if the source does not settle both types, it
refuses with `UOL-CODEGEN-027` rather than guessing. WebAssembly compiles
integers only, so a float is refused there by code.

## 5c. Performance: within 2x of hand-written code (measured)

The requirement, in the owner's words: **native output stays within 2x of
hand-written code**. It is now measured rather than asserted:
[`benchmarks.md`](benchmarks.md) has the workloads, the source of every variant,
the numbers and the command to re-run them.

On the machine that wrote this page, three workloads (integer branches, integer
division, float arithmetic) compiled through the C target run at **1.00x to 1.01x**
of hand-written C, and through the JavaScript target at **1.02x to 1.07x** of
hand-written JavaScript. The worst case is 1.07x against a 2x ceiling.

What the measurement covers and what it does not is written on that page rather
than summarised here, because a benchmark summarised is a benchmark overstated.

## 6. The escape hatch: `raw_rpc(node, method, params)` (designed-not-specified)

`raw_rpc` sends one JSON-RPC call to a node and returns `{result, source,
provenance}`. It exists because a language that cannot reach a method its
designers did not think of is a language people work around.

It is an **escape hatch, not a read**. Everything the compiler normally
guarantees about a call is weaker here: the method name is not checked, the
result's shape is whatever the node returns, and no finality or network field is
added by the compiler. A program that uses it is on its own about the answer,
and `docs/deviations.md` entry 29 says what that costs.

What it does not give up:

| rule | how it holds |
| --- | --- |
| it names its chain | its first argument is a node, and a node carries a chain (`UOL-NODE-001` otherwise) |
| the chain identity is checked | the call goes through the same mesh as every other read, so the node's genesis hash or chain ID is verified first |
| the egress rule holds | a hosted or public endpoint is refused before a socket opens (`SEC-001`/`SEC-002`) |
| mainnet is refused | the chain key decides, and a mainnet key is refused as everywhere else |
| `audit` has no network | `raw_rpc` is refused in `mode audit` (`UOL-MODE-003`) |
| it is visible in the audit log | every call is recorded with its chain, method and endpoints |

Spellings in the three shipped languages: `raw_rpc` (en), `rpc_brut` (fr),
`استدعاء_خام` (ar).

### 6b. What a program may ask a node (proposed, behind a flag)

RFC 0001 in [governance](https://github.com/simomistralii/governance/blob/main/rfcs/0001-node-method-allowlist.md)
proposes a per-node `allow` clause and a read-only run. Both exist in this build,
opt-in: a node with no `allow` clause is unchanged, and `--read-only` is off
unless a run asks for it. This is a proposal implemented behind a flag, not
shipped protection; `docs/deviations.md` section 34 says what it does and does not
do, and acceptance of the RFC is what flips the default.

## 7. `history(node, address, limit?)` (designed-not-specified)

`history` reads one address's history from a local indexer-lab database and
returns `{entries, coverage, bound_to, source}`. It is a **file read, not a node
call**: the node argument exists so the chain is named, and the index must be
bound to that same chain, which is checked through the indexer's own API against
registry-lab.

The database comes from `UOL_INDEXER_DB` or from the sidecar's `database`
argument; there is no guessing. `coverage` is always returned, so a window the
index does not hold is visible rather than implied. Kinds are per family, from
indexer-lab's own constants: EVM transactions and transfers, Bitcoin-family
received/spent, Solana transactions, SOL, fees, SPL and rewards.

Refusals: `UOL-HIST-001` a family indexer-lab does not index (the message names
the ones it does), `UOL-HIST-002` no database, `UOL-HIST-003` the index holds a
different chain or family, `UOL-HIST-004` mainnet, `UOL-HIST-005` indexer-lab
missing from the build, `UOL-HIST-006` an unknown kind, `UOL-HIST-007` a
malformed cursor, `UOL-HIST-008` the store rejected the query.

Spellings: `history` (en), `historique` (fr), `سجل` (ar).

## 7b. Number formatting (designed-not-specified)

`print` renders a number the same way on every target: an integer prints as an
integer (`5`), and a float prints as itself, so an integral float prints without
a trailing `.0` (`1.5 + 2.5` prints `4`, `7 / 2` prints `3` because integer
division is integer division). This is one rule for the interpreter and for any
compiled target, because a language whose output depends on which target you
chose is not one language. `type()` is unaffected and still reports `Float`,
which is a question about the value rather than about its rendering.

## 8. Code generation: `uol build --target js|wasm|c|rust|java|oci` (designed-not-specified)

`uol build <file.uol> --target js` compiles a program to an ES module that runs
under `node`. The only programs it accepts are ones with **no chain, no key and
no network**: no node declaration, no secure zone, no entropy, no agent, and no
builtin that reaches the sidecar. Everything else is refused by code, because a
backend that silently dropped a `balance(...)` call would be worse than no
backend:

| refusal | meaning |
| --- | --- |
| `UOL-CODEGEN-001` | the program declares a node: this backend has no chain |
| `UOL-CODEGEN-002` | a builtin needs the sidecar, a node or a key |
| `UOL-CODEGEN-003` | an agent or `spawn`: the sandbox is not emitted |
| `UOL-CODEGEN-004` | a secure zone or entropy: key material never reaches this backend |
| `UOL-CODEGEN-005` | `mode sign`: signing and broadcasting are not compiled |
| `UOL-CODEGEN-011` | `--target wasm`: a function without declared Int or Bool parameters and result, one that can end without `return`, or one declared inside a block |
| `UOL-CODEGEN-012` | a string, float, list, map or `for`: no memory model |
| `UOL-CODEGEN-013` | a name with no local slot |
| `UOL-CODEGEN-014` | `--target wasm` or `--target oci` without `--out`: it writes a binary or an image |
| `UOL-CODEGEN-034` | `--target js`: an Int literal past 2^53 - 1, which a JavaScript number cannot hold exactly |
| `UOL-CODEGEN-035` | `--target rust` and `--target java`: a program that could nest expressions and blocks past the interpreter's 20,000 across calls, a limit the emitted file does not count |
| `UOL-CODEGEN-037` | `--target java`: a program past what the JVM or `javac` takes: a method over 64 KiB of bytecode, a constant pool over 65,535 entries, blocks nested more than 200 deep |
| `UOL-CODEGEN-038` | `--target oci`: the machine cannot make the image: no `rustc`, a host other than x86_64 or aarch64 Linux, a link that fails or an executable that needs a dynamic loader, a non-empty `--out` directory, a `SOURCE_DATE_EPOCH` that is not a time |
| `UOL-CODEGEN-000` | an unknown target |
| `UOL-CODEGEN-030` | `--target kotlin`: named refusal, no Kotlin toolchain here to run it with |
| `UOL-CODEGEN-031` | `--target swift`: named refusal, no Swift toolchain here to run it with |
| `UOL-CODEGEN-021` | a value with no C type: a function whose return or parameter type is missing or unknown |
| `UOL-CODEGEN-022` | a construct with no C form: a float, a list, a map, string concatenation, `for`, indexing |
| `UOL-CODEGEN-023` | `break` or `continue` outside a loop |
| `UOL-CODEGEN-024` | two functions with the same name |
| `UOL-CODEGEN-025` | a value whose type does not match the binding it is given |
| `UOL-CODEGEN-026` | a call to an undeclared function, or with the wrong arguments |

The emitted module carries its own `__display`, `__truthy`, `__len` and
`__range` helpers so that `print` renders exactly as the interpreter renders it;
a test runs both and compares the output line for line.

`--target wasm` emits a real WebAssembly module for the **numeric** subset:
64-bit integers and booleans, checked arithmetic (a result that does not fit
traps where the interpreter refuses with `UOL-RUN-015`), comparisons, `and` and
`or` that short-circuit, `not`, `if`, `while` with block scoping, assignment,
`assert` (a failed assertion traps), functions and `print` of an Int through one
host import, `env.print(i64)`. A Bool is not printed (it would print `1`), and a
name keeps the type it was declared with (`UOL-CODEGEN-025`). A function declared
at the top with Int or Bool parameters and an Int or Bool result is a WebAssembly
function of i64s; functions may call each other and themselves, and a chain of
more than 1,000 calls traps where the interpreter refuses with `UOL-RUN-016`. A
function must end every path with `return` (the interpreter gives `null` to one
that falls off its end, and an i64 has no null), and it sees only its own
parameters and `let`s (`UOL-CODEGEN-013`).
The module exports `run`. Everything else is refused by code (`UOL-CODEGEN-011`
to `-014`), because strings and collections need a linear-memory model that does
not exist yet. A test instantiates the module under node and diffs its output
against the interpreter's, so the target is executed rather than described.

`--target rust` emits one Rust source file that needs only the standard library
and builds with `rustc --edition 2021 -O` without a warning. It carries the
interpreter's dynamic values in a prelude written to the interpreter's rules, so
it compiles everything the JavaScript target compiles and more: an Int and a
Float stay distinct at run time, every Int is exact to 64 bits, and a run-time
refusal prints the interpreter's line, code, message and hint. It refuses what
JavaScript refuses with the same codes, and a program whose nesting could pass
the interpreter's limit with `UOL-CODEGEN-035` (deviations section 124).

`--target java` emits one Java source file, `final class UolProgram`, that needs
only the JDK and builds with `javac -Xlint:all` without a warning (`javac -d DIR
prog.java && java -cp DIR UolProgram`, or `java prog.java` from JDK 11). It is
the Rust target carried over to the JVM, with the same prelude rules, the same
refusals, and `UOL-CODEGEN-037` for what the JVM itself cannot hold. Where
Java's library answers differently from Rust's, which the interpreter is written
in, the prelude does the interpreter's work itself: a Float prints Rust's
shortest digits, never an exponent; a Str is counted, indexed and compared by
Unicode scalar value, not UTF-16 unit; `int()` trims Rust's whitespace and reads
ASCII digits only; output is UTF-8 whatever the JVM's charset (deviations section
139). Java is not Kotlin: `--target kotlin` is still `UOL-CODEGEN-030`.

`--target oci --out DIR` builds the program with the Rust target, links it with
the local `rustc` into a static Linux executable (glibc's static library,
`+crt-static`, on the host's own x86_64 or aarch64 Linux target), and writes an
OCI image layout (image-spec v1.1: `oci-layout`, `index.json`,
`blobs/sha256/`) whose one gzip'd tar layer holds the executable alone, at
`/uol-program`, and whose config runs it as user 65534. `--out FILE.tar` writes
the same layout as one tar, with Docker's `manifest.json` beside it, which
`docker load` reads. The image is reproducible: every time in it is 0 or
`SOURCE_DATE_EPOCH`, owners are 0, entries and JSON keys are sorted, the
executable carries no path and no symbol, so the same program and the same
`rustc` give the same digests in any directory. It refuses what the Rust target
refuses, by the same codes, and with `UOL-CODEGEN-038` what the machine cannot
do: no `rustc`, a host it does not build for, a link that fails or an
executable that is not static, a non-empty `--out` directory, a
`SOURCE_DATE_EPOCH` that is not a time (deviations section 140).

`--target c` emits one C11 translation unit for a larger subset, because a C
compiler runs on the machine that builds UOL: integers (`long long`), floats
(`double`), strings (`const char *`), booleans, functions with declared parameter
and return types, `if`, `while`, `break`, `continue`, `return`, `assert` (a failed
assertion writes to stderr and exits 1) and `print`. It compiles the pure builtins
`len`, `str`, `int` and `type` on those scalars, concatenation with a string
(the interpreter's display concatenation, so `"a" + 1` is `"a1"`), and lists of
one element type with indexing and `len`. Built strings and lists live in a fixed
arena of one megabyte and a program that fills it stops with `UOL-RUN-020` rather
than writing past the end. A map, a list with no single element type
(`UOL-CODEGEN-029`), a map (a lookup answers `Null`, and C has no value that is
either a value or null), looping over a string, a node, a key, an agent and a
`mode sign` program are refused by code (`UOL-CODEGEN-022`, `-002`, `-003`,
`-004`, `-005`).

The operators follow section 5b: two ints stay integer arithmetic (`/` and `%`
with the interpreter's zero check, `UOL-RUN-013`), anything else numeric widens
to `double`, comparisons compare numerically across the two, and what has no
meaning is refused with the interpreter's own code (`UOL-RUN-014`). A float
prints through a generated formatter that reproduces spec 7b exactly: shortest
round-trip digits, positional notation, and an integral float without a
fractional part.

Two rules make the C output safe to compile rather than merely plausible. Every
UOL name is mangled (`uol_fn_add`, `n_2`), so a UOL function called `main` is not
C's `main` and a shadowed variable is a distinct C variable. And a value whose
type does not match its binding is an error (`UOL-CODEGEN-025`) rather than a
silent widening, because the interpreter would have failed on it anyway.

The test compiles `examples/c.uol` with `cc -std=c11 -Wall -Wextra -Werror`,
runs the binary, and diffs its output against the interpreter's.

## 9. Bindings: a UOL module called from another language (designed-not-specified)

A module is callable from a host language in process. The bindings load a shared
library that holds the same interpreter `uol run` uses, so the language is not
reimplemented at the boundary and the error codes are the ones UOL already uses.

The module shape is deliberately narrow: functions and top-level `let`s, no
node, no key, no sandbox, and nothing with an effect at import time. A module
that would run something when it is loaded is refused (`UOL-BIND-003`); one that
needs a chain, a key or a sandbox is refused (`UOL-BIND-004`); one whose function
reaches the sidecar is refused at the call (`UOL-BIND-005`).

The boundary converts values and refuses what has no UOL counterpart
(`UOL-BIND-001`). It does not add type checking the language does not have: a
call is checked exactly as it would be inside a UOL program, because a module
that runs under `uol run` must not fail under Python.

Two hosts are implemented. Python calls the interpreter through a C ABI, so a
call is interpreted and there is one implementation of every value. JavaScript
is `uol build --target js --exports`: an ES module that exports the module's
functions and checks argument counts with `UOL-ARITY-001`. Both are diffed
against the interpreter in CI.

See [`docs/bindings.md`](bindings.md) for the API, the ABI and the codes.
