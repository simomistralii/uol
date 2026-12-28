# The differential sweep

UOL's promise is that a program behaves the same way however it is run. The
hand-written tests check the cases someone thought of; the sweep checks the ones
nobody did. It found nine divergences on its first afternoon as a table of
examples, and the generator exists so the next one fails a build instead of being
found by reading.

## How it works

`fuzz/generate.py` builds a program from a seeded random source, inside the
fragment with no chain, no key and no socket, so every program runs everywhere:
the interpreter, the C binary, node, the binary `rustc` builds from the Rust
target and the class `javac` builds from the Java target. Programs terminate by
construction - loops carry a literal bound, there is no recursion and no input -
and they print as they go, so a difference shows up in the output.

`fuzz/run.py` runs each program five ways and calls it a divergence when:

- a target refuses to build it and names no code;
- a target's exit status differs from the interpreter's;
- a target's output differs from the interpreter's;
- a target fails with a different code than the interpreter;
- the generated Rust does not build with `rustc`, or builds with a warning;
- the generated Java does not build with `javac -Xlint:all`, or builds with a
  warning, or its stderr is not the interpreter's, byte for byte.

The Java target needs a JDK. Where `javac` or `java` is missing it is left out
of the run, which says so on stderr, and `fuzz/report.json` lists the targets
that ran.

A target that refuses to build a program is not a divergence, provided it names a
code: a target that cannot express something must say so, never answer
differently. That is the same rule the conformance tables apply.

## When it finds one

The case is shrunk by removing one line at a time for as long as the divergence
survives, and the smallest version is written to `fuzz/cases/` and listed in
`fuzz/report.json` with its seed, so it reproduces exactly:

```console
$ python3 fuzz/run.py --cases 2000 --seed 7
```

Every file in `fuzz/cases/` is checked on every push: it either still diverges
and is listed in `fuzz/known.json`, or it was fixed and now has to agree across the
targets. A case cannot quietly stop being either.

A case is kept per root cause, not per hit: the first campaign that found
`str()` of an integer emitting a call to a helper the target never emitted produced
fifteen shrunk programs, and keeping all of them would be fifteen copies of one bug.
The two that are left are the smallest one and one that also carries a loop, because
they fail at different points in the generated file.

A finding that is understood but not yet fixed goes in `fuzz/known.json` with a
reason, keyed by the signature of the shrunk program and the target. Anything not
listed there fails the run. The list is meant to stay short; it is the same
convention `sec-lab` uses for its own findings, so the two repositories report the
same way.

## What runs when

| where | cases | seed |
| --- | --- | --- |
| every push (`tests/test_fuzz.py`) | 40 | 0 |
| weekly (`.github/workflows/fuzz.yml`) | 1500 | the run number |

The sweep is not the same depth as a coverage-guided fuzzer: each case here
costs a few processes per target (a build, a compile where there is one, and two
runs), so the numbers stay honest rather than ambitious. What it does have is
the property that matters: a case that disagrees with the interpreter can never
pass unnoticed. The coverage-guided fuzzer is the next section; it runs inside
one process and checks other properties.

## The parsers

The sweep above checks programs. `fuzz/parsers.py` checks the code that reads
what comes from outside: PSBTs, Bitcoin transactions, merkle blocks, RLP and
trie nodes, EVM bytecode, addresses, mnemonics, ABI data, and FROST share
files, key generation files and PSBT fields. Each one gets seeded
mutations of a valid sample and generated inputs that pass the first check, and
must either read the input or refuse it with a `ValueError`. A crash prints the
parser, the seed, the case number and the input in hex:

```console
$ python3 fuzz/parsers.py --cases 20000 --seed 7
```

What it found and what it measured is in
[`deviations.md`](deviations.md#55-parser-fuzzing-every-reader-of-outside-bytes-reads-or-refuses).

## Coverage-guided, in Rust

`fuzz/parsers.py` mutates blindly: it never learns which inputs reached new
code. `tools/covfuzz.py` does, for UOL's Rust readers of input it did not write.
It builds `crates/uol-covfuzz` into `target/covfuzz` with LLVM's
SanitizerCoverage, on stable rustc and with no fuzzing library (the flags go to
UOL's own crates only, through a rustc wrapper; the shipped binaries are never
instrumented), and runs a loop of its own: a corpus, a havoc mutator, a
dictionary of the grammar's tokens and of the constants the code compared the
input with, and an input kept when it reaches a counter or a hit count never
seen before.

```console
$ python3 tools/covfuzz.py --seconds 60                 # build, replay fuzz/crashes/, fuzz all 13 targets
$ python3 tools/covfuzz.py --targets fmt,lsp --seconds 300
$ python3 tools/covfuzz.py --compare --seconds 180      # each target guided, then blind
```

The targets: the lexer and parser (`parse`), the parser with the checks
(`analyze`), `uol fmt`'s round trip (`fmt`: what is printed parses back to the
same program, keeps every comment, and prints the same again), the language
server (`lsp`, a whole session of framed messages), the debug adapter (`dap`, a
whole session of framed requests driving a fixed program), the C ABI (`abi`), addresses
(`address`), `nodes.toml` (`nodes`), derivation paths, hex, BIP-39 phrases and
SLIP-39 shares (`signer-text`), SLIP-39 combination (`slip39`), one request of
`uol-signer`'s protocol (`signer`), post-quantum boxes and vault keys (`pqbox`),
and Ethereum's light client fed a beacon node's JSON (`beacon`). A panic, an
abort, a stack overflow, an allocation over 512 MB, a resident size over 2 GB
and an input that runs over 3 seconds are findings; each is minimised and saved
in `fuzz/crashes/<target>/` beside a `.txt` that says what it does.

Every input saved there must pass now: `--replay` runs them, the weekly job
runs them before it fuzzes, and the fixes have tests of their own
(`crates/uol-core/tests/conformance.rs` for the formatter, `tests/test_lsp.py`
for the server). A finding that is understood and kept goes in
`fuzz/crashes/known.json` with its reason; that file is empty.

| where | what |
| --- | --- |
| every push (`tests/test_covfuzz.py`) | which crates the wrapper instruments, and that `fuzz/crashes/` is in order; no build |
| `UOL_COVFUZZ=1` (`tests/test_covfuzz.py`) | the instrumented build, every saved input replayed, 2 seconds per target |
| weekly (`.github/workflows/fuzz.yml`) | the same, then 4 minutes per target, the run number as the seed |

What it found, what it measured against the blind baseline and what it cannot
do is in
[`deviations.md`](deviations.md#131-coverage-guided-fuzzing-on-stable-rust-with-no-fuzzing-library).
