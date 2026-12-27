# The differential sweep

UOL's promise is that a program behaves the same way however it is run. The
hand-written tests check the cases someone thought of; the sweep checks the ones
nobody did. It found nine divergences on its first afternoon as a table of
examples, and the generator exists so the next one fails a build instead of being
found by reading.

## How it works

`fuzz/generate.py` builds a program from a seeded random source, inside the
fragment with no chain, no key and no socket, so every program runs everywhere:
the interpreter, the C binary, node and the binary `rustc` builds from the Rust
target. Programs terminate by
construction - loops carry a literal bound, there is no recursion and no input -
and they print as they go, so a difference shows up in the output.

`fuzz/run.py` runs each program four ways and calls it a divergence when:

- a target refuses to build it and names no code;
- a target's exit status differs from the interpreter's;
- a target's output differs from the interpreter's;
- a target fails with a different code than the interpreter;
- the generated Rust does not build with `rustc`, or builds with a warning.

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

The weekly campaign is not the same depth as a coverage-guided fuzzer: `sec-lab`
fuzzes Python APIs in-process and gets coverage feedback, while each case here
costs a few processes per target (a build, a compile where there is one, and two
runs), so the numbers stay honest rather
than ambitious. What it does have is the property that matters: a case that
disagrees with the interpreter can never pass unnoticed.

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
