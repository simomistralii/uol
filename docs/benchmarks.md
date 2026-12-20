# Benchmarks: the 2x claim, measured

The requirement this comes from is in the owner's words: **native output stays
within 2x of hand-written code**. Until this page existed, nothing in the
repository measured it, which made it the one promise in the specification a
reader could not check.

It holds, with room: the worst case here is **1.07x**.

## What was measured

Three workloads, each written three ways: in UOL compiled to C, in UOL compiled to
JavaScript, and by hand in C and JavaScript. The hand-written programs are the
ones a person would write for the same job, not deliberately slow ones, and each
pair computes the same answer, which `tests/test_benchmarks.py` requires on every
push.

| benchmark | what it does | why it is here |
| --- | --- | --- |
| `collatz` | total steps of the Collatz sequence for 1..2,000,000 | integer arithmetic and branches, the shape most wallet code has |
| `primes` | primes below 2,000,000 by trial division | integer division and modulus, where a compiled target shows its cost |
| `sqrt` | Newton's method over 1..20,000,000, accumulated | float arithmetic, where the language's rules and the target's formatting both matter |

Each program runs once per measurement, whole process, including start-up,
because that is what a user feels. The reported time is the median of five runs;
`benchmarks/run.py --runs N` changes that.

## The numbers

```
machine: Linux-7.3.4-x86_64-with-glibc2.35 x86_64, python 3.10.12
compiler: cc -O2 -std=c11
runs: 5, median reported, whole process including start-up

benchmark target      uol (s)   hand (s)    ratio
-------------------------------------------------
collatz   c             0.408      0.405    1.01x
collatz   js            3.062      2.990    1.02x
primes    c             0.527      0.527    1.00x
primes    js            0.388      0.363    1.07x
sqrt      c             0.239      0.238    1.00x
sqrt      js            0.471      0.441    1.07x

worst ratio: 1.07x (the spec's claim is 2x)
```

A second run with three repeats moved every ratio by at most 0.01x, so the
figures are stable on this machine rather than a lucky sample.

Read the JavaScript rows with the workload in mind: `collatz` is three seconds in
both, because the work is integer arithmetic in a language with one number type,
and UOL's JavaScript is within 2% of hand-written JavaScript doing the same thing.
That is the target being compared with itself, which is the point: the claim is
about the generated code, not about JavaScript being fast.

## Re-running it

```console
$ cargo build --release
$ python3 benchmarks/run.py            # or --runs 10 for a steadier median
```

The script builds all four forms of each benchmark, checks that the answers agree,
times them and prints the table. Nothing is cached and nothing is tuned per run:
the numbers above come from that command.

## What this does not prove

- **Not the interpreter.** These are compiled targets. `uol run` interprets, and
  it is much slower; that is why the C and JavaScript targets exist.
- **Not allocation-heavy code.** The C target's strings and lists come from a
  fixed arena, and there is no benchmark for a program that builds and discards
  text, because the arena is not a general allocator and the comparison would not
  be honest.
- **Not a wallet's real workload.** There is no benchmark of signing, derivation
  or node calls: those are dominated by the sidecar and the network, and this
  claim is about compiled code.
- **Not one machine's numbers generalised.** Three workloads on one machine is
  evidence for the claim, not a survey. Re-run it on yours; the script is the
  same.
- **Not start-up-insensitive.** Every measurement includes process start-up, which
  is the honest choice for a command-line program and unkind to very short
  workloads. All three here are long enough (0.24 s at the shortest) that
  start-up is noise.

## A bug the benchmark found

Building `sqrt` for the first time failed to compile: `int(2.9)` emitted a call to
`__uol_int_of_double`, and that helper lived in the block that is emitted for
strings. A program that converted a float and built no string got the call without
the function, which is an implicit declaration and a link error. It is fixed (the
helper has its own block now), and `examples/c.uol` and the benchmark both compile
under `-Wall -Wextra -Werror`, which is what would have caught it earlier.
