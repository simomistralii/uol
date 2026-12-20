# Deviations from the specification, and why

Every place this build departs from the UOL specification the project was given.
None of these are silent: each one is also visible in the README or in the code.

## 1. The labs are not wired in; the sidecar implements the primitives itself

The specification says the existing repositories become stdlib backends:
`np-lab` for algorithmic foundations, `ecdlp-lab` for curve primitives,
`hd-wallet-lab` for derivation, `chainlab` for nodes, `watchlab` for read-only
watch, `curvecheck` for curve audit.

**What happened.** Those repositories were not reachable from the environment
this was built in, so `sidecar/uol_crypto.py`, `sidecar/uol_rpc.py` and
`sidecar/uol_audit.py` implement BIP-39/32/44/84, SLIP-0010, secp256k1,
ed25519, keccak-256, RIPEMD-160, base58, bech32, EIP-55, the node client and the
curve audit directly, in the Python standard library.

**Why it is acceptable for Phase 1.** The sidecar's method names are the seam:
`wallet.derive`, `crypto.sign`, `node.balance`, `node.watch`, `audit.curve`,
`node.probe`. Wiring a lab in means implementing those methods against it; no
language feature, no AST node and no program changes.

**What it costs.** Two implementations of the same derivation exist until the
swap happens, and the README says so. The vectors that guard the swap are
published ones (BIP-39, BIP-32, BIP-84, SLIP-0010, RFC 8032), so a replacement
can be checked against the same tests.

## 2. `broadcast` signs and refuses to send

The specification lists `broadcast(node, tx)` as a Phase 1 primitive. This build
parses it, type-checks it, requires the argument to be a local signature, and
then returns:

```
broadcast: false
reason: Phase 1 signs locally and does not assemble or transmit raw transactions; transmission is Phase 2
```

Building a correct raw transaction per chain (EVM RLP with EIP-1559 fields,
Bitcoin PSBT, Solana message compilation) is a large piece of work whose failure
mode is losing money. Shipping a stub that printed "sent" would be worse than
not shipping it, so the refusal is explicit and the check that matters (signed
locally, in this program) is real.

## 3. No PCC at all

The specification's Phase 3 introduces `certify` and `verify`. They do not exist
here, not even as stubs. A `certify` that returned a proof-shaped object would
be the single most misleading thing this repository could contain.

## 4. Code generation is absent

WASM/JS, Kotlin, Swift, C and OCI backends are Phase 2 and Phase 5 work. The
interpreter is the only execution path.

## 5. Call targets must be names

`postfix` calls resolve a plain identifier: `derive(...)`, `myfn(...)`. Calling a
value returned by an expression (`get_wallet().address(...)`) is rejected with
`UOL-PARSE-007` and a hint. Method-call syntax needs a receiver model that the
Phase 1 type system does not have.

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
