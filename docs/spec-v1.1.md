# UOL specification v1.1: the owner's specification, corrected

Version 1.0 is the owner's original specification (in French, 20 December 2026).
Version 1.1 keeps its goal, its 27 requirements and its seven phases, and applies
the corrections listed in [`progress.md`](progress.md): what was technically wrong,
what contradicted itself, what could not be built safely as written, and what was
missing or dated. The owner approved making these corrections on 20 December 2026.

Each amendment below says what 1.0 said, what 1.1 says, and where the build
stands. Where 1.1 is silent, 1.0 holds. A French version is in
[`fr/spec-v1.1.md`](fr/spec-v1.1.md).

The licence is decided as 1.0 asks: Apache-2.0 for the compiler and its tooling,
MIT for the standard library (its backends are the MIT lab repositories). The
owner agreed on 20 December 2026; releases up to 0.2.0 stay MIT.

## The goal, restated

One language, readable by people and executable by programs, that reads, signs
and audits across Bitcoin, the EVM chains and Solana, talking only to nodes the
user names, with no third-party API.

1.1 narrows the order of work, not the goal. A small, safe core comes first:
`read`, `sign` and `audit` on the five chains, every address and transaction
checked before anything leaves the machine. Everything else (native mobile and
embedded targets, light clients, threshold signatures, zero knowledge,
post-quantum, crypto agents) is a module on top of that core, built in the order
given at the end of this page.

## Integration with the labs (amended)

| lab | role | names it really exposes |
| --- | --- | --- |
| np-lab | algorithms for attack scenarios | `cdcl`, `dpll`, `knapsack_dp` (1.0's row was cut off at `solve(sat`) |
| ecdlp-lab | curve arithmetic, toy-curve attacks | `Curve`, `Point`, `bsgs`, `pollard_rho` |
| pcc-lab | proof-carrying code | `build_certificate`, `check_certificate` |
| hd-wallet-lab | BIP-39/32, SLIP-0010 | `Wallet` |
| watchlab | read-only balances | through `watch(address, nodes)` |
| chainlab | per-chain node calls | through the sidecar |
| curvecheck | SafeCurves audit | `audit(curve)` |
| rpc-mesh | fallback and quorum across nodes | `quorum(node, method, params)` |
| registry-lab | pinned chain and token registry | read by rpc-mesh |
| indexer-lab | local history and token discovery | `history(node, address)` |
| orchestra-lab | runs labs together | used by the agents sandbox |
| walletlab, explorerlab | the Phase 2 interfaces | not yet driven by UOL |

**Amendment 0.1.** 1.0 asked for static linking of the labs. The labs are Python,
the host is Rust. In 1.1 the labs are **test oracles and references**: UOL's
answers are checked against them in CI. Production cryptography comes from audited
Rust crates (`k256`, `ed25519-dalek`, `bitcoin`, `solana-sdk`), as requirement 23
already asks.

## Requirements: what changes

**§1 Multilingual syntax.** "Any human language" becomes a closed set, English,
French and Arabic, extended by RFC; each new language needs its own keyword
table and collision check. The 1.0 example is corrected so every operator takes
its key, chain and node; this line passes `uol check` in French and, with the
English keywords, in English:
`si solde(n, adresse) > 0 alors diffuser(n, signer(cle, "eth-devnet", tx)) fin`.
*Built:* identical AST in EN/FR/AR, code-switching, `--locale fr|ar`.

**§2 Human and AI execution.** LLM, vision, audio and video primitives "without
an external library" need a model runtime, and a hosted model breaks the
no-third-party rule. In 1.1 a model is **local and declared like a node**, and is
a later module.

**§3 Types and operators.** `Finality` becomes
`pending | confirmed(n) | safe | finalized` (`rooted` is Solana's word only).
*Built* as `finality_detail` on every balance, beside the old field.
`sign(key, tx)` and `broadcast(node, tx)` are the canonical spellings; dotted
constructors (`Node.rpc`, `Wallet.from_mnemonic`) are sugar for them (issue #6).
*Built:* the parser reads `Node.rpc(url)`, `EntropySource.hardware()` (and
`seed_file`, `deterministic`), `Wallet.from_mnemonic(phrase, chain)` and
`KeyHandle.software_export(handle)` as `node n = rpc(url)`, `entropy hardware`,
`derive(phrase, chain)` and `software_export(handle)`, in EN/FR/AR, with an
identical AST; `uol fmt` prints the canonical spelling. `Finality`, `Network`,
`Hash`, `GenesisHash` and `Amount` are declared types whose contents are
checked (deviations section 132), and so are `ChainId`, `Signature`, `FeeRate`
and `Address[chain]`, an address bound to a chain (section 136).

**§4 Multi-chain.**
- Solana's write method is `sendTransaction` with a base64 transaction (1.0 said
  `sendRawTransaction`).
- An all-lowercase EVM address is valid (it carries no checksum). 1.1 requires
  the EIP-55 checksum on the destination of a signature and accepts either case
  for a read. *Built.*
- A Solana address has no checksum: a typo that still decodes to 32 bytes cannot
  be caught. 1.1 says so and adds a look-alike check (§22).
- Bitcoin: witness version 0 (P2WPKH, P2WSH) and 1 (Taproot) are accepted;
  versions 2 and above are refused until a soft fork defines them. *Built.*
- Bitcoin finality is probabilistic: `confirmed(n)`, finalized at 6 by default.
- Added: EIP-7702 (type-4, code delegation), Taproot derivation BIP-86, testnet
  coin type `1'` (SLIP-44), Polygon's POL token and Amoy testnet.
- Added: **every transaction is simulated before it is sent**
  (`testmempoolaccept`, `eth_call`/`estimateGas`, `simulateTransaction`) and its
  **fee is bounded**. *Built.*
- An EVM transaction with no `to` creates a contract; 1.1 refuses it unless the
  program says `"create": true`. *Built.*

**§5 Direct-to-node.** An ABI cannot be recovered from `eth_getCode` (bytecode
carries 4-byte selectors only). In 1.1 ABIs come from local files or from
recompiling verified source. Plain HTTP is allowed to loopback and private
networks only; elsewhere TLS, with pinning. *Built:* logged fallback, `quorum`,
the static third-party URL check.

**§6 Multi-target.** Unchanged as a goal; reordered (see the order of work).
Mobile targets come after the core is hardened.

**§7 Verification.** "The same hash on any machine" holds for the same target
and the same pinned toolchain; 1.1 states that.

**§9 Agents.** Agents are limited to `read` and `audit`. Any signature an agent
proposes needs a human confirmation outside the agent. ECDLP attacks by agents
run on toy curves only.

**§10 Post-quantum.** No supported chain verifies ML-DSA or SLH-DSA today. In 1.1
post-quantum primitives are used **off chain** (package signatures, the audit
log, ML-KEM for backups) and in migration planning; FN-DSA (FIPS 206) is added to
the list.

**§11 Threshold.** MuSig2 (BIP-327) and FROST (RFC 9591) are Schnorr schemes:
Bitcoin Taproot and Ed25519 chains. EVM chains need a contract multisig or
threshold ECDSA. Shamir sharing (SLIP-39) reassembles a key; it is a backup
scheme, not a threshold signature.

**§12 Zero knowledge.** EIP-4844 blobs rest on the KZG ceremony, a trusted setup.
1.1 allows it only when it is declared, like any other verifying key.

**§13 Constant time.** Constant time "by construction" cannot hold on JIT targets
(JavaScript, the JVM). In 1.1 constant time lives inside the native crypto
primitives, and `@secret` values can be used only through them. *Built:* the
`@secret` rules in the compiler.

**§14 Entropy.** Signing needs no entropy source: ECDSA nonces are deterministic
(RFC 6979) and BIP-340 uses auxiliary randomness. The declared-entropy rule is
about key generation. *Built.*

**§15 Hardware wallets.** UOL does not generate firmware: Ledger and Trezor run
only their own signed apps. The host speaks their protocol (APDU over HID,
WebUSB).

**§16 Light clients.** `eth_getProof` (EIP-1186) proves an account against a
state root, which still needs a trusted header: 1.1 pairs it with Ethereum's
sync-committee light client. BNB and Polygon have no standard equivalent. Solana
has no header-verifying light client; the honest substitute is a node of your
own plus a quorum. *Built:* the quorum.

**§17, §19, §20 to §27.** Unchanged; the licence is settled as 1.0 asks (see above).

## The order of work in 1.1

1. **The safe core** (done or nearly): addresses, simulation, fee bounds, modes,
   refusals, `watch` by address, `quorum`, localised refusals.
2. **Signing in Rust** with audited crates, constant time inside them. Built.
3. **PSBT** (BIP-174/370) and **Taproot** (BIP-86), the air-gapped workflow.
   Built: PSBT version 0 for P2WPKH and Taproot key-path inputs, BIP-86 accounts.
4. **Finality and node health as types**: `Finality`, `Reorg`, `NodeHealth`, a
   reorg on regtest detected and shown.
5. **Hardware wallets** over their own protocols.
6. **walletlab and explorerlab driven by UOL**, web first.
7. **Light clients**: SPV for Bitcoin, sync committee plus EIP-1186 for Ethereum.
8. **Later modules**: threshold signatures, post-quantum off chain, zero
   knowledge, crypto agents, native mobile and embedded targets.
9. **Production hardening**: parser fuzzing, deep reorgs, an external audit,
   SLSA level 3, before any production use.
