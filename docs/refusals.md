# Refusal codes

Every way UOL says no, with the message it prints and the file that raises it.
The language's selling point is what it refuses, so this list is generated from the
code (`python tools/refusals.py`) and a test fails if it is stale. The same test
compares the page with the whole repository in both directions: a code raised in a
binding or an example that is missing here, and a page that names a code nothing
raises, both fail the build.

356 codes in 57 groups.

## ABI

| code | message | raised in |
| --- | --- | --- |
| `UOL-ABI-001` | _(message assembled at run time)_ | `sidecar/uol_abi.py` |
| `UOL-ABI-002` | _(message assembled at run time)_ | `sidecar/uol_abi.py` |
| `UOL-ABI-003` | _(message assembled at run time)_ | `sidecar/uol_abi.py` |
| `UOL-ABI-004` | the contract reverted: %s | `sidecar/uol_abi.py` |
| `UOL-ABI-005` | {} reads EVM contracts, and {} is not an EVM chain | `crates/uol-core/src/interp.rs` |
| `UOL-ABI-006` | %d logs in this range, at most %d per call: narrow the range | `sidecar/uol_abi.py` |
| `UOL-ABI-007` | _(message assembled at run time)_ | `sidecar/uol_abi.py` |

## ADDR

| code | message | raised in |
| --- | --- | --- |
| `UOL-ADDR-001` | {:?} is not a valid Bech32 or Bech32m string (bad checksum, case or character) | `crates/uol-core/src/address.rs` |
| `UOL-ADDR-002` | {:?} is an address for the {:?} network prefix, not {:?} | `crates/uol-core/src/address.rs` |
| `UOL-ADDR-003` | {:?} carries no EIP-55 checksum, and a destination must; write {} | `crates/uol-core/src/address.rs` |
| `UOL-ADDR-004` | {:?} fails its EIP-55 checksum (one character is wrong somewhere) | `crates/uol-core/src/address.rs` |
| `UOL-ADDR-005` | {:?} is witness version {}: a valid encoding, but nothing spends it today, so UOL will not pay it | `crates/uol-core/src/address.rs` |
| `UOL-ADDR-006` | _(message assembled at run time)_ | `sidecar/uol_tx.py` |

## AGENT

| code | message | raised in |
| --- | --- | --- |
| `UOL-AGENT-001` | agent {:?} used its budget of {} steps for the schedule in round {} of {}; it gets no more turns | `crates/uol-core/src/interp.rs` |
| `UOL-AGENT-002` | agent {:?} runs in mode {} but the program is {} | `crates/uol-core/src/sema.rs` |
| `UOL-AGENT-003` | agent {:?} declares another agent | `crates/uol-core/src/sema.rs` |
| `UOL-AGENT-004` | {:?} is already a function; an agent needs its own name | `crates/uol-core/src/sema.rs` |
| `UOL-AGENT-005` | agent {:?} takes {} argument(s), got {} | `crates/uol-core/src/interp.rs` |
| `UOL-AGENT-006` | agent body reads {:?}, which is @secret outside it | `crates/uol-core/src/sema.rs` |
| `UOL-AGENT-007` | an agent needs a budget above zero | `crates/uol-core/src/sema.rs` |
| `UOL-AGENT-008` | _(message assembled at run time)_ | `crates/uol-cli/src/main.rs` |
| `UOL-AGENT-009` | the run's agent budget ran out inside {:?}'s turn in round {} of {}; it gets no more turns | `crates/uol-core/src/interp.rs` |
| `UOL-AGENT-010` | {} keeps an agent's memory, and this is not inside an agent | `crates/uol-core/src/sema.rs` |
| `UOL-AGENT-011` | a secret may not be used in an agent's memory, which is written to disk | `crates/uol-core/src/sema.rs` |
| `UOL-AGENT-012` | agent {:?} would keep {} bytes, and an agent keeps at most {} | `crates/uol-core/src/interp.rs` |
| `UOL-AGENT-013` | schedule runs inside an agent or an act step, and only the program schedules | `crates/uol-core/src/interp.rs` |
| `UOL-AGENT-014` | plan's argument is not a spawn: plan runs an agent to hear what it proposes | `crates/uol-core/src/interp.rs` |
| `UOL-AGENT-015` | _(message assembled at run time)_ | `crates/uol-core/src/interp.rs` |
| `UOL-AGENT-016` | _(message assembled at run time)_ | `crates/uol-core/src/interp.rs` |
| `UOL-AGENT-017` | {} signs, broadcasts or handles key material, and nothing an agent acts does | `crates/uol-core/src/interp.rs` |
| `UOL-AGENT-018` | {:?} is neither a function of this program nor an action act runs | `crates/uol-core/src/interp.rs` |
| `UOL-AGENT-019` | _(message assembled at run time)_ | `crates/uol-core/src/interp.rs` |
| `UOL-AGENT-020` | remember writes the agent's memory, and an agent that proposes a plan only reads | `crates/uol-core/src/interp.rs` |
| `UOL-AGENT-021` | agent {:?} runs in mode sign, and an agent that plans reads or audits | `crates/uol-core/src/interp.rs` |
| `UOL-AGENT-022` | a message carries a key handle or a stream, and a message is a plain value | `crates/uol-core/src/interp.rs` |
| `UOL-AGENT-023` | a message is sent to {:?}, which is neither an agent of this program nor the program | `crates/uol-core/src/interp.rs` |
| `UOL-AGENT-024` | a message of {} bytes is over the limit of {} bytes a message carries | `crates/uol-core/src/interp.rs` |
| `UOL-AGENT-025` | a message is {} agent {:?}, which runs in mode sign, and agents that message read or audit | `crates/uol-core/src/interp.rs` |
| `UOL-AGENT-026` | schedule's first argument is not a list of spawns of distinct agents: {} | `crates/uol-core/src/interp.rs` |

## AIRGAP

| code | message | raised in |
| --- | --- | --- |
| `UOL-AIRGAP-001` | _(message assembled at run time)_ | `sidecar/uol_sidecar.py` |

## APPROVE

| code | message | raised in |
| --- | --- | --- |
| `UOL-APPROVE-001` | this transaction lets %s move an unlimited amount of this token, now and later; approve | `sidecar/uol_approvals.py` |
| `UOL-APPROVE-002` | in simulation, this transaction lets %s move every token of %s, now and later; if that is | `sidecar/uol_effects.py` |
| `UOL-APPROVE-003` | in simulation, this transaction approves %s, which is not a contract; if it is meant, say | `sidecar/uol_effects.py` |
| `UOL-APPROVE-004` | %d approvals in this range, at most %d: narrow it | `sidecar/uol_approvals.py` |
| `UOL-APPROVE-005` | the node's answer to getTokenAccountsByOwner has no list of accounts | `sidecar/uol_approvals.py` |
| `UOL-APPROVE-006` | %s has no token approvals (EVM and Solana do) | `sidecar/uol_approvals.py` |

## ARITY

| code | message | raised in |
| --- | --- | --- |
| `UOL-ARITY-001` | function {:?} takes {} argument(s), got {} | `crates/uol-core/src/sema.rs` |

## ATTEST

| code | message | raised in |
| --- | --- | --- |
| `UOL-ATTEST-001` | an attestation is signed with ML-DSA too, which needs uol-signer (cargo build) | `sidecar/uol_attest.py` |
| `UOL-ATTEST-002` | %s changed since it was signed (or the signature is for another file) | `sidecar/uol_attest.py` |
| `UOL-ATTEST-003` | no trust anchor: pass the file of trusted keys (a key in the signature proves nothing) | `sidecar/uol_attest.py` |
| `UOL-ATTEST-004` | --strict-pqc: %s names no ML-DSA key for %s | `sidecar/uol_attest.py` |

## AUDIT

| code | message | raised in |
| --- | --- | --- |
| `UOL-AUDIT-001` | curvecheck and the built-in audit disagree on %s's %s: curvecheck says %s, the built-in says %s; one of them, or UOL's table, is wrong | `sidecar/uol_audit.py` |

## BIND

| code | message | raised in |
| --- | --- | --- |
| `UOL-BIND-000` | _(message assembled at run time)_ | `crates/uol-abi/src/lib.rs` |
| `UOL-BIND-001` | a number that is not finite has no UOL value | `crates/uol-abi/src/lib.rs` |
| `UOL-BIND-002` | uol_module_functions got a null module | `crates/uol-abi/src/lib.rs` |
| `UOL-BIND-003` | a module-level statement runs when the module is imported, and this one has an effect: {} | `crates/uol-core/src/codegen_js.rs` |
| `UOL-BIND-004` | mode sign programs sign and broadcast; a bindings module is mode read or mode audit | `crates/uol-abi/src/lib.rs` |
| `UOL-BIND-005` | this module calls {:?}, which needs the sidecar; the bindings do not start one | `crates/uol-abi/src/lib.rs` |
| `UOL-BIND-006` | _(message assembled at run time)_ | `crates/uol-cli/src/main.rs` |

## CAP

| code | message | raised in |
| --- | --- | --- |
| `UOL-CAP-001` | {} declares capability {}, which mode {} does not allow: {} | `crates/uol-core/src/sema.rs` |
| `UOL-CAP-002` | @capability names no capability | `crates/uol-core/src/capability.rs` |
| `UOL-CAP-003` | {} calls {}{}, which needs capability {}, and it declares {} | `crates/uol-core/src/sema.rs` |
| `UOL-CAP-004` | {} needs capability {}, and {} declares {}, so it was refused as it ran | `crates/uol-core/src/interp.rs` |
| `UOL-CAP-005` | {} is @zone(secure), and this call is outside a secure zone | `crates/uol-core/src/interp.rs` |
| `UOL-CAP-006` | @zone(secure) is written on {}, and a zone is a function's | `crates/uol-core/src/sema.rs` |

## CFG

| code | message | raised in |
| --- | --- | --- |
| `UOL-CFG-001` | unsupported table {:?}; only [node.<name>] is understood | `crates/uol-core/src/nodes.rs` |
| `UOL-CFG-002` | expected key = value, got {:?} | `crates/uol-core/src/nodes.rs` |
| `UOL-CFG-003` | key outside a [node.<name>] table | `crates/uol-core/src/nodes.rs` |
| `UOL-CFG-004` | unknown key {:?} in [node.{}] | `crates/uol-core/src/nodes.rs` |
| `UOL-CFG-005` | expected an array, got {:?} | `crates/uol-core/src/nodes.rs` |

## CHAIN

| code | message | raised in |
| --- | --- | --- |
| `UOL-CHAIN-002` | _(message assembled at run time)_ | `sidecar/uol_btc.py` |
| `UOL-CHAIN-004` | rpc-mesh has no chain identity for %s on %s; add it to the registry rather than guessing | `sidecar/uol_mesh.py` |
| `UOL-CHAIN-005` | chain %r names no network; a chain is a family plus a network (for example %s-regtest) | `sidecar/uol_mesh.py` |
| `UOL-CHAIN-006` | _(message assembled at run time)_ | `sidecar/uol_crypto.py` |

## CHECKUP

| code | message | raised in |
| --- | --- | --- |
| `UOL-CHECKUP-001` | %s: the checkup reads EVM accounts (code, approvals, tokens) | `sidecar/uol_checkup.py` |

## CODEGEN

| code | message | raised in |
| --- | --- | --- |
| `UOL-CODEGEN-000` | _(message assembled at run time)_ | `crates/uol-cli/src/main.rs` |
| `UOL-CODEGEN-001` | model {:?} is asked over the network: this backend compiles programs with no network | `crates/uol-core/src/codegen_c.rs` |
| `UOL-CODEGEN-002` | {} needs the sidecar, a node or a key, so it has no JavaScript form | `crates/uol-core/src/codegen_js.rs` |
| `UOL-CODEGEN-003` | {} belongs to the agent sandbox (plans, messages, schedules), which this backend does not emit | `crates/uol-core/src/codegen_c.rs` |
| `UOL-CODEGEN-004` | a secure zone holds key material, which this backend never sees: fn {:?} is @zone(secure) | `crates/uol-core/src/codegen_c.rs` |
| `UOL-CODEGEN-005` | mode sign programs sign and broadcast, and this backend has no key and no chain; \
             compile a mode read or mode audit program instead | `crates/uol-core/src/codegen_c.rs` |
| `UOL-CODEGEN-006` | a return outside a function has no WebAssembly form | `crates/uol-core/src/codegen_wasm.rs` |
| `UOL-CODEGEN-011` | fn {:?} can end without a return, where the interpreter gives null, which an i64 cannot hold: end every path with return | `crates/uol-core/src/codegen_wasm.rs` |
| `UOL-CODEGEN-012` | only an Int prints here: a Bool prints as true or false, which needs a string | `crates/uol-core/src/codegen_wasm.rs` |
| `UOL-CODEGEN-013` | {} is assigned but never declared here | `crates/uol-core/src/codegen_c.rs` |
| `UOL-CODEGEN-014` | _(message assembled at run time)_ | `crates/uol-cli/src/main.rs` |
| `UOL-CODEGEN-021` | fn {:?} parameter {:?} has no C type; C needs one declared | `crates/uol-core/src/codegen_c.rs` |
| `UOL-CODEGEN-022` | a map lookup answers Null for a missing key, and this backend has no value that \
                     is either a value or null; a tagged value model is what would unlock maps | `crates/uol-core/src/codegen_c.rs` |
| `UOL-CODEGEN-023` | continue outside a loop has no C form | `crates/uol-core/src/codegen_c.rs` |
| `UOL-CODEGEN-024` | fn {:?} is declared twice, and a module has one function per name | `crates/uol-core/src/codegen_wasm.rs` |
| `UOL-CODEGEN-025` | let {:?} is declared {:?} but its value is {:?}; C cannot widen that silently | `crates/uol-core/src/codegen_c.rs` |
| `UOL-CODEGEN-026` | {} takes {} argument(s) and is called with {} | `crates/uol-core/src/codegen_c.rs` |
| `UOL-CODEGEN-027` | _(message assembled at run time)_ | `crates/uol-core/src/codegen_js.rs` |
| `UOL-CODEGEN-029` | an empty list has no element type, and C needs one before the list exists; \
                         write at least one element or annotate the binding | `crates/uol-core/src/codegen_c.rs` |
| `UOL-CODEGEN-030` | _(message assembled at run time)_ | `crates/uol-cli/src/main.rs` |
| `UOL-CODEGEN-031` | _(message assembled at run time)_ | `crates/uol-cli/src/main.rs` |
| `UOL-CODEGEN-032` | _(message assembled at run time)_ | `crates/uol-core/src/codegen_wasm.rs` |
| `UOL-CODEGEN-033` | try runs in the interpreter only: the compiled targets do not catch refusals yet | `crates/uol-core/src/codegen_c.rs` |
| `UOL-CODEGEN-034` | {} is beyond 2^53 - 1, past which a JavaScript number cannot hold every Int exactly | `crates/uol-core/src/codegen_js.rs` |
| `UOL-CODEGEN-035` | calls, blocks and expressions could nest {} deep here, past the {} where uol run stops a program; this target counts only the calls | `crates/uol-core/src/codegen_rust.rs` |
| `UOL-CODEGEN-036` | {} is checked by the address rules of its chain, which the {} target does not carry | `crates/uol-core/src/typing.rs` |
| `UOL-CODEGEN-037` | this statement compiles to {} characters of Java, more than one JVM method (64 KiB of bytecode) is sure to hold | `crates/uol-core/src/codegen_java.rs` |
| `UOL-CODEGEN-038` | _(message assembled at run time)_ | `crates/uol-cli/src/main.rs` |

## DBG

| code | message | raised in |
| --- | --- | --- |
| `UOL-DBG-001` | the run was stopped from the debugger | `crates/uol-core/src/interp.rs` |

## ENTROPY

| code | message | raised in |
| --- | --- | --- |
| `UOL-ENTROPY-001` | this program generates key material without declaring an entropy source | `crates/uol-core/src/interp.rs` |
| `UOL-ENTROPY-002` | deterministic entropy must be marked @test-only | `crates/uol-core/src/sema.rs` |
| `UOL-ENTROPY-003` | unknown entropy source {:?} | `crates/uol-core/src/sema.rs` |

## EXPL

| code | message | raised in |
| --- | --- | --- |
| `UOL-EXPL-001` | this program declares no node, so there is nothing for an explorer to read | `crates/uol-core/src/explorer.rs` |
| `UOL-EXPL-002` | node {} is on {:?}, a chain explorerlab does not read | `crates/uol-core/src/explorer.rs` |
| `UOL-EXPL-003` | nodes {} (line {}) and {} are both {}; explorerlab shows one node set per network | `crates/uol-core/src/explorer.rs` |

## FEE

| code | message | raised in |
| --- | --- | --- |
| `UOL-FEE-001` | _(message assembled at run time)_ | `sidecar/uol_btc.py` |
| `UOL-FEE-002` | _(message assembled at run time)_ | `sidecar/uol_btc.py` |
| `UOL-FEE-003` | _(message assembled at run time)_ | `sidecar/uol_btc.py` |
| `UOL-FEE-004` | _(message assembled at run time)_ | `sidecar/uol_airgap.py` |

## FMT

| code | message | raised in |
| --- | --- | --- |
| `UOL-FMT-001` | _(message assembled at run time)_ | `crates/uol-cli/src/main.rs` |
| `UOL-FMT-002` | _(message assembled at run time)_ | `crates/uol-cli/src/main.rs` |
| `UOL-FMT-003` | _(message assembled at run time)_ | `crates/uol-cli/src/main.rs` |

## FROST

| code | message | raised in |
| --- | --- | --- |
| `UOL-FROST-001` | signer %d's nonce commitments in the PSBT are malformed | `sidecar/uol_frost_psbt.py` |
| `UOL-FROST-002` | the sending address is not the Taproot address of this FROST group key; | `sidecar/uol_frost_psbt.py` |
| `UOL-FROST-003` | the inputs of this PSBT have different signing sets; each signer takes | `sidecar/uol_frost_psbt.py` |
| `UOL-FROST-004` | %s is not empty; a key generation starts in a new, empty directory | `sidecar/uol_frost_dkg.py` |
| `UOL-FROST-005` | signer %d gave no commitments in round 1, so is not in this signing set | `sidecar/uol_frost_psbt.py` |
| `UOL-FROST-006` | this machine holds no secret nonces for this signer's commitments in the | `sidecar/uol_frost_psbt.py` |
| `UOL-FROST-007` | the transaction changed between the two rounds; the nonces are erased | `sidecar/uol_frost_psbt.py` |
| `UOL-FROST-008` | participant %d's round-1 file is for a %d-of-%d key on %s; this one is | `sidecar/uol_frost_dkg.py` |
| `UOL-FROST-009` | participant %d's proof of knowledge does not verify: their commitment | `sidecar/uol_frost_dkg.py` |
| `UOL-FROST-010` | participant %d's round-2 share does not authenticate: it was changed, or it | `sidecar/uol_frost_dkg.py` |
| `UOL-FROST-011` | %s holds no key generation in progress (no secret.json): run begin first, | `sidecar/uol_frost_dkg.py` |

## HIST

| code | message | raised in |
| --- | --- | --- |
| `UOL-HIST-001` | indexer-lab does not index %r; it covers %s | `sidecar/uol_indexer.py` |
| `UOL-HIST-002` | no indexer database configured; set UOL_INDEXER_DB to the SQLite file indexer-lab wrote | `sidecar/uol_indexer.py` |
| `UOL-HIST-003` | the index at %s does not say which chain it holds; refusing to guess | `sidecar/uol_indexer.py` |
| `UOL-HIST-004` | refusing mainnet history: UOL is testnet, regtest and devnet only | `sidecar/uol_indexer.py` |
| `UOL-HIST-005` | indexer-lab is not available in this build | `sidecar/uol_indexer.py` |
| `UOL-HIST-006` | unknown kind(s) %s for a %s chain; known: %s | `sidecar/uol_indexer.py` |
| `UOL-HIST-007` | before must look like <block>:<seq> | `sidecar/uol_indexer.py` |
| `UOL-HIST-008` | _(message assembled at run time)_ | `sidecar/uol_indexer.py` |

## KEY

| code | message | raised in |
| --- | --- | --- |
| `UOL-KEY-001` | signing with a KeyHandle needs the device adapter for {:?}, which this build does not have | `crates/uol-core/src/interp.rs` |
| `UOL-KEY-002` | a KeyHandle can never be exported into software: that is the point of the type | `crates/uol-core/src/interp.rs` |
| `UOL-KEY-010` | _(message assembled at run time)_ | `sidecar/uol_signer.py` |
| `UOL-KEY-011` | _(message assembled at run time)_ | `sidecar/uol_signer.py` |
| `UOL-KEY-012` | uol-signer refused: {} | `crates/uol-core/src/sidecar.rs` |
| `UOL-KEY-013` | _(message assembled at run time)_ | `sidecar/uol_signer.py` |
| `UOL-KEY-014` | _(message assembled at run time)_ | `sidecar/uol_signer.py` |
| `UOL-KEY-015` | _(message assembled at run time)_ | `sidecar/uol_crypto.py` |
| `UOL-KEY-016` | _(message assembled at run time)_ | `sidecar/uol_crypto.py` |
| `UOL-KEY-017` | the signer holds no seed: {} | `crates/uol-core/src/sidecar.rs` |

## LC

| code | message | raised in |
| --- | --- | --- |
| `UOL-LC-001` | fork {:?} is not one this light client knows | `crates/uol-signer/src/beacon.rs` |
| `UOL-LC-002` | a header after Capella carries its execution payload header | `crates/uol-signer/src/beacon.rs` |
| `UOL-LC-003` | the bootstrap's sync committee is not in its state | `crates/uol-signer/src/beacon.rs` |
| `UOL-LC-004` | the update was signed in a period the store has no committee for | `crates/uol-signer/src/beacon.rs` |
| `UOL-LC-005` | the update's next sync committee is not the one the store knows | `crates/uol-signer/src/beacon.rs` |
| `UOL-LC-006` | the sync committee's signature does not verify | `crates/uol-signer/src/beacon.rs` |
| `UOL-LC-007` | the update tells the store nothing new | `crates/uol-signer/src/beacon.rs` |
| `UOL-LC-008` | the verified header is from before Capella and names no execution block | `crates/uol-core/src/interp.rs` |
| `UOL-LC-009` | the beacon node has no light client bootstrap for %s | `sidecar/uol_beacon.py` |
| `UOL-LC-010` | the saved light client state is for another chain | `crates/uol-signer/src/beacon.rs` |

## LEX

| code | message | raised in |
| --- | --- | --- |
| `UOL-LEX-001` | unterminated string literal | `crates/uol-core/src/lexer.rs` |
| `UOL-LEX-002` | unterminated block comment | `crates/uol-core/src/lexer.rs` |
| `UOL-LEX-003` | integer {:?} does not fit in 64 bits | `crates/uol-core/src/lexer.rs` |
| `UOL-LEX-004` | unexpected character {:?} (U+{:04X}) | `crates/uol-core/src/lexer.rs` |

## LOOP

| code | message | raised in |
| --- | --- | --- |
| `UOL-LOOP-001` | the loop invariant does not hold after an iteration | `crates/uol-core/src/codegen_c.rs` |
| `UOL-LOOP-002` | a loop variant must be an Int, got a {} | `crates/uol-core/src/codegen_c.rs` |
| `UOL-LOOP-003` | the loop variant did not decrease ({} then {}) | `crates/uol-core/src/interp.rs` |

## MODE

| code | message | raised in |
| --- | --- | --- |
| `UOL-MODE-001` | this program declares no execution mode | `crates/uol-core/src/sema.rs` |
| `UOL-MODE-002` | unknown mode {:?}; a program is read, sign or audit | `crates/uol-core/src/sema.rs` |
| `UOL-MODE-003` | {} is not available in a {} program: {} | `crates/uol-core/src/sema.rs` |
| `UOL-MODE-004` | {:?} changes state or handles keys on the node, and a read program never does | `crates/uol-core/src/interp.rs` |

## MODEL

| code | message | raised in |
| --- | --- | --- |
| `UOL-MODEL-001` | model {:?} is at {:?}, which is not this machine | `crates/uol-core/src/sema.rs` |
| `UOL-MODEL-002` | ask's first argument must be a declared model name | `crates/uol-core/src/sema.rs` |
| `UOL-MODEL-003` | the prompt is %d bytes, at most %d | `sidecar/uol_model.py` |
| `UOL-MODEL-004` | the answer is not a chat completion (choices[0].message.content) | `sidecar/uol_model.py` |

## MSG

| code | message | raised in |
| --- | --- | --- |
| `UOL-MSG-001` | a message to sign is given as hex (an even number of 0-9a-f) | `sidecar/uol_message.py` |
| `UOL-MSG-002` | a Solana message is text (UTF-8): the off-chain format signs nothing else, so | `sidecar/uol_message.py` |
| `UOL-MSG-003` | a Taproot address on %s has no message signature here | `sidecar/uol_message.py` |
| `UOL-MSG-004` | a witness of more than 64 items | `sidecar/uol_bip322.py` |

## MUSIG

| code | message | raised in |
| --- | --- | --- |
| `UOL-MUSIG-001` | _(message assembled at run time)_ | `sidecar/uol_musig.py` |
| `UOL-MUSIG-002` | the aggregate signature of input %d does not verify | `sidecar/uol_musig_psbt.py` |
| `UOL-MUSIG-003` | several keys sign a transaction map ({\ | `crates/uol-core/src/interp.rs` |
| `UOL-MUSIG-004` | a MuSig2 field names a script leaf; UOL signs the key path only | `sidecar/uol_musig_psbt.py` |
| `UOL-MUSIG-005` | input %d already holds this signer's nonce; a second one would leave two | `sidecar/uol_musig_psbt.py` |
| `UOL-MUSIG-006` | this machine holds no secret nonce for the public nonce in the PSBT: it was | `sidecar/uol_musig_psbt.py` |
| `UOL-MUSIG-007` | the transaction changed between the two rounds; its nonce is erased unused. | `sidecar/uol_musig_psbt.py` |

## NAME

| code | message | raised in |
| --- | --- | --- |
| `UOL-NAME-001` | {:?} is already declared in this scope | `crates/uol-core/src/sema.rs` |
| `UOL-NAME-002` | assignment to undeclared name {:?} | `crates/uol-core/src/interp.rs` |
| `UOL-NAME-003` | unknown name {:?} | `crates/uol-core/src/interp.rs` |
| `UOL-NAME-004` | call to unknown function {:?} | `crates/uol-core/src/codegen_wasm.rs` |
| `UOL-NAME-005` | unknown builtin {:?} | `crates/uol-core/src/interp.rs` |
| `UOL-NAME-006` | fn {:?} is declared twice | `crates/uol-core/src/sema.rs` |

## NET

| code | message | raised in |
| --- | --- | --- |
| `UOL-NET-002` | unknown network {:?} on node {:?} | `crates/uol-core/src/sema.rs` |
| `UOL-NET-003` | node {:?} does not declare its network | `crates/uol-core/src/sema.rs` |
| `UOL-NET-004` | node {:?} says network {:?} but chain {:?} carries network {:?} | `crates/uol-core/src/sema.rs` |

## NODE

| code | message | raised in |
| --- | --- | --- |
| `UOL-NODE-001` | broadcast's first argument must be a declared node name | `crates/uol-core/src/sema.rs` |
| `UOL-NODE-002` | node {:?} declares no chain | `crates/uol-core/src/sema.rs` |
| `UOL-NODE-003` | unknown chain {:?} | `crates/uol-core/src/interp.rs` |
| `UOL-NODE-004` | signing a transaction on {:?} needs a declared node for that chain | `crates/uol-core/src/interp.rs` |

## PARSE

| code | message | raised in |
| --- | --- | --- |
| `UOL-PARSE-001` | expected {:?}, found {} | `crates/uol-core/src/parser.rs` |
| `UOL-PARSE-002` | expected keyword {}, found {} | `crates/uol-core/src/parser.rs` |
| `UOL-PARSE-003` | expected a name, found {} | `crates/uol-core/src/parser.rs` |
| `UOL-PARSE-004` | expected a string literal, found {} | `crates/uol-core/src/parser.rs` |
| `UOL-PARSE-005` | expected local(...) after model {}, found {} | `crates/uol-core/src/parser.rs` |
| `UOL-PARSE-006` | unexpected {} at start of statement | `crates/uol-core/src/parser.rs` |
| `UOL-PARSE-007` | call target must be a plain name, got {} | `crates/uol-core/src/parser.rs` |
| `UOL-PARSE-008` | map key must be a name or string, found {} | `crates/uol-core/src/parser.rs` |
| `UOL-PARSE-009` | expected an expression, found {} | `crates/uol-core/src/parser.rs` |
| `UOL-PARSE-010` | unexpected {} in an annotation argument | `crates/uol-core/src/parser.rs` |
| `UOL-PARSE-011` | an annotation must precede let, fn or agent, found {} | `crates/uol-core/src/parser.rs` |
| `UOL-PARSE-012` | expected a positive step budget, found {} | `crates/uol-core/src/parser.rs` |
| `UOL-PARSE-013` | this is nested more than {} deep | `crates/uol-core/src/parser.rs` |
| `UOL-PARSE-014` | _(message assembled at run time)_ | `crates/uol-core/src/parser.rs` |

## PATCH

| code | message | raised in |
| --- | --- | --- |
| `UOL-PATCH-001` | {} is larger than 1 MiB, which is not a program UOL patches | `crates/uol-core/src/interp.rs` |

## PKG

| code | message | raised in |
| --- | --- | --- |
| `UOL-PKG-001` | the package is not signed: %s and %s are both required | `sidecar/uol_pkg.py` |
| `UOL-PKG-002` | %s hashes to %s, the manifest says %s | `sidecar/uol_pkg.py` |
| `UOL-PKG-003` | the ML-DSA signature over the manifest does not verify | `sidecar/uol_pkg.py` |
| `UOL-PKG-004` | no trust anchor: pass the file listing the public keys you trust (a key inside the package proves nothing) | `sidecar/uol_pkg.py` |
| `UOL-PKG-005` | unknown registry %r; this build knows: %s | `sidecar/uol_pkg.py` |
| `UOL-PKG-006` | version %r floats; a package pins an exact version | `sidecar/uol_pkg.py` |
| `UOL-PKG-007` | entry %r is not in the package | `sidecar/uol_pkg.py` |
| `UOL-PKG-008` | the package has no files | `sidecar/uol_pkg.py` |
| `UOL-PKG-009` | the signing seed must be 32 bytes of hex | `sidecar/uol_pkg.py` |
| `UOL-PKG-010` | _(message assembled at run time)_ | `crates/uol-cli/src/main.rs` |
| `UOL-PKG-011` | a package is signed with ML-DSA too, which needs uol-signer (cargo build) | `sidecar/uol_pkg.py` |
| `UOL-PKG-012` | --strict-pqc: the package is signed with Ed25519 alone, and no ML-DSA signature | `sidecar/uol_pkg.py` |

## PQ

| code | message | raised in |
| --- | --- | --- |
| `UOL-PQ-001` | the vault's phrase is not a valid BIP-39 phrase (word, count or checksum) | `crates/uol-signer/src/pqbox.rs` |
| `UOL-PQ-002` | the ML-KEM half of the vault key is not a valid key | `crates/uol-signer/src/pqbox.rs` |
| `UOL-PQ-003` | the ephemeral key was out of range; try again | `crates/uol-signer/src/pqbox.rs` |
| `UOL-PQ-004` | the box does not open with this phrase: it is for another vault, or it was changed | `crates/uol-signer/src/pqbox.rs` |
| `UOL-PQ-005` | exposure does not know the addresses of {} | `crates/uol-core/src/interp.rs` |

## PROOF

| code | message | raised in |
| --- | --- | --- |
| `UOL-PROOF-001` | _(message assembled at run time)_ | `sidecar/uol_pcc.py` |
| `UOL-PROOF-002` | _(message assembled at run time)_ | `sidecar/uol_pcc.py` |
| `UOL-PROOF-003` | _(message assembled at run time)_ | `crates/uol-cli/src/main.rs` |
| `UOL-PROOF-101` | a long RLP length for %d bytes, which fit the short form (not canonical) | `sidecar/uol_mpt.py` |
| `UOL-PROOF-102` | a trie node that is neither a branch nor a leaf or extension | `sidecar/uol_mpt.py` |
| `UOL-PROOF-103` | a header field of %d bytes where %d are expected | `sidecar/uol_mpt.py` |
| `UOL-PROOF-104` | the proof says the account is absent, the node says it holds something | `sidecar/uol_mpt.py` |
| `UOL-PROOF-105` | account_proof proves EVM state, and {} is not an EVM chain | `crates/uol-core/src/interp.rs` |
| `UOL-PROOF-106` | block %d on the node is not the block the light client verified | `sidecar/uol_mpt.py` |
| `UOL-PROOF-107` | a pre-Byzantium receipt (a state root, no status) is not checked | `sidecar/uol_evmproof.py` |
| `UOL-PROOF-108` | transaction %d's fields do not hash to the hash the node gave | `sidecar/uol_evmproof.py` |
| `UOL-PROOF-109` | the receipts do not rebuild the block's receipts root | `sidecar/uol_evmproof.py` |
| `UOL-PROOF-110` | block %d is after the finalized block %d the light client verified | `sidecar/uol_evmproof.py` |

## PSBT

| code | message | raised in |
| --- | --- | --- |
| `UOL-PSBT-001` | the PSBT has no unsigned transaction (version 2 PSBTs are not read yet) | `sidecar/uol_psbt.py` |
| `UOL-PSBT-002` | the PSBT's transaction must be unsigned | `sidecar/uol_psbt.py` |
| `UOL-PSBT-003` | input %d: the previous transaction does not hash to the txid it spends | `sidecar/uol_psbt.py` |
| `UOL-PSBT-004` | input %d says nothing about the output it spends, so its amount is unknown | `sidecar/uol_psbt.py` |
| `UOL-PSBT-005` | no input of this PSBT spends %s, so there is nothing for this key to sign | `sidecar/uol_psbt.py` |
| `UOL-PSBT-006` | the sending address must be P2WPKH or Taproot (P2TR) for now | `sidecar/uol_psbt.py` |
| `UOL-PSBT-007` | input %d asks for sighash type %d; MuSig2 inputs sign SIGHASH_DEFAULT | `sidecar/uol_musig_psbt.py` |
| `UOL-PSBT-008` | the psbt field given to sign must be the PSBT's base64 text | `crates/uol-core/src/interp.rs` |
| `UOL-PSBT-009` | %s %d claims %d sats, more than all the bitcoin there will ever be | `sidecar/uol_psbt.py` |
| `UOL-PSBT-010` | copy %d is a PSBT of another transaction; only copies of one PSBT combine | `sidecar/uol_psbt.py` |
| `UOL-PSBT-011` | two copies give different values for the same field (%s, key type | `sidecar/uol_psbt.py` |

## REORG

| code | message | raised in |
| --- | --- | --- |
| `UOL-REORG-001` | _(message assembled at run time)_ | `sidecar/uol_chainstate.py` |
| `UOL-REORG-002` | reorg needs a record returned by tip(node) | `crates/uol-core/src/interp.rs` |

## ROTATE

| code | message | raised in |
| --- | --- | --- |
| `UOL-ROTATE-001` | _(message assembled at run time)_ | `sidecar/uol_btc.py` |
| `UOL-ROTATE-002` | verify_rotation takes the proof map rotate returned, got a {} | `crates/uol-core/src/interp.rs` |
| `UOL-ROTATE-003` | _(message assembled at run time)_ | `sidecar/uol_tx.py` |
| `UOL-ROTATE-004` | the old and the new key are the same key (%s); rotation moves to another one | `sidecar/uol_rotate.py` |

## RPC

| code | message | raised in |
| --- | --- | --- |
| `UOL-RPC-001` | could not start the sidecar ({}): {} | `crates/uol-core/src/sidecar.rs` |
| `UOL-RPC-002` | could not encode request: {} | `crates/uol-core/src/sidecar.rs` |
| `UOL-RPC-003` | sidecar is not accepting input: {} | `crates/uol-core/src/sidecar.rs` |
| `UOL-RPC-004` | sidecar read failed: {} | `crates/uol-core/src/sidecar.rs` |
| `UOL-RPC-005` | the sidecar exited without answering | `crates/uol-core/src/sidecar.rs` |
| `UOL-RPC-006` | sidecar sent a non-JSON line: {} | `crates/uol-core/src/sidecar.rs` |
| `UOL-RPC-007` | {} refused: ValueError: invalid BIP-39 mnemonic (checksum or wordlist failure) | `crates/uol-core/src/sidecar.rs` |
| `UOL-RPC-011` | _(message assembled at run time)_ | `sidecar/uol_rpc.py` |
| `UOL-RPC-012` | rpc-mesh is not available in this build | `sidecar/uol_mesh.py` |
| `UOL-RPC-013` | no endpoint configured for %s | `sidecar/uol_mesh.py` |
| `UOL-RPC-014` | registry-lab is not available in this build | `sidecar/uol_mesh.py` |
| `UOL-RPC-020` | {:?} is not in node {:?}'s allowlist | `crates/uol-core/src/interp.rs` |
| `UOL-RPC-021` | {:?} is not a read, and this run is --read-only | `crates/uol-core/src/interp.rs` |
| `UOL-RPC-022` | watch with a mnemonic is not a read, and this run is --read-only | `crates/uol-core/src/interp.rs` |
| `UOL-RPC-023` | quorum asks only reads, and {:?} is not on the read table | `crates/uol-core/src/interp.rs` |
| `UOL-RPC-024` | node {:?} has {} endpoint(s); a quorum needs at least two | `crates/uol-core/src/interp.rs` |

## RUN

| code | message | raised in |
| --- | --- | --- |
| `UOL-RUN-001` | assertion failed: {} | `crates/uol-core/src/interp.rs` |
| `UOL-RUN-002` | cannot loop over a {} | `crates/uol-core/src/interp.rs` |
| `UOL-RUN-003` | cannot negate a {} | `crates/uol-core/src/codegen_wasm.rs` |
| `UOL-RUN-004` | index {} out of range for a list of {} | `crates/uol-core/src/interp.rs` |
| `UOL-RUN-005` | cannot index a {} with a {} | `crates/uol-core/src/interp.rs` |
| `UOL-RUN-006` | musig_key's second argument must be a list of public keys, got a {} | `crates/uol-core/src/interp.rs` |
| `UOL-RUN-007` | watch's second argument must be a list of nodes, got a {} | `crates/uol-core/src/interp.rs` |
| `UOL-RUN-008` | address() expects a string or a derived account, got a {} | `crates/uol-core/src/interp.rs` |
| `UOL-RUN-009` | len() does not apply to a {} | `crates/uol-core/src/interp.rs` |
| `UOL-RUN-010` | cannot convert a {} to Int | `crates/uol-core/src/interp.rs` |
| `UOL-RUN-011` | raw_rpc's third argument must be a list of parameters, got a {} | `crates/uol-core/src/interp.rs` |
| `UOL-RUN-012` | history's third argument must be a limit, got a {} | `crates/uol-core/src/interp.rs` |
| `UOL-RUN-013` | signatures' second argument must be a list of transaction hashes, got a {} | `crates/uol-core/src/interp.rs` |
| `UOL-RUN-014` | account_proof's slots must be a list, got a {} | `crates/uol-core/src/interp.rs` |
| `UOL-RUN-015` | integer overflow: {} {:?} {} does not fit in a 64-bit Int | `crates/uol-core/src/interp.rs` |
| `UOL-RUN-016` | _(message assembled at run time)_ | `crates/uol-core/src/codegen_c.rs` |
| `UOL-RUN-017` | range({}, {}) has {} items, more than the {} a range may hold | `crates/uol-core/src/interp.rs` |
| `UOL-RUN-020` | _(message assembled at run time)_ | `crates/uol-core/src/codegen_c.rs` |

## SCAM

| code | message | raised in |
| --- | --- | --- |
| `UOL-SCAM-001` | {} is not in the known addresses, and it resembles {} (same first {} and last {} characters, {} edits apart) | `crates/uol-core/src/interp.rs` |
| `UOL-SCAM-002` | inspect reads EVM contract code, and {} is not an EVM chain | `crates/uol-core/src/interp.rs` |
| `UOL-SCAM-010` | _(message assembled at run time)_ | `sidecar/uol_sigcheck.py` |
| `UOL-SCAM-011` | signatures reads EVM transactions, and {} is not an EVM chain | `crates/uol-core/src/interp.rs` |

## SEC

| code | message | raised in |
| --- | --- | --- |
| `UOL-SEC-001` | endpoint {:?} embeds credentials in the URL, which UOL refuses | `crates/uol-core/src/sema.rs` |
| `UOL-SEC-002` | broadcast refuses a transaction that was not signed locally in this program | `crates/uol-core/src/sema.rs` |
| `UOL-SEC-003` | {} touches key material and must be called inside a secure {{ ... }} block | `crates/uol-core/src/sema.rs` |

## SECRET

| code | message | raised in |
| --- | --- | --- |
| `UOL-SECRET-001` | a conditional branch | `crates/uol-core/src/sema.rs` |
| `UOL-SECRET-002` | an array index | `crates/uol-core/src/sema.rs` |
| `UOL-SECRET-003` | {:?} receives key material and must be annotated @secret | `crates/uol-core/src/sema.rs` |
| `UOL-SECRET-004` | {} would send a secret to {} | `crates/uol-core/src/sema.rs` |

## SHARE

| code | message | raised in |
| --- | --- | --- |
| `UOL-SHARE-001` | the phrase to split is not a valid BIP-39 phrase (word, count or checksum) | `crates/uol-signer/src/backup.rs` |
| `UOL-SHARE-002` | a threshold of 1 with several shares would make each share the whole secret; keep the phrase itself, or ask for at least 2 | `crates/uol-signer/src/backup.rs` |
| `UOL-SHARE-003` | Shamir shares are made and read by uol-signer, which is not built (cargo build) | `sidecar/uol_slip39.py` |
| `UOL-SHARE-004` | group {:?}: a threshold of 1 with several members would give each member the whole group; give it one member, or a threshold of 2 or more | `crates/uol-signer/src/backup.rs` |

## SIM

| code | message | raised in |
| --- | --- | --- |
| `UOL-SIM-001` | _(message assembled at run time)_ | `sidecar/uol_btc.py` |
| `UOL-SIM-002` | _(message assembled at run time)_ | `sidecar/uol_sol.py` |
| `UOL-SIM-003` | the call reverts in simulation (%s); nothing was signed | `sidecar/uol_effects.py` |
| `UOL-SIM-004` | the simulation has more than %d calls; it is not shown | `sidecar/uol_effects.py` |

## SPEND

| code | message | raised in |
| --- | --- | --- |
| `UOL-SPEND-001` | this signature would bring what the run signs away on {} to {} (value and fee), over its budget of {}; nothing was returned or sent | `crates/uol-core/src/interp.rs` |
| `UOL-SPEND-002` | the budget for {:?} is declared inside a block; a budget covers the whole run | `crates/uol-core/src/sema.rs` |
| `UOL-SPEND-003` | this signature on {} moves an amount UOL cannot read, and {} has a budget | `crates/uol-core/src/interp.rs` |
| `UOL-SPEND-004` | the budget for {:?} is declared twice | `crates/uol-core/src/sema.rs` |

## SPV

| code | message | raised in |
| --- | --- | --- |
| `UOL-SPV-001` | the merkle block's flag bytes do not match its length | `sidecar/uol_spv.py` |
| `UOL-SPV-002` | block %s claims a target the network does not allow | `sidecar/uol_headers.py` |
| `UOL-SPV-003` | the merkle block carries flag bytes the tree does not use | `sidecar/uol_spv.py` |
| `UOL-SPV-004` | transaction %s is not among the leaves the proof marks | `sidecar/uol_spv.py` |
| `UOL-SPV-005` | the node's header for block %d does not hash to the hash it named | `sidecar/uol_headers.py` |
| `UOL-SPV-006` | inclusion proves Bitcoin, EVM and Solana transactions, and {} is none of them | `crates/uol-core/src/interp.rs` |
| `UOL-SPV-007` | this testnet's genesis block is neither testnet3's nor testnet4's | `sidecar/uol_headers.py` |
| `UOL-SPV-008` | %d headers from the checkpoint to the tip; at most %d are read, so give a | `sidecar/uol_headers.py` |
| `UOL-SPV-009` | block %s is not on the chain with the most work from the checkpoint | `sidecar/uol_spv.py` |
| `UOL-SPV-010` | the message needs %d signatures and the transaction carries %d | `sidecar/uol_solproof.py` |
| `UOL-SPV-011` | signature %d is not %s's signature over the message | `sidecar/uol_solproof.py` |
| `UOL-SPV-012` | no endpoint knows a finalized transaction %s%s | `sidecar/uol_solproof.py` |
| `UOL-SPV-013` | %s and %s disagree on the transaction's %s | `sidecar/uol_solproof.py` |
| `UOL-SPV-014` | a Solana inclusion takes no third argument: Solana has no light client to anchor it to | `crates/uol-core/src/interp.rs` |

## STREAM

| code | message | raised in |
| --- | --- | --- |
| `UOL-STREAM-001` | events are EVM logs; %s is not an EVM chain | `sidecar/uol_stream.py` |
| `UOL-STREAM-002` | a stream reads one or more nodes, with one cursor each | `sidecar/uol_stream.py` |
| `UOL-STREAM-003` | asked for block %d, the node answered another header | `sidecar/uol_stream.py` |

## TOKEN

| code | message | raised in |
| --- | --- | --- |
| `UOL-TOKEN-001` | %s has no token standard UOL reads (EVM and Solana do) | `sidecar/uol_tokens.py` |
| `UOL-TOKEN-002` | %d token contracts in this range, at most %d: narrow it | `sidecar/uol_tokens.py` |
| `UOL-TOKEN-003` | the node's answer to getTokenAccountsByOwner has no list of accounts | `sidecar/uol_tokens.py` |

## TRY

| code | message | raised in |
| --- | --- | --- |
| `UOL-TRY-001` | try and secure do not mix: a caught refusal is data, and a secure block's refusals stay inside it | `crates/uol-core/src/sema.rs` |

## TYPE

| code | message | raised in |
| --- | --- | --- |
| `UOL-TYPE-001` | unknown type {:?} | `crates/uol-core/src/sema.rs` |
| `UOL-TYPE-002` | type {:?} is declared in the specification but not implemented in this build | `crates/uol-core/src/sema.rs` |
| `UOL-TYPE-003` | {} and is given a Float | `crates/uol-core/src/codegen_js.rs` |
| `UOL-TYPE-004` | {} names {}, which has no addresses this build validates | `crates/uol-core/src/sema.rs` |

## TYPED

| code | message | raised in |
| --- | --- | --- |
| `UOL-TYPED-001` | EIP-712 typed data is signed on EVM chains; %s is not one | `sidecar/uol_typed.py` |
| `UOL-TYPED-002` | the domain names no chain id, so the signature would be good on every chain; | `sidecar/uol_typed.py` |
| `UOL-TYPED-003` | this %s lets %s move your assets with no transaction of yours: it is what | `sidecar/uol_typed.py` |

## UR

| code | message | raised in |
| --- | --- | --- |
| `UOL-UR-001` | attach_signature takes the request's text (ur:...), the list of its parts, or the map sign_request returned; got a {} | `crates/uol-core/src/interp.rs` |
| `UOL-UR-002` | this UR is part %s of an animated QR code: pass every part you read, as a | `sidecar/uol_ur.py` |
| `UOL-UR-003` | a CBOR float or simple value UR types do not use | `sidecar/uol_ur.py` |
| `UOL-UR-004` | UOL signs a single SOL transfer offline, with one signer, and this message is | `sidecar/uol_airgap_sol.py` |
| `UOL-UR-005` | the request names no address, so the signature cannot be checked against one | `sidecar/uol_airgap.py` |
| `UOL-UR-006` | these parts rebuild %s of %s fragments: keep reading the animated QR | `sidecar/uol_fountain.py` |
| `UOL-UR-007` | these parts are not all of one message: their length, count or | `sidecar/uol_fountain.py` |

## WAIT

| code | message | raised in |
| --- | --- | --- |
| `UOL-WAIT-001` | wait's confirmations is a whole number from 1 to %d | `sidecar/uol_wait.py` |
| `UOL-WAIT-002` | the node answered about %s in a form UOL cannot read | `sidecar/uol_wait.py` |

## ZK

| code | message | raised in |
| --- | --- | --- |
| `UOL-ZK-001` | zk_verify takes a verification key (a map), a proof (a map) and the public inputs (a list), got a {}, a {} and a {} | `crates/uol-core/src/interp.rs` |
| `UOL-ZK-002` | the setup's tau_g2 is the identity or the generator: no setup at all | `crates/uol-core/src/zk.rs` |
| `UOL-ZK-003` | the verification key is on {:?}; BN254 (bn128) and BLS12-381 (bls12381) are verified | `crates/uol-core/src/interp.rs` |
| `UOL-ZK-004` | the key takes {} public inputs; {} were given | `crates/uol-core/src/zk.rs` |
| `UOL-ZK-005` | kzg_verify's first argument is the trusted setup it rests on, a map; got a {} | `crates/uol-core/src/interp.rs` |
