# UOL Phase 0: canonical specification

Status: **adopted for Phase 1**. Sections marked *(designed)* are not
implemented in this release; everything else is what `crates/uol-core` does
today, and the test suite pins it.

## 1. What UOL is

UOL is one language with several human surfaces. A source file may be written in
English, French, Arabic, or any mixture of them, and it is not translated: the
keyword table maps each surface form to one canonical token before the parser
sees it. Consequently there is exactly one grammar, one AST and one meaning.

The language is for programs that hold keys, talk to nodes and read chains. Its
design follows three rules:

1. **A wrong guess about a chain is a loss, not a bug.** Anything that decides
   what to sign, where to send it, or which node to trust is explicit in the
   source and visible in the output.
2. **Refusal beats a plausible default.** No hosted provider, no unsigned
   broadcast, no key outside a `secure` block. Each refusal has a code.
3. **The tool says what it cannot do.** Provenance is printed with the result;
   limits are in the README and in the diagnostics.

## 2. Canonical grammar (Phase 1 subset)

EBNF. Terminals in capitals are canonical tokens from the keyword table in
section 3; `PUNCT` are the literal symbols listed in section 2.1.

```
program     = { statement } EOF ;

statement   = let | assign | if | while | for | fn | return | print
            | assert | break | continue | secure | node | entropy | budget | expr-stmt ;

let         = { annotation } LET IDENT [ ":" type ] "=" expr [ ";" ] ;
annotation  = "@" IDENT [ "(" [ apart { ( "." | "," ) apart } ] ")" ] ;
apart       = IDENT | STRING | keyword ;   (* a keyword is read as its canonical name *)
              (* @secret, @test-only, @capability(net.read, fs), @capability(), @zone(secure) *)
assign      = IDENT "=" expr [ ";" ] ;
if          = IF expr THEN { statement } [ ELSE { statement } ] END ;
while       = WHILE expr [ invariant ] [ variant ] DO { statement } END ;
invariant   = INVARIANT expr ;   (* the induction hypothesis *)
variant     = VARIANT expr ;     (* the decreasing measure, an Int *)
agent       = { annotation } AGENT IDENT "(" params ")" [ MODE IDENT ] [ BUDGET INT ]
              { statement } END ;
spawn       = SPAWN IDENT "(" [ expr { "," expr } ] ")" ;
for         = FOR IDENT IN expr DO { statement } END ;
fn          = { annotation } FN IDENT "(" [ param { "," param } ] ")" [ ( ":" | "->" ) type ]
              { statement } END ;
param       = IDENT [ ":" type ] ;
return      = RETURN [ expr ] [ ";" ] ;
print       = PRINT expr [ ";" ] ;
assert      = ASSERT expr [ ";" ] ;
secure      = SECURE "{" { statement } "}" ;
budget      = BUDGET STRING ( INT | STRING ) [ ";" ] ;   (* top level only *)
node        = ( NODE | LET ) IDENT "=" [ DTYPE "." ] RPC "(" STRING ")"
              { CHAIN STRING | NETWORK STRING | FALLBACK "[" [ STRING { "," STRING } ] "]"
              | ALLOW ( "*" | STRING { "," STRING } ) } [ ";" ] ;
              (* LET only before DTYPE "." RPC: let eth = Node.rpc(...) *)
entropy     = [ "@test-only" ] ( ENTROPY [ DTYPE "." ] IDENT | DTYPE "." IDENT )
              [ "(" [ STRING ] ")" ] [ ";" ] ;
expr-stmt   = expr [ ";" ] ;

expr        = or ;
or          = and { OR and } ;
and         = equality { AND equality } ;
equality    = comparison { ( "==" | "!=" ) comparison } ;
comparison  = additive { ( "<" | ">" | "<=" | ">=" ) additive } ;
additive    = multiplicative { ( "+" | "-" ) multiplicative } ;
multiplicative = unary { ( "*" | "/" | "%" ) unary } ;
unary       = ( "-" | NOT ) unary | postfix ;
postfix     = ( dotted | primary ) { call | index | field } ;
dotted      = DTYPE "." IDENT ;  (* sugar, rewritten by the parser: below *)
call        = "(" [ expr { "," expr } ] ")" ;
index       = "[" expr "]" ;
field       = "." IDENT ;
primary     = INT | FLOAT | STRING | TRUE | FALSE | IDENT
            | "(" expr ")" | list | map ;
list        = "[" [ expr { "," expr } ] "]" ;
map         = "{" [ key ":" expr { "," key ":" expr } ] "}" ;
key         = IDENT | STRING ;
type        = IDENT ;
```

`DTYPE` is a dotted type: `Node`, `EntropySource`, `Wallet` or `KeyHandle`, or
their French and Arabic names (`docs/deviations.md` section 132). The dotted
constructors of the original specification are sugar the parser rewrites into
the canonical form, so the AST cannot tell them apart and `uol fmt` prints the
canonical one: `Node.rpc(url)` is `rpc(url)` in a node declaration,
`EntropySource.hardware()` is `entropy hardware` (likewise `seed_file`,
`deterministic`), `Wallet.from_mnemonic(p, c)` is `derive(p, c)` and
`KeyHandle.software_export(h)` is `software_export(h)`. Any other `x.f(...)` is
refused (`UOL-PARSE-007`, `UOL-PARSE-014`).

### 2.1 Lexical rules

- Identifiers start with a Unicode alphabetic character or `_`, and continue
  with alphanumerics or `_`. Arabic, Latin, and mixed-script identifiers are all
  valid.
- Bidi control characters (U+200E, U+200F, U+061C, U+202A to U+202E, U+2066 to
  U+2069) are ignored, so source pasted out of a right-to-left editor lexes.
- Strings are double quoted, with `\n`, `\t`, `\r`, `\"`, `\\` and `\0`.
- Comments are `//`, `#` to end of line, and `/* ... */`.
- Numbers are 64-bit integers or decimal floats. There is no exponent notation.
- Punctuation: `( ) { } [ ] , : ; = == != < <= > >= + - * / % .`

### 2.2 Deliberate lexical consequences

- Keywords are reserved in every language at once. `chain` cannot be a variable
  name in an English file, and neither can `chaîne` in a French one. This is the
  price of code-switching without markers, and the parser reports it as
  `UOL-PARSE-003` with the token that collided.
- `rpc` stays `rpc` in every language: it is an acronym, not a word.

## 3. The keyword table

| canonical | English | French | Arabic |
| --- | --- | --- | --- |
| LET | let | soit | ليكن |
| IF | if | si | إذا |
| THEN | then | alors | فإن |
| ELSE | else | sinon | وإلا |
| END | end | fin | نهاية |
| WHILE | while | tantque | طالما |

| INVARIANT | invariant | invariant | ثابت / باقٍ |
| VARIANT | variant | variant | متناقص / متغيّر |
| DO | do | faire | افعل |
| FOR | for | pour | لكل |
| IN | in | dans | في |
| FN | fn | fonction | دالة |
| RETURN | return | retourner | أرجع |
| PRINT | print | afficher | اطبع |
| AND | and | et | و |
| OR | or | ou | أو |
| NOT | not | non | ليس |
| TRUE | true | vrai | صحيح |
| FALSE | false | faux | خطأ |
| NODE | node | nœud | عقدة |
| MODEL | model | modèle | نموذج |
| RPC | rpc | rpc | rpc |
| CHAIN | chain | chaîne | سلسلة |
| FALLBACK | fallback | secours | احتياطي |
| SECURE | secure | sécurisé | آمن |
| BREAK | break | interrompre | توقف |
| CONTINUE | continue | continuer | تابع |
| ASSERT | assert | vérifier | تحقق |

Builtin names are localized by the same mechanism:

| canonical | English | French | Arabic |
| --- | --- | --- | --- |
| BALANCE | balance | solde | رصيد |
| DERIVE | derive | dériver | اشتق |
| SIGN | sign | signer | وقّع |
| BROADCAST | broadcast | diffuser | بثّ |
| WATCH | watch | surveiller | راقب |
| QUORUM | quorum | quorum | إجماع |
| PSBT | psbt | psbt | معاملة_جزئية |
| TIP | tip | sommet | قمة |
| REORG | reorg | réorganisation | إعادة_تنظيم |
| HEALTH | health | santé | صحة |
| EXPOSURE | exposure | exposition | انكشاف |
| SIGNATURES | signatures | signatures | تواقيع |
| PATCH | patch | correctif | رقعة |
| REMEMBER | remember | mémoriser | احفظ |
| RECALL | recall | rappeler | استرجع |
| PLAN | plan | planifier | خطط |
| ACT | act | agir | نفّذ / نفذ |
| LOOKALIKE | lookalike | ressemblante | مشابه |
| INSPECT | inspect | inspecter | افحص |
| WAIT_TX | wait_tx | attendre_tx | انتظر_المعاملة |
| INCLUSION | inclusion | inclusion | إثبات_إدراج |
| ACCOUNT_PROOF | account_proof | preuve_compte | إثبات_حساب |
| TRY | try | essayer | حاول |
| CATCH | catch | attraper | التقط |
| READ_CONTRACT | read_contract | lire_contrat | اقرأ_العقد |
| EVENTS | events | événements | أحداث |
| CALLDATA | calldata | données_appel | بيانات_الاستدعاء |
| MUSIG_KEY | musig_key | clé_musig | مفتاح_مشترك |
| SHAMIR_SPLIT | shamir_split | partager_phrase | قسّم_العبارة |
| SHAMIR_COMBINE | shamir_combine | réunir_parts | اجمع_الأجزاء |
| GUARDIANS | guardians | gardiens | أوصياء |
| SIGN_REQUEST | sign_request | demande_signature | طلب_توقيع |
| ATTACH_SIGNATURE | attach_signature | joindre_signature | أرفق_التوقيع |
| STREAM | stream | flux | تدفق |
| TOKENS | tokens | jetons | رموز |
| ASK | ask | demander | اسأل |
| APPROVALS | approvals | autorisations | أذونات |
| CHECKUP | checkup | bilan | فحص_أمني |
| ROTATE | rotate | changer_clé | بدّل_المفتاح |
| VERIFY_ROTATION | verify_rotation | vérifier_rotation | تحقق_من_التبديل |
| ZK_VERIFY | zk_verify | vérifier_zk | تحقق_من_الإثبات_الصفري |
| KZG_VERIFY | kzg_verify | vérifier_kzg | تحقق_من_إثبات_الالتزام |
| PQ_KEY | pq_key | clé_pq | مفتاح_ما_بعد_الكم |
| PQ_SEAL | pq_seal | sceller_pq | اختم_ما_بعد_الكم |
| PQ_OPEN | pq_open | ouvrir_pq | افتح_ما_بعد_الكم |
| LIGHT_CLIENT | light_client | client_léger | العميل_الخفيف |
| AUDIT | audit | auditer | دقّق |
| MNEMONIC | mnemonic | mnémonique | عبارة |
| ADDRESS | address | adresse | عنوان |
| LEN | len | longueur | طول |
| STR | str | texte | نص |
| INT | int | entier | عدد |
| RANGE | range | intervalle | مدى |
| KEYS | keys | clés | مفاتيح |
| TYPE | type | type | نوع |

`uol keywords` prints the live table, which is the authority.

## 4. Type model

Typing is gradual: annotations are optional and checked where they are given.
Phase 1 enforces annotations for the primitive types (`Int`, `Float`, `Str`,
`Bool`, `List`, `Map`) at binding time and accepts the nominal crypto types as
annotations without runtime enforcement, because a nominal type is a claim about
provenance, not about representation. Five types have a representation that
can be checked without knowing a chain, and are enforced with their contents
(`UOL-TYPE-003`, deviations section 132):

| type | meaning | runtime representation |
| --- | --- | --- |
| `Hash`, `GenesisHash` | a transaction, block or genesis hash | string, 64 hex digits, `0x` optional |
| `Finality` | how final a read is | string: `pending`, `confirmed(n)`, `safe`, `finalized`, `unfinalized`, `rooted` |
| `Network` | a network | string: `mainnet`, `testnet`, `regtest`, `devnet`, or a chain's own name for one (`sepolia`, `amoy`, ...) |
| `Amount` | an amount in a chain's units | Int that is not negative, or a string of digits with at most one point |
| `ChainId` | a chain (section 136) | string: a chain key a node may name (`btc-regtest`, `eth-sepolia`, ...) |
| `Signature` | what `sign` returns (section 136) | map: a signed `raw_tx` or `psbt` with `signed_locally`, or `scheme` and `signature` in that scheme's form |
| `FeeRate` | a fee rate (section 136) | map: `value` (number or amount text, not negative) and `unit` (`sat/vB`, `gwei/gas`, `wei/gas`, `microlamports/cu`, `lamports/signature`) |
| `Address[chain]` | an address on one chain (section 136) | string, valid by that chain's address rules |

| type | meaning | runtime representation |
| --- | --- | --- |
| `Mnemonic` | a BIP-39 phrase | string, validated at use |
| `PrivateKey` | a scalar | never crosses the sidecar boundary |
| `PublicKey` | a compressed point | hex string |
| `Address` | a chain address, on no chain in particular | string, format per chain, checked by the builtins (bound to a chain, it is checked where it is bound: above) |
| `CurvePoint` | an elliptic-curve point | hex string *(designed)* |
| `Transaction` | a transaction | map *(designed: assembly is Phase 2)* |
| `Block`, `Receipt`, `Log`, `Event` | chain reads | maps |
| `Proof`, `Certificate` | PCC artefacts | *(designed, Phase 3)* |
| `AuditReport` | output of `audit` | map |
| `Node` | an RPC endpoint set with a chain | interpreter value |
| `Chain` | a family plus a network: `btc-regtest`, `eth-devnet`, `sol-devnet`, ... | string, validated |
| `Balance` | amount plus provenance | map |

A `Node` is a value the compiler knows about, not a string: `balance(eth, addr)`
type-checks because `eth` is a declared node, and fails with `UOL-NODE-001` if it
is not.

## 5. Chain semantics

### 5.1 A chain is a family plus a network

`chain` never names a bare family. `btc`, `eth`, `sol` are refused with
`UOL-CHAIN-005`, because "bitcoin" with no network is exactly how someone signs
on mainnet by accident. The accepted keys are:

`btc-mainnet|testnet|regtest`, `ltc-mainnet|testnet|regtest`,
`doge-mainnet|testnet|regtest`, `eth-mainnet|sepolia|devnet`,
`bnb-mainnet|testnet|devnet`, `polygon-mainnet|amoy|devnet`,
`arbitrum-mainnet|testnet|devnet`, `optimism-mainnet|testnet|devnet`,
`base-mainnet|testnet|devnet`, `avalanche-mainnet|fuji|testnet|devnet`,
`sol-mainnet|testnet|devnet`.

A node's `network` clause must agree with the network in its chain key
(`UOL-NET-004`); the key is the authority. `*-mainnet` is a valid key that the
runtime refuses, so mainnet is a thing a program can name and still not do.

### 5.2 Families

The rows below are families. A program never names one bare: it names a family
plus a network (5.1), and the network decides the address encoding (`bcrt1...`
on Bitcoin regtest, `tb1...` on testnet, `bc1...` on mainnet).

| chain | family | derivation path | address | balance call |
| --- | --- | --- | --- | --- |
| `btc` | secp256k1 | `m/84'/0'/0'/0/0`, `m/84'/1'/0'/0/0` on testnet and regtest | bech32 P2WPKH (`bc1...`, `tb1...`, `bcrt1...`) | `scantxoutset start ["addr(...)"]` |
| `eth` | secp256k1 | `m/44'/60'/0'/0/0` | EIP-55 `0x...` | `eth_getBalance` |
| `bnb` | secp256k1 | `m/44'/60'/0'/0/0` | EIP-55 `0x...` | `eth_getBalance` |
| `polygon` | secp256k1 | `m/44'/60'/0'/0/0` | EIP-55 `0x...` | `eth_getBalance` |
| `sol` | ed25519 | `m/44'/501'/0'/0'` | base58 public key | `getBalance` |

Bitcoin, Litecoin and Dogecoin test networks use SLIP-44's test coin type
`1'`, so a test key is never a mainnet key (deviations section 125).

Ethereum, BNB and Polygon share one account by design: same seed, same path,
same key, different network. The demo shows that, and a reader who expects three
different addresses learns something true.

Testnet support is the network half of the chain key (5.1), not a separate
language feature.

### 5.3 Addresses are checked before they are used

Every address is decoded in full before anything is signed or read: Bech32 and
Bech32m with the network's prefix, Base58Check with the network's version byte
(P2PKH and P2SH are told apart and paid with their own scripts), EIP-55 for EVM
(required on the destination of a signature), 32 bytes for Solana. A literal
address is refused by the compiler; a computed one by the interpreter and the
sidecar, with the same codes (`UOL-ADDR-001` to `-006`). See
`docs/deviations.md` section 40.

## 6. Direct-to-node model

**Rule.** A program talks only to endpoints it names explicitly, and only to
loopback or private addresses.

**Allowlist.** At check time and again at call time, an endpoint is refused
unless its host is `localhost`, `*.local`, `::1`, `127.0.0.0/8`, `10/8`,
`172.16/12`, `192.168/16` or `169.254/16`. URLs carrying credentials are
refused. Redirects are refused. A denylist of hosted providers (Infura, Alchemy,
Etherscan, QuickNode, Blockstream, Solscan, Moralis, Ankr, Chainstack, GetBlock,
PublicNode, LlamaRPC, dRPC, Helius, Covalent) catches the case where the host is
resolvable but the intent is still a third party.

**Fallback.** `rpc(url) fallback [url, ...]` is tried in order. Every attempt is
recorded as `{url, ok, ms, error}` and returned with the result, so a printed
balance names the endpoint that answered and how many were tried.

**Quorum.** *(designed)* Ask every endpoint the same read-only call in parallel
and compare digests; report agree, split or inconclusive. The explorer already
does this shape; the language primitive is Phase 2.

**No implicit network access.** There is no other way to reach the network from
a UOL program. `raw_rpc` *(designed)* is the only escape hatch and it is subject
to the same allowlist.

## 7. Security model

| rule | code | when |
| --- | --- | --- |
| third-party or non-private endpoint | `UOL-SEC-001` | check time, and again per call |
| broadcast of a value not signed locally in this program | `UOL-SEC-002` | check time |
| key material outside `secure { ... }` | `UOL-SEC-003` | check time |
| unknown chain on a node | `UOL-NODE-003` | check time |
| node argument that is not a declared node | `UOL-NODE-001` | check time |
| a capability above the program's or the agent's mode | `UOL-CAP-001` | check time |
| a function or agent needing a capability its `@capability(...)` does not list, directly or through calls | `UOL-CAP-003` | check time |
| the same, for what only the run decides (a computed `raw_rpc` method or `watch` argument, a plan's step) | `UOL-CAP-004` | run time |
| a `@zone(secure)` function called from outside a secure zone | `UOL-CAP-005` | check time, and at run time from the bindings |

`secure { ... }` is a lexical scope with a depth counter. `mnemonic`, `sign` and
`watch` are legal only inside it, or in the body of a `@zone(secure)` function,
which is a secure zone that only a secure zone may call. Status, 27 December
2026: `@capability(...)` on a function or an agent is enforced against the nine
capabilities of `crates/uol-core/src/capability.rs`, which are also the mode
table (`docs/deviations.md` section 134). The block is a static marker, not a sandbox:
it does not restrict what a program can do with a string it already holds. The
README says so.

Keys never cross the sidecar boundary: `wallet.derive` returns an address and a
public key, never a private key, and a test asserts the field is absent.

## 8. Agent model *(designed, Phase 4)*

```
agent watch(address, chains)      read-only monitoring, one wake per change
agent detect_attack(target)       ECDLP weakness, replay, malleability
agent audit_curve(curve)          continuous audit via curvecheck
agent propose_patch(program)      self-repair, never self-deploy
```

Agents are values with a lifecycle (`plan`, `act`, `memory`), they run under the
same egress rules as ordinary code, and any code they generate is checked by the
same semantic pass before it runs.

Status: one construct exists. `agent name(params) mode M budget N ... end` plus
`spawn name(args)` runs a body in a fresh scope with a step budget, a mode
ceiling, no access to the caller's secrets and no nesting; see
`docs/deviations.md` section 21 for what is enforced and what is not. An agent
keeps a memory from one run to the next with `remember(key, value)` and
`recall(key)`, and a node reaches it through a parameter typed `node`. The
seven crypto agents of the specification ship with UOL, written in UOL:
`propose_patch(program)` (`proposer_correctif`, `اقترح_رقعة`), section 105, `watch(address,
nodes)` (`surveiller`, `راقب`, the builtin's own spellings), section 102,
`audit_curve(curves)` (`auditer_courbe`, `دقق_المنحنى`), section 103, whose
`audit` runs through curvecheck since section 133,
`detect_attack(node, txs)` (`détecter_attaque`, `اكشف_الهجوم`), section 104,
`reorg_guardian(node, depth)` (`gardien_reorg`, `حارس_إعادة_التنظيم`), section
99, `scam_detector(node, address, known)` (`détecteur_arnaque`,
`كاشف_الاحتيال`), section 100, and `pqc_migrator(node, addresses)`
(`migrateur_pqc`, `مهاجر_ما_بعد_الكم`), section 101. `plan(spawn name(args))`
(`planifier`, `خطط`) runs an agent to hear the steps it proposes, reading and
writing nothing, and returns them with a digest; the program decides, and
`act(plan)` (`agir`, `نفّذ`) runs the steps in order under the agent's mode and
budget, refusing a plan changed since it was proposed, a step above the mode
and any step that signs before the first step runs, and records each step
(section 127). `send(agent, value)` (`envoyer`, `أرسل`) and `receive()`
(`recevoir`, `استقبل`) pass plain values between agents and the program, never a
secret, key handle or stream, bounded and recorded, and
`schedule([spawn a(...), spawn b(...)], rounds)` (`ordonnancer`, `جدول`) runs
agents in rounds, in a fixed order, delivering messages between rounds, each
agent within its own budget; an agent in mode `sign` takes no part (section
128). A clock and concurrency are not built, by design: a timer is the host's.
No agent modifies a program: `propose_patch` only proposes.

## 9. Certificate model *(designed, Phase 3)*

`certify(source) -> Proof` and `verify(Proof) -> Bool`, with `--require-proof`
making an uncertified program a compile error. The intended proof system is
demonstration-grade: a machine-checkable derivation of the program's typing and
its security obligations (egress, signing, secure scopes), not a general-purpose
theorem prover. It is not Coq, it is not Lean, and the README will keep saying
that when it exists.

## 10. Host language

The core is Rust, the crypto and node layer is Python behind JSON-RPC.

Rust gives a single static binary, a real type system for the AST, and a
credible artifact for review. Python gives the sidecar access to the existing
labs without reimplementing them, and keeps key material in a process that can
be audited on its own.

The cost is a process boundary and a slower path for pure-Python ECDSA. That is
accepted for Phase 1: correctness first, and the sidecar is where Phase 2 swaps
in the lab implementations.

## 11. Conformance

A file conforms if it parses and passes the semantic checks. Two files are the
same program if `uol ast` prints the same JSON for both. The test suite enforces
this for the English, French and Arabic demo files, and for a single file that
mixes all three languages.
