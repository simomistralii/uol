# Spécification UOL v1.1 : la spécification d'origine, corrigée

La version 1.0 est la spécification d'origine du propriétaire du projet (en
français, 20 décembre 2026). La version 1.1 garde son objectif, ses 27 exigences
et ses sept phases, et applique les corrections listées dans
[`../progress.md`](../progress.md) : ce qui était techniquement faux, ce qui se
contredisait, ce qui ne pouvait pas être construit sans risque tel quel, et ce
qui manquait ou était daté. Le propriétaire a approuvé ces corrections le
20 décembre 2026.

Chaque amendement dit ce que disait la 1.0, ce que dit la 1.1, et où en est le
code. Là où la 1.1 ne dit rien, la 1.0 s'applique. La version anglaise de
référence est [`../spec-v1.1.md`](../spec-v1.1.md).

La licence est décidée comme la 1.0 le demande : Apache-2.0 pour le compilateur
et ses outils, MIT pour la bibliothèque standard (ses implémentations sont les
dépôts « lab », sous MIT). Le propriétaire l'a accepté le 20 décembre 2026 ; les
versions jusqu'à 0.2.0 restent sous MIT.

## L'objectif, reformulé

Un seul langage, lisible par une personne et exécutable par un programme, qui
lit, signe et audite sur Bitcoin, les chaînes EVM et Solana, en ne parlant
qu'aux nœuds que l'utilisateur nomme, sans aucune API tierce.

La 1.1 change l'ordre du travail, pas l'objectif. Un noyau petit et sûr vient
d'abord : `read`, `sign` et `audit` sur les cinq chaînes, chaque adresse et
chaque transaction vérifiées avant que quoi que ce soit ne quitte la machine.
Tout le reste (cibles mobiles et embarquées natives, clients légers, signatures
à seuil, preuves à divulgation nulle, post-quantique, agents crypto) est un
module au-dessus de ce noyau, construit dans l'ordre donné en fin de page.

## Intégration avec les labs (amendée)

| lab | rôle | noms réellement exposés |
| --- | --- | --- |
| np-lab | algorithmes pour les scénarios d'attaque | `cdcl`, `dpll`, `knapsack_dp` (la ligne 1.0 s'arrêtait à `solve(sat`) |
| ecdlp-lab | arithmétique de courbes, attaques sur courbes jouets | `Curve`, `Point`, `bsgs`, `pollard_rho` |
| pcc-lab | code porteur de preuve | `build_certificate`, `check_certificate` |
| hd-wallet-lab | BIP-39/32, SLIP-0010 | `Wallet` |
| watchlab | soldes en lecture seule | via `watch(adresse, nœuds)` |
| chainlab | appels de nœud par chaîne | via le sidecar |
| curvecheck | audit SafeCurves | `audit(courbe)` |
| rpc-mesh | secours et quorum entre nœuds | `quorum(nœud, méthode, params)` |
| registry-lab | registre épinglé des chaînes et jetons | lu par rpc-mesh |
| indexer-lab | historique local et découverte de jetons | `history(nœud, adresse)` |
| orchestra-lab | fait tourner les labs ensemble | utilisé par le bac à sable des agents |
| walletlab, explorerlab | les interfaces de la phase 2 | pas encore pilotées par UOL |

**Amendement 0.1.** La 1.0 demandait une liaison statique des labs. Les labs
sont en Python, l'hôte en Rust. Dans la 1.1, les labs sont des **oracles de test
et des références** : les réponses d'UOL sont comparées aux leurs en CI. La
cryptographie de production vient de crates Rust auditées (`k256`,
`ed25519-dalek`, `bitcoin`, `solana-sdk`), comme l'exigence 23 le demande déjà.

## Exigences : ce qui change

**§1 Syntaxe multilingue.** « Toute langue humaine » devient un ensemble fermé,
anglais, français et arabe, étendu par RFC ; chaque nouvelle langue demande sa
table de mots-clés et une vérification des collisions. L'exemple 1.0 est corrigé
pour que chaque opérateur reçoive sa clé, sa chaîne et son nœud ; cette ligne
passe `uol check` :
`si solde(n, adresse) > 0 alors diffuser(n, signer(cle, "eth-devnet", tx)) fin`.
*Fait :* AST identique en EN/FR/AR, mélange de langues, `--locale fr|ar`.

**§2 Exécution humaine et IA.** Des primitives LLM, vision, audio et vidéo
« sans bibliothèque externe » demandent un moteur de modèle, et un modèle hébergé
casse la règle « aucune API tierce ». Dans la 1.1, un modèle est **local et
déclaré comme un nœud**, et c'est un module ultérieur.

**§3 Types et opérateurs.** `Finality` devient
`pending | confirmed(n) | safe | finalized` (`rooted` n'est que le mot de
Solana). *Fait* sous le nom `finality_detail`, à côté de l'ancien champ. `sign(clé, tx)` et `broadcast(nœud, tx)` sont les formes canoniques ;
les constructeurs pointés (`Node.rpc`, `Wallet.from_mnemonic`) n'en sont que du
sucre (issue #6).
*Fait :* l'analyseur lit `Node.rpc(url)`, `EntropySource.hardware()` (et
`seed_file`, `deterministic`), `Wallet.from_mnemonic(phrase, chaîne)` et
`KeyHandle.software_export(poignée)` comme `node n = rpc(url)`, `entropy
hardware`, `derive(phrase, chaîne)` et `software_export(poignée)`, en anglais,
en français (`Nœud.rpc`, `SourceEntropie`, `Portefeuille.depuis_mnémonique`) et
en arabe, avec un AST identique ; `uol fmt` écrit la forme canonique.
`Finality`, `Network`, `Hash`, `GenesisHash` et `Amount` sont des types déclarés
dont le contenu est vérifié (écarts, section 132), de même que `ChainId`,
`Signature`, `FeeRate` et `Address[chaîne]`, une adresse liée à une chaîne
(écarts, section 136).

**§4 Multi-chaîne.**
- La méthode d'écriture de Solana est `sendTransaction`, avec une transaction en
  base64 (la 1.0 disait `sendRawTransaction`).
- Une adresse EVM tout en minuscules est valide (elle ne porte pas de checksum).
  La 1.1 exige le checksum EIP-55 sur le destinataire d'une signature et accepte
  les deux formes pour une lecture. *Fait.*
- Une adresse Solana n'a pas de checksum : une faute de frappe qui décode encore
  en 32 octets ne peut pas être détectée. La 1.1 le dit et ajoute une détection
  des adresses ressemblantes (§22).
- Bitcoin : les versions de témoin 0 (P2WPKH, P2WSH) et 1 (Taproot) sont
  acceptées ; les versions 2 et plus sont refusées tant qu'aucun soft fork ne les
  définit. *Fait.*
- La finalité Bitcoin est probabiliste : `confirmed(n)`, finalisée à 6 par
  défaut.
- Ajouts : EIP-7702 (type 4, délégation de code), dérivation Taproot BIP-86,
  coin type de testnet `1'` (SLIP-44), jeton POL et testnet Amoy pour Polygon.
- Ajout : **chaque transaction est simulée avant l'envoi** (`testmempoolaccept`,
  `eth_call`/`estimateGas`, `simulateTransaction`) et **ses frais sont bornés**.
  *Fait.*
- Une transaction EVM sans `to` crée un contrat ; la 1.1 la refuse sauf si le
  programme écrit `"create": true`. *Fait.*

**§5 Direct au nœud.** Un ABI ne se récupère pas depuis `eth_getCode` (le
bytecode ne porte que des sélecteurs de 4 octets). Dans la 1.1, les ABI viennent
de fichiers locaux ou d'une recompilation du source vérifié. Le HTTP en clair
n'est permis que vers la machine locale et les réseaux privés ; ailleurs, TLS
avec épinglage. *Fait :* secours journalisé, `quorum`, refus statique des URL
tierces.

**§6 Multi-cible.** Objectif inchangé, mais réordonné (voir l'ordre du travail).
Les cibles mobiles viennent après le durcissement du noyau.

**§7 Vérification.** « Le même hash sur toute machine » vaut pour la même cible
et la même chaîne d'outils épinglée ; la 1.1 le précise.

**§9 Agents.** Les agents sont limités à `read` et `audit`. Toute signature
proposée par un agent demande une confirmation humaine hors de l'agent. Les
attaques ECDLP par agents ne tournent que sur des courbes jouets.

**§10 Post-quantique.** Aucune chaîne prise en charge ne vérifie ML-DSA ou
SLH-DSA aujourd'hui. Dans la 1.1, les primitives post-quantiques servent **hors
chaîne** (signature des paquets, journal d'audit, ML-KEM pour les sauvegardes)
et dans le plan de migration ; FN-DSA (FIPS 206) est ajouté à la liste.

**§11 Seuil.** MuSig2 (BIP-327) et FROST (RFC 9591) sont des schémas Schnorr :
Bitcoin Taproot et les chaînes Ed25519. Les chaînes EVM demandent un multisig par
contrat ou un ECDSA à seuil. Le partage de Shamir (SLIP-39) reconstitue une clé :
c'est une sauvegarde, pas une signature à seuil.

**§12 Divulgation nulle.** Les blobs EIP-4844 reposent sur la cérémonie KZG, un
trusted setup. La 1.1 ne l'accepte que déclaré, comme toute autre clé de
vérification.

**§13 Temps constant.** Le temps constant « par construction » ne tient pas sur
les cibles JIT (JavaScript, JVM). Dans la 1.1, le temps constant vit dans les
primitives crypto natives, et les valeurs `@secret` ne s'utilisent qu'à travers
elles. *Fait :* les règles `@secret` du compilateur.

**§14 Entropie.** Signer ne demande pas de source d'entropie : les nonces ECDSA
sont déterministes (RFC 6979) et BIP-340 utilise un aléa auxiliaire. La règle
d'entropie déclarée concerne la génération de clés. *Fait.*

**§15 Portefeuilles matériels.** UOL ne génère pas de firmware : Ledger et
Trezor n'exécutent que leurs propres applications signées. L'hôte parle leur
protocole (APDU sur HID, WebUSB).

**§16 Clients légers.** `eth_getProof` (EIP-1186) prouve un compte contre une
racine d'état, qui demande encore un en-tête de confiance : la 1.1 l'associe au
client léger du comité de synchronisation d'Ethereum. BNB et Polygon n'ont pas
d'équivalent standard. Solana n'a pas de client léger qui vérifie les en-têtes ;
le substitut honnête est un nœud à soi plus un quorum. *Fait :* le quorum.

**§17, §19, §20 à §27.** Inchangés ; la licence est réglée comme la 1.0 le demande (voir plus haut).

## L'ordre du travail dans la 1.1

1. **Le noyau sûr** (fait ou presque) : adresses, simulation, bornes de frais,
   modes, refus, `watch` par adresse, `quorum`, refus localisés.
2. **Signature en Rust** avec des crates auditées, temps constant à l'intérieur. Fait.
3. **PSBT** (BIP-174/370) et **Taproot** (BIP-86), le flux air-gapped.
   Fait : PSBT version 0 pour les entrées P2WPKH et Taproot (chemin de clé), comptes BIP-86.
4. **Finalité et santé des nœuds comme types** : `Finality`, `Reorg`,
   `NodeHealth`, un reorg sur regtest détecté et affiché.
5. **Portefeuilles matériels** via leurs propres protocoles.
6. **walletlab et explorerlab pilotés par UOL**, le web d'abord.
7. **Clients légers** : SPV pour Bitcoin, comité de synchronisation plus
   EIP-1186 pour Ethereum.
8. **Modules ultérieurs** : signatures à seuil, post-quantique hors chaîne,
   divulgation nulle, agents crypto, cibles mobiles et embarquées natives.
9. **Durcissement de production** : fuzzing des parseurs, reorgs profonds, audit
   externe, SLSA niveau 3, avant toute mise en production.
