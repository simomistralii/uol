# UOL en français : l'essentiel

UOL (Universal One Language) est un langage pour écrire des portefeuilles et des
opérations sur chaîne : un seul fichier source, lisible par une personne et
exécutable par une machine. Il s'écrit en anglais, en français, en arabe ou en
mélange des trois, produit **un seul AST canonique** et s'exécute de la même
façon. Ce qui le distingue n'est pas ce qu'il permet, mais ce qu'il refuse, et
chaque refus porte un code (`UOL-…`) que la machine imprime.

Version : **v0.2.0**. Les documents de référence (spécification complète, liste
des écarts, tableaux par chaîne et par composant) sont en anglais ; cette page
donne l'essentiel et renvoie vers eux.

## Démarrage rapide

```console
$ git clone https://github.com/simomistralii/uol && cd uol
$ cargo build --release
$ ./target/release/uol run examples/wallet.en.uol --nodes nodes.toml
$ ./target/release/uol run examples/wallet.fr.uol --nodes nodes.toml   # mêmes lignes
$ ./target/release/uol ast examples/wallet.fr.uol                       # AST identique
```

Les nœuds sont locaux : `bitcoind` en regtest, `anvil`, `solana-test-validator`.
Aucun fournisseur RPC hébergé n'est accepté (`SEC-001`). Pour tout démarrer d'un
coup, [orchestra-lab](https://github.com/simomistralii/orchestra-lab) lance
Bitcoin Core, geth, un validateur Solana, rpc-mesh et indexer-lab avec une seule
commande ; voir [`docs/orchestra.md`](../orchestra.md).

## Les onze chaînes, et ce qu'elles valent

Bitcoin (regtest), Litecoin, Dogecoin, Ethereum, BNB, Polygon, Arbitrum,
Optimism, Base, Avalanche et Solana. Chaque nœud est identifié avant la première
lecture : hachage de genèse, identifiant de chaîne, nom de réseau, selon la
famille, et l'identité vient de `registry-lab` avec une citation épinglée.

Ce que cela prouve, exactement : trois familles ont tourné contre un vrai nœud
(`bitcoind` regtest, `anvil`, `solana-test-validator`) ; les autres sont exercées
contre des nœuds factices qui répondent leur propre identité. Le tableau
[`docs/PROVENANCE.md`](../PROVENANCE.md) dit, ligne par ligne, laquelle est
laquelle. **Rien ici ne prétend être prêt pour le mainnet** : le mainnet est
refusé par identifiant de chaîne, par nom de réseau, par hachage de genèse, et
pour l'historique.

## Où lire la suite

| document | contenu |
| --- | --- |
| [`docs/fr/spec-v1.1.md`](spec-v1.1.md) | la spécification d'origine, corrigée (v1.1), et l'ordre du travail |
| [`docs/SPEC.md`](../SPEC.md) | la spécification et ses addenda |
| [`docs/deviations.md`](../deviations.md) | chaque écart, et pourquoi |
| [`docs/PROVENANCE.md`](../PROVENANCE.md) | qui décide de l'identité, qui transporte, ce qui a été prouvé |
| [`docs/refusals.md`](../refusals.md) | les 235 codes de refus, générés depuis le code |
| [`docs/fr/refusals.md`](refusals.md) | les familles de refus, expliquées en français |
| [`docs/orchestra.md`](../orchestra.md) | la pile de démonstration en une commande |
| [`docs/ar/index.md`](../ar/index.md) | la même page en arabe |
