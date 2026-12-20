# Les refus, expliqués en français

UOL refuse plus qu'il n'accepte, et c'est le but : un portefeuille qui se trompe
de réseau coûte de l'argent. Chaque refus a un code stable, imprimé par le
compilateur ou par le sidecar, et la liste complète des 115 codes avec leur
message exact est dans [`docs/refusals.md`](../refusals.md) (en anglais, générée
depuis le code).

Les familles, et ce qu'elles veulent dire :

| famille | ce qu'elle refuse |
| --- | --- |
| `UOL-MODE-…` | un programme sans mode, ou un primitif hors de son mode : `audit` n'a pas de réseau, `read` ne signe pas |
| `UOL-CHAIN-…` | une chaîne sans réseau (« btc » seul), une chaîne que le registre ne connaît pas, une écriture non prouvée |
| `UOL-NET-…` | un réseau inconnu, ou un nœud qui n'est pas celui que le programme nomme |
| `UOL-NODE-…` | un nœud mal déclaré, ou une fonction qui attend un nœud et reçoit autre chose |
| `UOL-SEC-…` | une sortie réseau vers un hôte public, un secret qui fuit dans un test ou un index |
| `UOL-ENTROPY-…` | une clé créée sans source d'entropie déclarée, ou une source déterministe non marquée `@test-only` |
| `UOL-KEY-…` | une `KeyHandle` sérialisée ou exportée en logiciel sous `--secure-mode` |
| `UOL-HIST-…` | un historique sans base indexée, une base liée à une autre chaîne, une famille non indexée |
| `UOL-PKG-…` | un paquet non signé, une clé absente du fichier de confiance, une dépendance non résolue |
| `UOL-TYPE-…` | un type de la spécification reconnu mais non implémenté, dit comme tel |
| `UOL-FMT-…` | un formatage qui perdrait un commentaire |
| `UOL-AIRGAP-…` | n'importe quel appel réseau sous `--airgap` |
| `UOL-AGENT-…` | un agent qui dépasse son budget, qui déclare un agent, ou qui lit un secret extérieur |

Un code qui n'existe pas dans [`docs/refusals.md`](../refusals.md) n'existe pas :
cette page est générée depuis le code par `python tools/refusals.py`, et un test
échoue si elle est périmée.
