# What explorerlab would use

explorerlab reads only the user's own nodes, so today it cannot list an
address's history: on EVM chains `eth_getLogs` misses ether moved inside
contract calls, Bitcoin Core has no address index, and a Solana node keeps
signatures per address only as far back as it is set to. Scanning every block
per page view is too slow. indexer-lab keeps that history, for all four.
This note is for a later explorerlab change; nothing in explorerlab was changed
here.

## Run the two side by side

```console
$ indexer-lab sync -c indexer.json --follow     # writes ethereum.sqlite
$ indexer-lab serve --db ethereum.sqlite         # http://127.0.0.1:8700/v1, read-only
```

## Calls

| explorerlab view | Call | Fields it would show |
| --- | --- | --- |
| address page, history tab | `GET /v1/address/<a>/history?limit=50` then `&cursor=<next_cursor>` | `entry` (`transaction` or `transfer`), `kind`, `block_number`, `tx_hash` / `hash`, `sender`, `recipient`, `value`, `token`, `token_id`, `detail` |
| address page, filters | `&kinds=native,internal` or `&kinds=erc20,erc721,erc1155`, `&token=<contract>` | |
| address page, header | `GET /v1/address/<a>/summary` | `transactions`, `sent`, `transfers` by kind, `first_block`, `last_block`, `tokens` |
| transaction page, "internal transfers" | `GET /v1/tx/<hash>` | `transfers` with `kind = internal` and `detail` (`call`, `create`, `create2`, `selfdestruct`) |
| a "how sure" line | `GET /v1/block/<n>` | `checked`, `unchecked`, `traces`, `trace_agreement`, `anchored` |
| a banner when the index lags | `GET /v1/health` and `GET /v1/coverage` | `tip`, `first_block`, `last_block`, `traces` ranges, `reorgs` |

Every history page carries `coverage.first_block` and `coverage.last_block`. An
empty page means "nothing between those blocks", and the page should say so,
not "no history".

## Bitcoin, Litecoin, Dogecoin and Solana

One index per chain, each served on its own port. `GET /v1/health` says the
`family` (`evm`, `bitcoin` or `solana`), and the same routes answer:

| explorerlab view | Call | Fields it would show |
| --- | --- | --- |
| Bitcoin-family address page | `GET /v1/address/<a>/history` (`kinds=received,spent`) | `kind`, `block_number`, `txid`, `value` (satoshis), `output` or `input`, and for a spend the output it `spends` |
| Bitcoin-family address header | `GET /v1/address/<a>/summary` | `outputs_received`, `outputs_spent`, `received_value`, `unspent_value`, `complete` |
| Bitcoin-family transaction page | `GET /v1/tx/<txid>` | `outputs` with addresses, `inputs` with the address and value of what they spent |
| Solana address page | `GET /v1/address/<a>/history` (`kinds=transaction,sol,fee,spl,reward`, `&token=<mint>`) | `kind`, `block_number` (the slot), `signature`, `delta`, `mint`, `account` |
| Solana address header | `GET /v1/address/<a>/summary` | `fee_payer_of`, `lamports_change`, `token_changes` |
| Solana transaction page | `GET /v1/tx/<signature>` | `fee`, `failed`, `changes` |

On Solana, a block row's `traces` is `meta` and its `trace_agreement` says how
many nodes reported the same results; explorerlab should show results taken
from one node as such.

## What to keep in explorerlab

* Balances and current state still come from the node (`eth_getBalance`,
  `eth_call`, `getBalance`, `scantxoutset`); the index does not hold balances.
* Token symbols and decimals come from registry-lab for the tokens it lists;
  the index stores raw integer amounts.
* The index only answers for the chain in its `health.chain` (and `chain_id` on EVM); explorerlab
  should check that against the chain it is showing.
