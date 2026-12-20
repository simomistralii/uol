# What explorerlab would use

explorerlab reads only the user's own nodes, so today it cannot list an EVM
address's history: `eth_getLogs` misses ether moved inside contract calls, and
scanning every block per page view is too slow. indexer-lab keeps that history.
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

## What to keep in explorerlab

* Balances and current state still come from the node (`eth_getBalance`,
  `eth_call`); the index does not hold balances.
* Token symbols and decimals come from registry-lab for the tokens it lists;
  the index stores raw integer amounts.
* The index only answers for the chain in its `health.chain_id`; explorerlab
  should check that against the chain it is showing.
