# Data format

The registry is the JSON under `src/registrylab/data/`. JSON schemas for the two file kinds are in
`src/registrylab/schema/`; the Python checks in `registrylab/validate.py` go further than the schemas (they
re-derive values), and both run in the test suite.

```
data/
  sources.json          every source cited anywhere, by id
  chains/<key>.json     one chain per file; the file name is the key
  tokens/<key>.json     the tokens registered on chain <key>
  abis/<name>.json      erc20, erc165, erc721, erc1155
```

An overlay directory has the same shape, every part optional.

## Chain

| Field | Type | Meaning |
| --- | --- | --- |
| `key` | string | lowercase letters, digits, dashes; unique; the file name |
| `name` | string | display name |
| `family` | `bitcoin` \| `evm` \| `solana` | which node interface and address rules apply |
| `network` | `mainnet` \| `testnet` \| `devnet` | |
| `parent` | key or null | a test network's mainnet |
| `aliases` | list of keys | other names that resolve to this chain; unique across the registry |
| `caip2` | string | must equal what CAIP-2 builds: `eip155:<chain_id>`, `bip122:<genesis[:32]>`, `solana:<genesis[:32]>` |
| `chain_id` | integer or null | EIP-155 chain ID; required for EVM, forbidden otherwise |
| `genesis` | `{number, hash}` or null | a block whose hash identifies the chain, normally block 0. EVM: `0x` + 64 lowercase hex; Bitcoin: 64 lowercase hex in display order; Solana: Base58 of 32 bytes |
| `native` | `{symbol, name, decimals, base_unit}` | the chain's own coin |
| `slip44` | integer or null | the SLIP-44 coin type registered for the chain's asset (1 for test networks) |
| `rpc` | list of `{url, kind, label}` | preference order; `public` must be `https://`, `local` must be on 127.0.0.1, localhost or [::1] |
| `bitcoin` | object or null | Bitcoin family only, see below |
| `notes` | list of strings | things a reader should know |
| `unverified` | list of `{field, why}` | facts the registry states without a citation, and why |
| `provenance` | `{fact: [{source, quote}]}` | where each fact comes from |

`bitcoin`: `chain_name` (what `getblockchaininfo.chain` reports), `p2pkh`, `p2sh`, `p2sh2` (Litecoin's second
script version) and `wif` version bytes, `xpub` and `xprv` (4-byte BIP-32 versions as hex), `bech32_hrp` (null
without segwit), `rpc_port`, and `genesis_header` (`version`, `prev_hash`, `merkle_root`, `time`, `bits`, `nonce`),
which must double-SHA-256 to `genesis.hash`.

### Facts that must be cited in the bundled data

| Family | Facts |
| --- | --- |
| evm | `chain_id`, `genesis.hash`, `native.symbol`, `native.decimals`, `slip44`, `rpc` |
| bitcoin | `genesis.hash`, `native.symbol`, `native.decimals`, `bitcoin.genesis_header`, `bitcoin.prefixes`, `bitcoin.rpc_port`, `bitcoin.chain_name`, `slip44` |
| solana | `genesis.hash`, `caip2`, `native.symbol`, `native.decimals`, `rpc`, `slip44` |

Each must appear in `provenance` or in `unverified`. Overlays are exempt.

## Tokens

`{"chain": "<key>", "tokens": [...]}`, each token with `symbol`, `name`, `standard` (`erc20`, `erc721`,
`erc1155` on EVM; `spl` on Solana), `address` (EIP-55 checksummed on EVM; Base58 mint on Solana), `decimals`,
`issuer`, `provenance` and `unverified`. In the bundled data the address must be cited.

## Sources

```json
"geth-config": {
  "kind": "git",
  "title": "go-ethereum genesis hashes",
  "repo": "ethereum/go-ethereum",
  "commit": "<40 hex>",
  "path": "params/config.go",
  "url": "https://github.com/ethereum/go-ethereum/blob/<commit>/params/config.go",
  "raw": "https://raw.githubusercontent.com/ethereum/go-ethereum/<commit>/params/config.go"
}
```

`kind: "web"` sources have `url` and `retrieved` (the date the page was read) instead. A quote must appear
verbatim in a git source; in a web page, ignoring case.

## ABIs

`{"name", "source", "interface_ids", "abi"}`. `abi` is a standard JSON ABI where each entry also names the
`interface` it belongs to; `Registry.abi()` drops that key. `interface_ids` holds the ERC-165 ids the ERC states,
which the tests recompute from the ABI.

## Export

`registry-lab export` writes `{"format": "registry-lab/1", "version", "chains", "tokens", "abis", "sources"}`. The
chain, token and source objects are the files above, unchanged, so a non-Python program can apply the same rules.
