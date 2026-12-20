<p align="center">
  <img src="docs/assets/banner.svg" alt="registry-lab: every chain in a ring around one registry, every fact cited" width="100%">
</p>

<p align="center">
  <a href="https://github.com/simomistralii/registry-lab/actions/workflows/ci.yml"><img alt="tests" src="https://github.com/simomistralii/registry-lab/actions/workflows/ci.yml/badge.svg"></a>
  <a href="https://github.com/simomistralii/registry-lab/actions/workflows/codeql.yml"><img alt="CodeQL" src="https://github.com/simomistralii/registry-lab/actions/workflows/codeql.yml/badge.svg"></a>
  <a href="https://github.com/simomistralii/registry-lab/actions/workflows/verify-sources.yml"><img alt="sources verified" src="https://github.com/simomistralii/registry-lab/actions/workflows/verify-sources.yml/badge.svg"></a>
  <a href="LICENSE"><img alt="License: MIT" src="https://img.shields.io/badge/license-MIT-blue"></a>
  <img alt="Runtime dependencies: none" src="https://img.shields.io/badge/runtime%20dependencies-none-2ee6d6">
  <img alt="Network at runtime: none" src="https://img.shields.io/badge/network%20at%20runtime-none-9b6bff">
  <img alt="Typed: mypy strict" src="https://img.shields.io/badge/typing-mypy%20strict-4c8dff">
</p>

<p align="center">
  <a href="#quick-start">Quick start</a> ·
  <a href="#why">Why</a> ·
  <a href="#chains">Chains</a> ·
  <a href="#how-a-fact-gets-in">How a fact gets in</a> ·
  <a href="#proving-which-chain-a-node-serves">Identity checks</a> ·
  <a href="#your-own-chains">Overlays</a> ·
  <a href="#what-is-not-verified">Not verified</a> ·
  <a href="#sources">Sources</a> ·
  <a href="#testing">Testing</a>
</p>

# registry-lab

**One registry of chains, tokens and ABIs for every lab, where each fact names the line of the file it came from.**

`registry-lab` holds what the other labs each kept their own copy of: chain IDs,
genesis hashes, CAIP-2 ids, native units, SLIP-44 coin types, Bitcoin version
bytes, default RPC endpoints, well-known token addresses and the standard ERC
ABIs. It ships as JSON with a small Python API and a CLI. It never touches the
network, has no dependencies, and refuses to load a file that breaks its rules.

The point is not the numbers, which are public. The point is that none of them
was typed from memory: each one carries a citation to a file pinned at a commit
(Bitcoin Core's `chainparams.cpp`, go-ethereum's `params/config.go`, the SLIP-44
table, the ERC documents…) with the exact text that states it, and where a value
can be re-derived, the tests derive it again.

| | |
| --- | --- |
| **Chains** | <!-- n:chains -->27<!-- /n --> (<!-- n:mainnets -->11<!-- /n --> mainnets): Bitcoin, Litecoin, Dogecoin, Ethereum, BNB Smart Chain, Polygon, Arbitrum, OP Mainnet, Base, Avalanche, Solana, and their test networks |
| **Tokens** | <!-- n:tokens -->14<!-- /n --> deployments of USDC and USDT, addresses checksummed |
| **ABIs** | <!-- n:abis -->4<!-- /n -->: ERC-20, ERC-165, ERC-721, ERC-1155, generated from the ERC documents |
| **Live** | every public endpoint asked which chain it serves, every token's `decimals()` read from its contract, weekly in CI |
| **Evidence** | <!-- n:citations -->300<!-- /n --> citations into <!-- n:sources -->48<!-- /n --> sources, <!-- n:pinned -->45<!-- /n --> of them pinned to a commit |
| **Re-derived** | <!-- n:rederived -->9<!-- /n --> Bitcoin-family genesis hashes recomputed from their headers; every CAIP-2 id; every interface id |
| **Admitted** | <!-- n:unverified -->11<!-- /n --> facts listed as unverified, with the reason, instead of guessed |
| **Runs on** | Python 3.10 to 3.14, standard library only |

## Quick start

```console
$ pip install git+https://github.com/simomistralii/registry-lab
$ registry-lab show polygon
name          Polygon PoS
key           polygon (aliases: matic, pol, polygon-pos)
family        evm
network       mainnet
caip-2        eip155:137
chain id      137 (0x89)
genesis       0xa9c28ce2141b56c474f1dc504bee9b01eb1bd7d1a507580d5519d4437a97de1b
native        POL (POL), 18 decimals, base unit wei
slip-44       966
rpc (public)  https://polygon-bor-rpc.publicnode.com  [publicnode]
rpc (public)  https://polygon.drpc.org  [dRPC]
tokens        USDC
note          The native token was renamed from MATIC to POL; SLIP-44 still lists coin type 966 as MATIC.
```

```python
from registrylab import load

reg = load()  # bundled data, checked on load
reg.chain("matic").chain_id  # 137  (keys and aliases, any case)
reg.by_chain_id("0x2105").name  # 'Base'  (eth_chainId's hex works as is)
reg.by_caip2("bip122:000000000019d6689c085ae165831e93").key  # 'bitcoin'
reg.chain("solana").rpc_urls("public")  # ['https://api.mainnet.solana.com']
reg.token("arbitrum", "USDC").address  # '0xaf88d065e77c8cC2239327C5EDb3A432268e5831'
reg.abi("erc20")  # a JSON ABI any web3 library takes
```

Every command:

```console
$ registry-lab list [--family evm] [--network testnet] [--json]
$ registry-lab show CHAIN [--json]
$ registry-lab rpc CHAIN [--kind public|local]
$ registry-lab identify --chain-id 0x89 | --genesis HASH | --caip2 ID
$ registry-lab probe CHAIN           # the JSON-RPC calls that prove which chain a node serves
$ registry-lab tokens CHAIN [--json]
$ registry-lab abi [erc20|erc165|erc721|erc1155]
$ registry-lab sources CHAIN [--field genesis.hash]
$ registry-lab check [--overlay DIR]
$ registry-lab export [--out registry.json]   # everything, for programs that are not Python
```

## Why

Before this repo, watchlab, chainlab, explorerlab, walletlab and hd-wallet-lab
each described chains in their own table, with their own names (`bnb`, `bsc`,
`binance`), their own endpoints and their own idea of a testnet. Nothing checked
that two of them agreed. A new component (rpc-mesh, an indexer, a one-command
devnet) would have started a sixth table.

`registry-lab` is the one table, with rules that make it hard to get wrong:

- **Cited or admitted.** In the bundled data, every fact a family needs (chain ID,
  genesis, native unit, SLIP-44, endpoints, Bitcoin version bytes…) is either
  quoted from a pinned source or listed under `unverified` with the reason. A
  file that does neither does not load.
- **Derived where possible.** CAIP-2 ids are built from the chain ID or genesis
  hash and compared; Bitcoin-family genesis hashes are re-hashed from the header
  fields `chainparams.cpp` passes to `CreateGenesisBlock`; ERC-165 interface ids
  are recomputed from the ABI and compared with the id each ERC states; every
  EVM address must carry a valid EIP-55 checksum.
- **Offline.** Loading the registry reads package files and nothing else. Only
  `tools/verify_sources.py` uses the network, to re-check the citations.

## Chains

<p align="center">
  <img src="docs/assets/chains.svg" alt="Every chain by family, with the chain ID or genesis prefix that identifies it" width="100%">
</p>

<!-- chains:start -->
| Chain | Key | CAIP-2 | Identified by | Native | Public RPC |
| --- | --- | --- | --- | --- | --- |
| Bitcoin | `bitcoin` | `bip122:000000000019d6689c085ae165831e93` | genesis 0000000000… | BTC | own node |
| Dogecoin ¹ | `dogecoin` | `bip122:1a91e3dace36e2be3bf030a65679fe82` | genesis 1a91e3dace… | DOGE | own node |
| Litecoin ¹ | `litecoin` | `bip122:12a765e31ffd4059bada1e25190f6e98` | genesis 12a765e31f… | LTC | own node |
| Arbitrum One | `arbitrum` | `eip155:42161` | chain ID 42161 | ETH | 2 |
| Avalanche C-Chain | `avalanche` | `eip155:43114` | chain ID 43114 | AVAX | 2 |
| Base | `base` | `eip155:8453` | chain ID 8453 | ETH | 2 |
| BNB Smart Chain | `bnb` | `eip155:56` | chain ID 56 | BNB | 2 |
| Ethereum | `ethereum` | `eip155:1` | chain ID 1 | ETH | 2 |
| OP Mainnet | `optimism` | `eip155:10` | chain ID 10 | ETH | 2 |
| Polygon PoS | `polygon` | `eip155:137` | chain ID 137 | POL | 2 |
| Solana | `solana` | `solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp` | genesis 5eykt4UsFv… | SOL | 1 |
| Bitcoin regtest ¹ | `bitcoin-regtest` | `bip122:0f9188f13cb7b2c71f2a335e3a4fc328` | genesis 0f9188f13c… | BTC | own node |
| Bitcoin signet (default) ¹ | `bitcoin-signet` | `bip122:00000008819873e925422c1ff0f99f7c` | genesis 0000000881… | BTC | own node |
| Bitcoin testnet3 ¹ | `bitcoin-testnet3` | `bip122:000000000933ea01ad0ee984209779ba` | genesis 0000000009… | BTC | own node |
| Bitcoin testnet4 ¹ | `bitcoin-testnet4` | `bip122:00000000da84f2bafbbc53dee25a72ae` | genesis 00000000da… | BTC | own node |
| Dogecoin testnet ¹ | `dogecoin-testnet` | `bip122:bb0a78264637406b6360aad926284d54` | genesis bb0a782646… | DOGE | own node |
| Litecoin testnet4 ¹ | `litecoin-testnet` | `bip122:4966625a4b2851d9fdee139e56211a0d` | genesis 4966625a4b… | LTC | own node |
| Arbitrum Sepolia ¹ | `arbitrum-sepolia` | `eip155:421614` | chain ID 421614 | ETH | own node |
| Avalanche Fuji C-Chain | `avalanche-fuji` | `eip155:43113` | chain ID 43113 | AVAX | 2 |
| Base Sepolia ¹ | `base-sepolia` | `eip155:84532` | chain ID 84532 | ETH | own node |
| BNB Smart Chain testnet (Chapel) | `bnb-testnet` | `eip155:97` | chain ID 97 | tBNB | 2 |
| Ethereum Hoodi | `ethereum-hoodi` | `eip155:560048` | chain ID 560048 | ETH | 1 |
| Ethereum Sepolia | `ethereum-sepolia` | `eip155:11155111` | chain ID 11155111 | ETH | 1 |
| OP Sepolia ¹ | `optimism-sepolia` | `eip155:11155420` | chain ID 11155420 | ETH | own node |
| Polygon Amoy | `polygon-amoy` | `eip155:80002` | chain ID 80002 | POL | 2 |
| Solana devnet | `solana-devnet` | `solana:EtWTRABZaYq6iMfeYKouRu166VU2xqa1` | genesis EtWTRABZaY… | SOL | 1 |
| Solana testnet | `solana-testnet` | `solana:4uhcVJyU9pJkvQyS88uRDiswHXSCkY3z` | genesis 4uhcVJyU9p… | SOL | 1 |
<!-- chains:end -->

¹ Something about this chain is not verified; see [What is not verified](#what-is-not-verified).

Bitcoin-family chains have no public RPC on purpose: an unauthenticated Bitcoin
Core RPC is rare and an explorer API is out of scope. Their `local` endpoint is
Bitcoin Core's (or Litecoin's, Dogecoin's) default RPC port, from `chainparamsbase.cpp`.

## How a fact gets in

<p align="center">
  <img src="docs/assets/provenance.svg" alt="Pinned sources feed citations; checks re-derive what they can; the registry holds the result" width="100%">
</p>

A chain file holds the values and, beside them, where each came from:

```json
"genesis": { "number": 0, "hash": "0x25a5cc106eea7138acab33231d7160d69cb777ee0c2c553fcddf5138993e6dd9" },
"provenance": {
  "genesis.hash": [
    { "source": "geth-config", "quote": "SepoliaGenesisHash = common.HexToHash(\"0x25a5cc10…\")" },
    { "source": "bor-config",  "quote": "SepoliaGenesisHash    = common.HexToHash(\"0x25a5cc10…\")" }
  ]
}
```

`sources.json` pins `geth-config` to go-ethereum's `params/config.go` at one
commit. `python tools/verify_sources.py` fetches every pinned file and fails if
any quote is not in it verbatim; the `verify-sources` workflow runs it every
week. `registry-lab sources CHAIN` prints the trail for one chain.

The full data format is in [docs/data-format.md](docs/data-format.md), with JSON
schemas in `src/registrylab/schema/` for programs in other languages.

## Proving which chain a node serves

A chain ID alone is a number anyone can configure, and a genesis hash alone is
not unique: Ethereum and Ethereum Classic share block 0, and so do Avalanche and
its Fuji testnet. `identity_checks()` returns the read-only calls that together
pin a node to one registered chain, which is what an RPC health check should ask:

```console
$ registry-lab probe avalanche-fuji
{"chain": "avalanche-fuji", "checks": [
  {"request": {"jsonrpc": "2.0", "id": 1, "method": "eth_chainId", "params": []}, "expect": "0xa869", …},
  {"request": {"jsonrpc": "2.0", "id": 2, "method": "eth_getBlockByNumber", "params": ["0x0", false]},
   "field": "hash", "expect": "0x31ced5b9…", …}]}
$ registry-lab identify --genesis 0x31ced5b9beb7f8782b014660da0cb18cc409f121f408186886e1ca3e8eeca96b
avalanche       Avalanche C-Chain       chain ID 43114
avalanche-fuji  Avalanche Fuji C-Chain  chain ID 43113
several chains match: ask the node for its chain ID as well
```

```python
for check in reg.chain("polygon").identity_checks():
    answer = my_rpc_call(check.request())["result"]
    assert check.matches(answer), f"not Polygon: {check.what} is {answer!r}"
```

Bitcoin-family nodes are asked `getblockhash 0` and `getblockchaininfo.chain`
(`main`, `test`, `testnet4`, `signet`, `regtest`); Solana nodes `getGenesisHash`.

## Your own chains

An overlay is a directory shaped like the bundled `data/` folder. Its chain files
are checked by the same rules (except the citation rule) and replace bundled
chains with the same key:

```console
$ mkdir -p mine/chains && cat > mine/chains/anvil.json <<'EOF'
{"key": "anvil", "name": "Local anvil", "family": "evm", "network": "devnet",
 "caip2": "eip155:31337", "chain_id": 31337,
 "native": {"symbol": "ETH", "name": "Ether", "decimals": 18, "base_unit": "wei"},
 "rpc": [{"url": "http://127.0.0.1:8545", "kind": "local"}]}
EOF
$ registry-lab --overlay mine identify --chain-id 31337
anvil   anvil   chain ID 31337
```

```python
reg = load("mine")  # bundled + yours; load("mine", bundled=False) for yours only
```

A public endpoint must be `https://`; a local one must be on `127.0.0.1`,
`localhost` or `[::1]`. A CAIP-2 id that disagrees with the chain ID is refused,
and so is a name or CAIP-2 id already taken by another chain.

## What is not verified

Said plainly, generated from the data:

<!-- unverified:start -->
- **dogecoin** `native.base_unit`: 'koinu' is the community name; no pinned source states it.
- **litecoin** `native.base_unit`: 'litoshi' is the community name; no pinned source states it.
- **bitcoin-regtest** `native.symbol`: test coins use the mainnet unit name; no source gives them a symbol of their own.
- **bitcoin-signet** `native.symbol`: test coins use the mainnet unit name; no source gives them a symbol of their own.
- **bitcoin-testnet3** `native.symbol`: test coins use the mainnet unit name; no source gives them a symbol of their own.
- **bitcoin-testnet4** `native.symbol`: test coins use the mainnet unit name; no source gives them a symbol of their own.
- **dogecoin-testnet** `native.base_unit`: 'koinu' is the community name; no pinned source states it.
- **litecoin-testnet** `native.base_unit`: 'litoshi' is the community name; no pinned source states it.
- **arbitrum-sepolia** `genesis.hash`: no node for this chain was reachable from the machine that pinned it, so its block 0 hash is not recorded.
- **base-sepolia** `genesis.hash`: no node for this chain was reachable from the machine that pinned it, so its block 0 hash is not recorded.
- **optimism-sepolia** `genesis.hash`: no node for this chain was reachable from the machine that pinned it, so its block 0 hash is not recorded.
<!-- unverified:end -->

The public endpoints are the ones the cited registries list. On 2026-12-20
`tools/live_check.py` asked every one of them from GitHub Actions: all 15 chains
with public endpoints answered with the registry's chain ID and block 0 hash
(Solana: genesis hash), and every EVM token contract returned the registered
`decimals()`. Those readings are cited as the `live-check` source and repeated
weekly. Two publicnode endpoints (Base, BNB) refused GitHub's runners with 403
that day; `rpc.sepolia.org` answered 404 and is no longer listed. Circle's and
Tether's address pages are web pages, not pinned files: the weekly workflow
re-reads them, every EVM address passes its EIP-55 checksum, and the Solana
mints are confirmed by the Solana Labs token list as a second source.

Findings that matter for the other labs, from building this:

- Base was removed from the OP Superchain Registry in April 2026; its genesis is
  pinned to the last registry version that listed it.
- Agave now calls Solana's mainnet URL `https://api.mainnet.solana.com` and the
  `mainnet-beta` name deprecated.
- `bsc-dataseed.bnbchain.org` and `polygon-rpc.com`, used as defaults elsewhere,
  are not in the ethereum-lists entries for those chains, so they are not here.
- Ethereum and Ethereum Classic share a genesis block, and so do Avalanche and
  Fuji: a health check that compares only the genesis hash accepts the wrong chain.

## Sources

<!-- sources:start -->
| Source | Pinned at | Quotes |
| --- | --- | --- |
| [Bitcoin Core chain parameters](https://github.com/bitcoin/bitcoin/blob/fa1cd87f2223bfa5617cb7c583c826ddf34a3a87/src/kernel/chainparams.cpp) | `fa1cd87f22` | 43 |
| [SLIP-44 registered coin types](https://github.com/satoshilabs/slips/blob/c17ce8f8e7d9efd98817f39d75e35db644cd0d1f/slip-0044.md) | `c17ce8f8e7` | 35 |
| [Litecoin Core chain parameters](https://github.com/litecoin-project/litecoin/blob/817a1574fa96190d65247cf1d789f89fc96415db/src/chainparams.cpp) | `817a1574fa` | 17 |
| [Dogecoin Core chain parameters](https://github.com/dogecoin/dogecoin/blob/13ab626ec4d18fdf4e6c82eac8b84e8831cbc667/src/chainparams.cpp) | `13ab626ec4` | 16 |
| [tools/live_check.py against public nodes (GitHub Actions)](https://github.com/simomistralii/registry-lab/actions/runs/50602245679) | read 2026-12-20 | 15 |
| [Circle: USDC contract addresses](https://developers.circle.com/stablecoins/usdc-contract-addresses) | read 2026-12-20 | 11 |
| [Circle stablecoin-evm deployment defaults](https://github.com/circlefin/stablecoin-evm/blob/fc85788bc7c23cefe3df1a757133048bfddadeaa/.env.example) | `fc85788bc7` | 9 |
| [Foundry `cast chain` genesis table](https://github.com/foundry-rs/foundry/blob/9096c7455d4fdc8353dcabad247b42da78794d5a/crates/cast/src/args.rs) | `9096c7455d` | 9 |
| [Agave CLI cluster URLs](https://github.com/anza-xyz/agave/blob/a2d903634284021235b00e57da3e26633c6046ad/cli-config/src/config_input.rs) | `a2d9036342` | 6 |
| [CAIP-2 for BIP-122 chains](https://github.com/ChainAgnostic/namespaces/blob/30e7faf3b61dc96fdf69117be91f330686859aaf/bip122/caip2.md) | `30e7faf3b6` | 6 |
| [Solana SDK: lamports per SOL](https://github.com/anza-xyz/solana-sdk/blob/c64de3982894f2f52d21ce84d89b7eae54fb2424/native-token/src/lib.rs) | `c64de39828` | 6 |
| [Solana Labs token list (archived)](https://github.com/solana-labs/token-list/blob/70844e3f4fa1c0e359ebefcd73fb6cc142b33476/src/tokens/solana.tokenlist.json) | `70844e3f4f` | 6 |
| [Bitcoin Core: one coin in satoshis](https://github.com/bitcoin/bitcoin/blob/fa1cd87f2223bfa5617cb7c583c826ddf34a3a87/src/consensus/amount.h) | `fa1cd87f22` | 5 |
| [Bitcoin Core RPC ports](https://github.com/bitcoin/bitcoin/blob/fa1cd87f2223bfa5617cb7c583c826ddf34a3a87/src/chainparamsbase.cpp) | `fa1cd87f22` | 5 |
| [Bitcoin Core chain names](https://github.com/bitcoin/bitcoin/blob/fa1cd87f2223bfa5617cb7c583c826ddf34a3a87/src/util/chaintype.cpp) | `fa1cd87f22` | 5 |
| [ethereum-lists/chains: eip155-1](https://github.com/ethereum-lists/chains/blob/9208aeeacc41ec990b8f156434000c4f1ddd95e6/_data/chains/eip155-1.json) | `9208aeeacc` | 5 |
| [ethereum-lists/chains: eip155-10](https://github.com/ethereum-lists/chains/blob/9208aeeacc41ec990b8f156434000c4f1ddd95e6/_data/chains/eip155-10.json) | `9208aeeacc` | 5 |
| [ethereum-lists/chains: eip155-137](https://github.com/ethereum-lists/chains/blob/9208aeeacc41ec990b8f156434000c4f1ddd95e6/_data/chains/eip155-137.json) | `9208aeeacc` | 5 |
| [ethereum-lists/chains: eip155-42161](https://github.com/ethereum-lists/chains/blob/9208aeeacc41ec990b8f156434000c4f1ddd95e6/_data/chains/eip155-42161.json) | `9208aeeacc` | 5 |
| [ethereum-lists/chains: eip155-43113](https://github.com/ethereum-lists/chains/blob/9208aeeacc41ec990b8f156434000c4f1ddd95e6/_data/chains/eip155-43113.json) | `9208aeeacc` | 5 |
| [ethereum-lists/chains: eip155-43114](https://github.com/ethereum-lists/chains/blob/9208aeeacc41ec990b8f156434000c4f1ddd95e6/_data/chains/eip155-43114.json) | `9208aeeacc` | 5 |
| [ethereum-lists/chains: eip155-56](https://github.com/ethereum-lists/chains/blob/9208aeeacc41ec990b8f156434000c4f1ddd95e6/_data/chains/eip155-56.json) | `9208aeeacc` | 5 |
| [ethereum-lists/chains: eip155-80002](https://github.com/ethereum-lists/chains/blob/9208aeeacc41ec990b8f156434000c4f1ddd95e6/_data/chains/eip155-80002.json) | `9208aeeacc` | 5 |
| [ethereum-lists/chains: eip155-8453](https://github.com/ethereum-lists/chains/blob/9208aeeacc41ec990b8f156434000c4f1ddd95e6/_data/chains/eip155-8453.json) | `9208aeeacc` | 5 |
| [ethereum-lists/chains: eip155-97](https://github.com/ethereum-lists/chains/blob/9208aeeacc41ec990b8f156434000c4f1ddd95e6/_data/chains/eip155-97.json) | `9208aeeacc` | 5 |
| [Polygon Bor genesis hashes](https://github.com/maticnetwork/bor/blob/e479c006fe3df826ab12d65f7b76050c31180cdb/params/config.go) | `e479c006fe` | 4 |
| [ethereum-lists/chains: eip155-11155111](https://github.com/ethereum-lists/chains/blob/9208aeeacc41ec990b8f156434000c4f1ddd95e6/_data/chains/eip155-11155111.json) | `9208aeeacc` | 4 |
| [ethereum-lists/chains: eip155-560048](https://github.com/ethereum-lists/chains/blob/9208aeeacc41ec990b8f156434000c4f1ddd95e6/_data/chains/eip155-560048.json) | `9208aeeacc` | 4 |
| [Litecoin Core RPC ports](https://github.com/litecoin-project/litecoin/blob/817a1574fa96190d65247cf1d789f89fc96415db/src/chainparamsbase.cpp) | `817a1574fa` | 4 |
| [Avalanche Rosetta configuration](https://github.com/ava-labs/avalanche-rosetta/blob/cd994a4770e80de1ebe034953d41cebcabfba987/README.md) | `cd994a4770` | 3 |
| [CAIP-2 for Solana](https://github.com/ChainAgnostic/namespaces/blob/30e7faf3b61dc96fdf69117be91f330686859aaf/solana/caip2.md) | `30e7faf3b6` | 3 |
| [ethereum-lists/chains: eip155-11155420](https://github.com/ethereum-lists/chains/blob/9208aeeacc41ec990b8f156434000c4f1ddd95e6/_data/chains/eip155-11155420.json) | `9208aeeacc` | 3 |
| [ethereum-lists/chains: eip155-421614](https://github.com/ethereum-lists/chains/blob/9208aeeacc41ec990b8f156434000c4f1ddd95e6/_data/chains/eip155-421614.json) | `9208aeeacc` | 3 |
| [ethereum-lists/chains: eip155-84532](https://github.com/ethereum-lists/chains/blob/9208aeeacc41ec990b8f156434000c4f1ddd95e6/_data/chains/eip155-84532.json) | `9208aeeacc` | 3 |
| [Dogecoin Core RPC ports](https://github.com/dogecoin/dogecoin/blob/13ab626ec4d18fdf4e6c82eac8b84e8831cbc667/src/chainparamsbase.cpp) | `13ab626ec4` | 3 |
| [go-ethereum genesis hashes](https://github.com/ethereum/go-ethereum/blob/07542c4ae37eb2f42d2dfc441df709d5010765f1/params/config.go) | `07542c4ae3` | 3 |
| [Solana SDK cluster genesis hashes](https://github.com/anza-xyz/solana-sdk/blob/c64de3982894f2f52d21ce84d89b7eae54fb2424/cluster-type/src/lib.rs) | `c64de39828` | 3 |
| [OP Superchain Registry: Base (last version before its removal in #1212)](https://github.com/ethereum-optimism/superchain-registry/blob/720185c32b0599fa31b14f101cbc990ec39c0a36/superchain/configs/mainnet/base.toml) | `720185c32b` | 3 |
| [OP Superchain Registry: OP Mainnet](https://github.com/ethereum-optimism/superchain-registry/blob/f03068f75ce200dd39c6f77639015cc6fc413d34/superchain/configs/mainnet/op.toml) | `f03068f75c` | 3 |
| [Tether: supported protocols](https://tether.to/en/supported-protocols/) | read 2026-12-20 | 3 |
| [BNB Smart Chain client genesis hashes](https://github.com/bnb-chain/bsc/blob/51bc0a1158d93e30c02113d188dab676c4dd1c7f/params/config.go) | `51bc0a1158` | 2 |
| [Dogecoin Core: one coin in base units](https://github.com/dogecoin/dogecoin/blob/13ab626ec4d18fdf4e6c82eac8b84e8831cbc667/src/amount.h) | `13ab626ec4` | 2 |
| [Litecoin Core: one coin in base units](https://github.com/litecoin-project/litecoin/blob/817a1574fa96190d65247cf1d789f89fc96415db/src/amount.h) | `817a1574fa` | 2 |
| [go-ethereum default ports](https://github.com/ethereum/go-ethereum/blob/07542c4ae37eb2f42d2dfc441df709d5010765f1/node/defaults.go) | `07542c4ae3` | 1 |
| [ERC-1155 multi token standard](https://github.com/ethereum/ERCs/blob/1325d22d77de61030c2a4b7fe26a7b74c286486a/ERCS/erc-1155.md) | `1325d22d77` | ABIs |
| [ERC-165 interface detection](https://github.com/ethereum/ERCs/blob/1325d22d77de61030c2a4b7fe26a7b74c286486a/ERCS/erc-165.md) | `1325d22d77` | ABIs |
| [ERC-20 token standard](https://github.com/ethereum/ERCs/blob/1325d22d77de61030c2a4b7fe26a7b74c286486a/ERCS/erc-20.md) | `1325d22d77` | ABIs |
| [ERC-721 non-fungible token standard](https://github.com/ethereum/ERCs/blob/1325d22d77de61030c2a4b7fe26a7b74c286486a/ERCS/erc-721.md) | `1325d22d77` | ABIs |
<!-- sources:end -->

## Testing

```console
$ pip install -e ".[dev]"
$ pytest                               # offline: data rules, re-derivations, API, CLI, end to end
$ python tools/figures.py --check      # figures and the tables above match the data
$ python tools/abis_from_ercs.py --check   # needs network: ABIs match the pinned ERCs
$ python tools/verify_sources.py           # needs network: every quote is in its pinned file
```

The suite corrupts good files one field at a time to show each rule catches its
mistake, checks EIP-55 and Keccak against published vectors, re-hashes a Bitcoin
block the registry does not contain, and runs the CLI in fresh processes from
outside the checkout. CI repeats the end-to-end tests against the built wheel.

## Licence

MIT. Facts are not copyrightable; the quoted lines are short excerpts cited for
verification, each linked to its source.
