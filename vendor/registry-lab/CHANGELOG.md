# Changelog

## 0.1.0 (2026-12-20)

First release.

- 22 chains: Bitcoin (mainnet, testnet3, testnet4, signet, regtest), Litecoin, Dogecoin, Ethereum (Sepolia, Hoodi),
  BNB Smart Chain (testnet), Polygon (Amoy), Arbitrum One, OP Mainnet, Base, Avalanche C-Chain (Fuji), Solana
  (devnet, testnet).
- USDC and USDT deployments, ERC-20/165/721/1155 ABIs generated from the ERC documents.
- Every fact cites a file pinned at a commit, or is listed as unverified with the reason.
- Checks that re-derive Bitcoin-family genesis hashes, CAIP-2 ids, EIP-55 checksums and ERC-165 interface ids.
- Python API (`registrylab.load`), CLI (`registry-lab`), overlays, JSON export and JSON schemas.
- `tools/verify_sources.py` and `tools/live_check.py`, run weekly in CI.
