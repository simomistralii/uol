# Recorded node answers

These `.io` files are copied unchanged from
[ethereum/execution-apis](https://github.com/ethereum/execution-apis) at commit
`074c220c6a19b89f5c75642c23a44e036c35a60c`, directory `tests/`. Each holds a
JSON-RPC request (`>>`) and the answer a go-ethereum node gave (`<<`) on the
hive test chain. That repository is released under CC0 1.0 (public domain).

indexer-lab's tests check its encoders and verifier against these answers:
header hashes, transaction hashes for types 0 to 4, signature recovery, the raw
transaction, receipt and header encodings, trie roots, and call traces. None of
the data was written by indexer-lab, so the tests cannot pass by agreeing with
themselves.
