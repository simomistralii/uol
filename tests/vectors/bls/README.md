# BLS12-381 test vectors

`bls12-381-tests.json` gathers, unchanged, the `fast_aggregate_verify`, `verify`,
`hash_to_G2`, `deserialization_G1` and `deserialization_G2` cases of
https://github.com/ethereum/bls12-381-tests, release v0.1.2
(`bls_tests_json.tar.gz`), dedicated to the public domain under CC0 1.0. The
first two use Ethereum's ciphersuite `BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_POP_`;
`hash_to_G2` uses RFC 9380's test tag. They are read by
`crates/uol-signer/tests/beacon.rs`.
