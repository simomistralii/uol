# Ethereum light client sync vectors

Each file is one light client sync case of the Ethereum consensus
specification's tests (https://github.com/ethereum/consensus-specs, release
v1.6.0, `minimal.tar.gz`, `tests/minimal/<fork>/light_client/sync/pyspec_tests/`),
dedicated to the public domain under CC0 1.0. The bootstrap and the updates,
snappy-compressed SSZ in the release, are written here in the beacon node REST
API's JSON by `tools/lc_vectors.py`; the steps and their checks are unchanged.
Files are named `<fork>-<case>.json`. They are read by
`crates/uol-signer/tests/beacon.rs`.
