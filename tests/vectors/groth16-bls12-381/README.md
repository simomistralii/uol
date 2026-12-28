# A Groth16 proof on BLS12-381, in snarkjs's format

`cubic.json` is not taken from anywhere: it is made by the Groth16 setup and
prover written in `crates/uol-core/tests/zk.rs`, with zkcrypto's
`bls12_381`, from a deterministic seed, and that test makes it again and
compares (`UOL_REGEN_ZK=1 cargo test -p uol-core --test zk` rewrites it).
No snarkjs BLS12-381 proof could be had without running snarkjs, which is npm
code and is not run here.

The circuit is x^3 + x + 5 = y with x private and y public (x = 3, y = 35),
as an R1CS of three constraints plus the two snarkjs adds for public signals.
`verification_key` and `proof` are written as snarkjs writes them for the curve
`bls12381` (decimal coordinates, affine, G2 as `[[x.c0, x.c1], [y.c0, y.c1]]`);
`vk_alphabeta_12` is left out, as UOL does not read it. `g1_off_subgroup` and
`g2_off_subgroup` are points on the curves but outside the prime-order
subgroups, decompressed from the `deserialization_fails_not_in_G1` and
`deserialization_fails_not_in_G2` cases of ethereum/bls12-381-tests (CC0 1.0,
see `../bls/README.md`), for the tests of the subgroup check.

Read by `crates/uol-core/tests/zk.rs`, `crates/uol-core/tests/conformance.rs`,
`tests/test_zk_bls.py` and `examples/zk_bls.uol`.
