# ML-KEM-768 test vectors

`ml-kem-768.json` is a subset of NIST's Automated Cryptographic Validation
Protocol (ACVP) vectors for ML-KEM (FIPS 203), taken from
https://github.com/usnistgov/ACVP-Server (`gen-val/json-files/ML-KEM-keyGen-FIPS203`
and `ML-KEM-encapDecap-FIPS203`), a work of the United States government and in
the public domain. Only the ML-KEM-768 cases are kept:

- `keygen`: 10 cases, the seeds d and z with the SHA-256 of the expected
  encapsulation and decapsulation keys (the keys themselves are long);
- `encap`: 5 cases, an encapsulation key and m, with the ciphertext and the
  shared secret;
- `decap`: 10 cases, valid and modified ciphertexts, with the shared secret
  (the implicit rejection value for a modified one);
- `ek_check`: 10 cases of the encapsulation-key check, valid and invalid.

They are read by `ml_kem_768_nist_acvp_vectors` in
`crates/uol-signer/tests/vectors.rs`.
