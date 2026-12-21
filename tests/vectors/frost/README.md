# FROST test vectors

These files are copied unchanged from two crates of the Zcash Foundation's
FROST implementation (https://github.com/ZcashFoundation/frost, licensed MIT or
Apache-2.0), as published on crates.io at version 2.1.0, from each crate's
`tests/helpers/` directory:

- `rfc9591-secp256k1.json` and `rfc9591-secp256k1-big-identifier.json`, from
  `frost-secp256k1`: the ciphersuite FROST(secp256k1, SHA-256) of RFC 9591,
  section 6.5. The first file has the inputs of RFC 9591's appendix E.5 (group
  key `02f37c34…7b4f`, message "test", signers 1 and 3). The RFC text itself
  could not be fetched from the machine these files were added on, so the
  outputs were not compared with it byte by byte.
- `taproot.json` and `taproot-big-identifier.json`, from `frost-secp256k1-tr`:
  the BIP-340 variant, "FROST-secp256k1-SHA256-TR-v1", whose signatures are
  ordinary 64-byte Schnorr signatures.

`tests/test_frost.py` runs all four: key shares, nonces and commitments, binding
factors, signature shares and the final signature.
