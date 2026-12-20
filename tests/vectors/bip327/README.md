# BIP-327 test vectors

These files are the MuSig2 test vectors published with BIP-327, copied unchanged
from `bip-0327/vectors/` in https://github.com/bitcoin/bips. BIP-327 is by Jonas
Nick, Tim Ruffing and Elliott Jin, and is licensed BSD-3-Clause; the vectors
keep that licence. `det_sign_vectors.json` is left out: deterministic signing is
optional in BIP-327 and UOL does not build it.

`tests/test_musig.py` runs every vector against the Python reference and against
`uol-signer`; `crates/uol-signer/tests/vectors.rs` runs the nonce vectors in Rust.
