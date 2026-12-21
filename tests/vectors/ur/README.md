# Uniform Resources test vectors

`bcr.json` holds the Bytewords word list and the worked examples of two
Blockchain Commons research papers, copied as published:

- BCR-2020-012, Bytewords: the 256 words, the example seed's CBOR body, its
  CRC-32, its Bytewords in words and in the minimal form, and the "brutal"
  encoding of the bare payload;
- BCR-2020-005, Uniform Resources: two single-part `ur:seed/...` examples and
  one part of a multi-part UR (which UOL refuses, as it reads single parts only).

Source: https://github.com/BlockchainCommons/Research (papers
`bcr-2020-012-bytewords.md` and `bcr-2020-005-ur.md`), BSD-2-Clause-Patent.
The `eth-sign-request` and `eth-signature` layouts follow ERC-4527; no device
vectors are published with it, so those are checked by round trips, by anvil
and by the CDDL, not by a hardware wallet.
