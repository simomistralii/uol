# SLIP-39 test vectors

`vectors.json` is copied unchanged from https://github.com/trezor/python-shamir-mnemonic
(MIT licence, copyright SatoshiLabs). Each case is a description, a list of
share mnemonics, the master secret they recover with the passphrase "TREZOR" (or
an empty string when the set must be refused) and an xprv that UOL does not use.

The SLIP-39 wordlist that `uol-signer` embeds (`crates/uol-signer/src/data`) is
from https://github.com/satoshilabs/slips, slip-0039/wordlist.txt.
