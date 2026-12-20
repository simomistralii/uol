# Security policy

UOL is **unaudited research code**. It signs and broadcasts real transactions on
test networks and refuses mainnet by design; do not use it to hold value or to
protect a real key.

## How to report

Report through GitHub's private vulnerability reporting on this repository's
**Security** tab. That is the only channel: there is no security email address.
The shared policy for every lab in this account is
[simomistralii/.github/SECURITY.md](https://github.com/simomistralii/.github/blob/main/SECURITY.md);
where the two differ on *how* to report, that file wins.

Never send a real seed phrase, private key or API key. A throwaway key or a
published test vector reproduces anything this project can get wrong.

## What is in scope here

The compiler and interpreter (`crates/`), the sidecar (`sidecar/`), the vendored
labs under `vendor/`, and the properties this project claims:

* mainnet is refused (by chain ID, network name, genesis hash, and for history);
* a program cannot sign outside `mode sign`, and cannot reach the network in
  `mode audit`;
* `@secret` values cannot reach a branch condition, an index, or a print;
* key material is created only from a declared entropy source;
* a node call reaches only an operator-configured loopback or private endpoint.

A way around any of those is a security report, not a bug report.

## What needs a security review before merge

The list lives in the governance repository and is not restated here:
[SECURITY-REVIEW.md](https://github.com/simomistralii/governance/blob/main/SECURITY-REVIEW.md).
For this project that means, in practice, anything touching key derivation,
signing or transaction assembly, the parser's handling of untrusted input, the
egress rule, and the vendored tree's pins.
