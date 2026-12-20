# How changes to UOL are decided, and which ones need review

This project does not keep its own process document. The process lives in
[simomistralii/governance](https://github.com/simomistralii/governance) and UOL
follows it:

| question | where the answer is |
| --- | --- |
| who decides, and how | [GOVERNANCE.md](https://github.com/simomistralii/governance/blob/main/GOVERNANCE.md) |
| when a change needs an RFC | [rfcs/README.md](https://github.com/simomistralii/governance/blob/main/rfcs/README.md) |
| which changes need a security review | [SECURITY-REVIEW.md](https://github.com/simomistralii/governance/blob/main/SECURITY-REVIEW.md) |
| how to report a vulnerability | [`SECURITY.md`](../SECURITY.md) and the shared policy in [.github](https://github.com/simomistralii/.github/blob/main/SECURITY.md) |
| which labs these rules cover | [LABS.md](https://github.com/simomistralii/governance/blob/main/LABS.md) |

For UOL specifically, a change to the language's surface (a keyword, a builtin,
a chain key's shape, the canonical AST), to what a program may contact, or to
anything that signs or broadcasts goes through an RFC there before it lands here.

## The honest state of that process

Every language decision recorded in [`deviations.md`](deviations.md) before
2026-12-20 was made before this process existed and is documented rather than
proposed. The process had its first real use on 2026-12-20:

| RFC | what it proposes | status |
| --- | --- | --- |
| [0001](https://github.com/simomistralii/governance/pull/1) | a per-node method allowlist, and a read-only run | Discussion; maintainer position posted 20 December, window to 27 December |
| [0002](https://github.com/simomistralii/governance/pull/2) | what happens when a proposal gets no response | Discussion; maintainer position posted 20 December |
| [0003](https://github.com/simomistralii/governance/pull/4) | threshold signatures with MuSig2 | Discussion; maintainer position 20 December: lean accept |
| [0004](https://github.com/simomistralii/governance/pull/5) | Bitcoin inclusion proofs, verified locally | Discussion; maintainer position 20 December: lean accept |
| [0006](https://github.com/simomistralii/governance/pull/6) | signing through a KeyHandle in a compiled target | Discussion; maintainer position 20 December: lean defer, until a host adapter can be tested against something real |

None of the last three has any code behind it, and none will until it is accepted:
each is a language-surface change, and the process says so. RFC 0006 is the one
that matters for the embedded story - a compiled program cannot sign at all today,
because `UOL-KEY-001` refuses a `KeyHandle` signature at check time, before any
host exists.

It proposes a new clause on the node declaration, which is a change to the
language's surface and to what a program may contact, so it is exactly the kind
of change that has to go through this process before it lands here.

The implementation exists already and is opt-in: a node with no `allow` clause
behaves exactly as it does today, and `--read-only` is off unless a run asks for
it. Acceptance flips the default, and that is the only behaviour the discussion
decides. Until it is accepted, nothing here calls either half protection.

The maintainer position of 20 December answers the RFC's two open questions -
`allow` takes exact method names and no wildcards, and the read table lives in UOL
rather than in registry-lab - and leans toward acceptance. It is a position in a
discussion, not a decision: the window runs to 27 December and the final comment
period follows it.
