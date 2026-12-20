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
| [0001](https://github.com/simomistralii/governance/blob/main/rfcs/0001-node-method-allowlist.md) | a per-node method allowlist, and a read-only run | Discussion |

It proposes a new clause on the node declaration, which is a change to the
language's surface and to what a program may contact, so it is exactly the kind
of change that has to go through this process before it lands here. The
implementation in UOL waits for the RFC to be accepted, and this page will say so
when it is.
