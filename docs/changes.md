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

There are **zero RFCs** in the governance repository as of v0.2.0, so the process
has never been exercised. Every language decision recorded in
[`deviations.md`](deviations.md) was made before it existed and is documented
rather than proposed. The next change to the language's surface will be filed as
the first RFC, through the process as written, and this page will link it.
