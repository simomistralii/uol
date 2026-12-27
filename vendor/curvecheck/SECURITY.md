# Security

## What this package is

A defensive evaluation of elliptic-curve parameters. It has no network code, no key handling,
no signing, and no secret material of any kind. Its inputs are the published constants of public
curves, and its outputs are verdicts.

## Reporting a problem

If you find a bug that makes the lab's *conclusions* wrong — a derivation that should fail and
passes, a criterion that is computed incorrectly, a cited value that does not match its source —
please open an issue. That is the most serious kind of bug this project can have, because a
reader may act on it.

If the bug has a security consequence of its own and should not be public before it is fixed,
use GitHub's private vulnerability reporting instead: the **Security** tab of this repository,
then **Report a vulnerability**. That button is the only reporting channel: there is no
security email address. The
[shared security policy](https://github.com/simomistralii/.github/blob/main/SECURITY.md) says what happens next.

If you believe you have found an actual weakness in one of the curves, this is not the place to
report it: tell the curve's standards body, the vendor, or a coordination centre. This lab cannot
coordinate a fix with them, and publishing it here first would be harmful.

## Supported versions

The latest release. There are no long-term support branches.
