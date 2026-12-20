# Security

registry-lab is data plus a reader. It has no network code at runtime, holds no keys and signs nothing.

The data matters, though: a wrong chain ID, genesis hash, endpoint or token address could send another program to
the wrong chain or the wrong contract. If you find a value that is wrong, or a citation that does not say what the
registry claims, please report it privately through GitHub's "Report a vulnerability" on this repository if it
could cause loss, and as a normal issue otherwise.

Every value should be checkable: `registry-lab sources CHAIN` shows the pinned file and the quoted line, and
`python tools/verify_sources.py` re-checks all of them.
