# Contributing

Thanks for looking. This lab has one rule that matters more than the others:

**Every number in the report is either computed in this package or cited with a URL.**

If you add a check, say in the code whether it was computed or cited (`Check.how`), and add its
source to `sources.py` so it appears in `docs/sources.md`. If you add a curve, add its
parameters with the standard they come from, and add it to the test that checks `n * G = O`.

## Getting set up

```
python -m venv .venv
. .venv/bin/activate
pip install -e ".[dev]"
python -m pytest
python -m curvecheck selftest
ruff check src tests tools
mypy
python tools/generate_docs.py --check
python tools/figures.py --check
```

`python -m pytest` runs everything: the unit tests, the regression tests for bugs found in review,
the README tests (the table, the console blocks and the counts in `README.md` must match the code),
and the end-to-end tests, which run each command as a separate process from outside the checkout.
CI runs the end-to-end tests a second time against the built wheel.

## What a good change looks like

- A test that fails before the change and passes after it, against a published value where one
  exists.
- No new runtime dependency. The package is standard library only, on purpose: a reader who
  wants to check the arithmetic should not have to install a numerics stack.
- If you change anything that appears in the report, regenerate the docs and the figures:
  `python tools/generate_docs.py` and `python tools/figures.py`. If the summary table changes,
  update the README table between the `generated` markers; `tests/test_readme.py` says what it
  should be.
- If you find an error in the lab, say so plainly in the issue. Being wrong about a curve is
  exactly what this project is for finding out.

## Good first issues

See [`docs/good-first-issues.md`](docs/good-first-issues.md) for the ones picked to be
self-contained.

## Scope

The lab judges curves, not implementations, and it does not attempt attacks. A pull request
that adds key-recovery code for real curves is out of scope; one that adds a published attack's
*cost model*, with its source, is in scope.
