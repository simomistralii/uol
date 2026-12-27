## What changes

<!-- One or two sentences: what a reader of the report or the code will see differently. -->

## How it is checked

<!-- The published value, test or independent computation that would have caught a mistake here. -->

## Checklist

- [ ] `python -m pytest` (unit, regression, README and end-to-end tests)
- [ ] `ruff check src tests tools` and `mypy`
- [ ] `curvecheck selftest`
- [ ] `python tools/generate_docs.py` and `python tools/figures.py` re-run if anything in the report changed
- [ ] Every new number is either computed in the package or cited in `sources.py` with a URL
