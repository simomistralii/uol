# Contributing

Adding or changing a fact means adding its evidence:

1. Find a source that states it: preferably a file in the project's own repository (client code, a registry the
   project maintains), pinned to a commit. Add it to `src/registrylab/data/sources.json`.
2. Put the value in the chain or token file, and a citation in its `provenance` with a `quote`: a short piece of text
   that appears verbatim in the pinned file and contains the value.
3. If no such source exists, list the field under `unverified` with the reason. Do not guess.
4. Run `pytest`, `python tools/figures.py`, and (with network) `python tools/verify_sources.py`.

`registry-lab check --overlay DIR` validates a directory of your own files with the same rules, without the
citation requirement.

Code style: `ruff check .`, `ruff format .`, `mypy` (strict). No runtime dependencies.
