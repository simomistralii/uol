# Contributing

Thank you for helping.

1. `pip install -e ".[dev]"`
2. Write a test that fails without your change. A node that misbehaves in a new
   way goes in `tools/fakechain.py` (EVM), `tools/fakeutxo.py` (Bitcoin family)
   or `tools/fakesol.py` (Solana) as a new lie, so every test can use it.
3. `python -m pytest`, `ruff check src tests tools`, `ruff format src tests tools`, `mypy`.
4. If your change alters a figure or the README's demo block, run
   `python tools/figures.py` and commit the result; CI checks they match the code.

Ground rules:

* Runtime dependencies: the standard library, registry-lab and rpc-mesh. The
  C backends in the `fast` extra are optional and must give the same results.
* No hosted APIs or explorers, anywhere. The test suite fails on any connection
  that is not to 127.0.0.1.
* A new encoding (a transaction type, a header field) needs a test against an
  answer recorded from a real node, not only against `fakechain.py`, which uses
  the same encoder and so cannot catch it being wrong.
* Claim in the README only what the code does and a test shows.
