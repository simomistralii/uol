# Vendored components

Four of the user's own lab repositories are vendored here, at a pinned commit,
because UOL must build without network access and from code it can name by
hash. Three of them are not published on PyPI. The fourth, `curvecheck`, is
(0.1.1, the version at its pin), and is vendored anyway: the curve audit then
always runs through it, offline, on every machine, at a commit UOL names, where
an optional install from the index would leave the audit to whatever happens to
be installed.

| directory | repository | commit | license |
| --- | --- | --- | --- |
| `rpc-mesh/` | https://github.com/simomistralii/rpc-mesh | `138f90498bc146569890b5ecb8268ab19f7a78eb` | MIT |
| `registry-lab/` | https://github.com/simomistralii/registry-lab | `18df3e9e` | MIT |
| `indexer-lab/` | https://github.com/simomistralii/indexer-lab | `ecd789c33b032fc768613e7c9c405c04be936ec6` | MIT |
| `curvecheck/` | https://github.com/simomistralii/curvecheck | `6d75c8cb86bb3250ed8f22be2732ca7ce760fe6a` | MIT |

Why the pins are where they are: `rpc-mesh` is at `138f904`, which added
`from_registrylab` (so UOL reads registry-lab's checked data through rpc-mesh's
own adapter instead of converting entries by hand) and derives identity checks
for the Bitcoin family and Solana, not only for EVM. `registry-lab` is at the
commit UOL needs because UOL's chain identities come from it (five
testnet entries were added there for UOL: litecoin, dogecoin, arbitrum, optimism
and base) and registry-lab's `18df3e9` carries the Python 3.14 closed-pipe fix
that the larger export surfaced. `indexer-lab` is at `ecd789c3`: the first main that
indexes the Bitcoin family and Solana beside the EVM chains (what UOL's history
read covers), and past the commit that removed a personal address from its
SECURITY.md. A vendored copy of an old file is how a removed address comes back,
so the pins move whenever a lab fixes one. `curvecheck` is at `6d75c8c`, its
0.1.1 main: the release whose thirteen criteria, seed derivation and cost model
UOL's `audit(curve)` now runs beside its own checks (`docs/deviations.md`
section 133), and the commit after which its `tools/bump.py` also runs the test
suite, so the version string UOL reports as the backend cannot be a stale one.
No personal address appears anywhere in the copied tree at this pin.

Only the source trees are kept: documentation assets are omitted. `rpc-mesh`,
`registry-lab` and `curvecheck` drop their `tools/` directories; `indexer-lab` keeps all four of
its `tools/` files (`fakechain.py`, `fakeutxo.py`, `fakesol.py` and
`figures.py`), because UOL's tests build real indexes against those fake chains
rather than against hand-written databases, and its own suite imports all of
them. `curvecheck` drops `docs/assets/` and `tools/` (the figures and the
generators of its own docs), which nothing in UOL uses; so its own suite's four
figure tests and its README-link test need the upstream checkout, and its
end-to-end tests need the package installed (they run `python -I -m curvecheck`
on purpose). The rest of its suite runs from here:
`cd vendor/curvecheck && PYTHONPATH=src python3 -m pytest -p no:cacheprovider
--ignore=tests/test_e2e.py --ignore=tests/test_figures.py --deselect
tests/test_readme.py::test_relative_links_resolve`. Each directory keeps its `LICENSE`, its tests and its
`pyproject.toml` so a reader can compare against upstream.

To update one:

```
git clone https://github.com/simomistralii/rpc-mesh /tmp/rpc-mesh
git -C /tmp/rpc-mesh checkout <new commit>
rm -rf vendor/rpc-mesh && cp -r /tmp/rpc-mesh vendor/rpc-mesh && rm -rf vendor/rpc-mesh/.git
```

Then update the commit in this file (no sidecar module records a pin: they only
add `vendor/<name>/src` to `sys.path`; `uol_labs.py` reads curvecheck's commit
from this table to name the audit's backend), and run the
tests: the vendored code is not modified, so a failure means upstream changed
under UOL, which is exactly what the pin is for.
