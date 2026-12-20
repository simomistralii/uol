# Vendored components

Three of the user's own lab repositories are vendored here, at a pinned commit,
because none of them is published on PyPI and UOL must build without network
access.

| directory | repository | commit | license |
| --- | --- | --- | --- |
| `rpc-mesh/` | https://github.com/simomistralii/rpc-mesh | `138f90498bc146569890b5ecb8268ab19f7a78eb` | MIT |
| `registry-lab/` | https://github.com/simomistralii/registry-lab | `18df3e9e` | MIT |
| `indexer-lab/` | https://github.com/simomistralii/indexer-lab | `ecd789c33b032fc768613e7c9c405c04be936ec6` | MIT |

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
so the pins move whenever a lab fixes one.

Only the source trees are kept: documentation assets are omitted. `rpc-mesh` and
`registry-lab` drop their `tools/` directories; `indexer-lab` keeps all four of
its `tools/` files (`fakechain.py`, `fakeutxo.py`, `fakesol.py` and
`figures.py`), because UOL's tests build real indexes against those fake chains
rather than against hand-written databases, and its own suite imports all of
them. Each directory keeps its `LICENSE`, its tests and its
`pyproject.toml` so a reader can compare against upstream.

To update one:

```
git clone https://github.com/simomistralii/rpc-mesh /tmp/rpc-mesh
git -C /tmp/rpc-mesh checkout <new commit>
rm -rf vendor/rpc-mesh && cp -r /tmp/rpc-mesh vendor/rpc-mesh && rm -rf vendor/rpc-mesh/.git
```

Then update the commit in this file (no sidecar module records a pin: they only
add `vendor/<name>/src` to `sys.path`), and run the
tests: the vendored code is not modified, so a failure means upstream changed
under UOL, which is exactly what the pin is for.
