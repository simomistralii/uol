# Vendored components

Two of the user's own lab repositories are vendored here, at a pinned commit,
because neither is published on PyPI and UOL must build without network access.

| directory | repository | commit | license |
| --- | --- | --- | --- |
| `rpc-mesh/` | https://github.com/simomistralii/rpc-mesh | `20583d264b7b5fe32d250f83d67ae63b7eb9341e` | MIT |
| `registry-lab/` | https://github.com/simomistralii/registry-lab | `6573b0fcc4abae1d3576429b4b7ca771de4959e9` | MIT |

Only the source trees are kept: documentation assets and the repos' own `tools/`
directories are omitted. Each directory keeps its `LICENSE`, its tests and its
`pyproject.toml` so a reader can compare against upstream.

To update one:

```
git clone https://github.com/simomistralii/rpc-mesh /tmp/rpc-mesh
git -C /tmp/rpc-mesh checkout <new commit>
rm -rf vendor/rpc-mesh && cp -r /tmp/rpc-mesh vendor/rpc-mesh && rm -rf vendor/rpc-mesh/.git
```

Then update the commit in this file and in `sidecar/uol_mesh.py`, and run the
tests: the vendored code is not modified, so a failure means upstream changed
under UOL, which is exactly what the pin is for.
