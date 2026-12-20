# `uol` for Python

Call a UOL module from Python in process. No subprocess, no shelling out: this
package loads the shared library built from `crates/uol-abi`, which holds the
same interpreter `uol run` uses.

```console
$ cargo build                     # in the UOL checkout: builds target/debug/libuol_abi.so
$ python3 -c 'import sys; sys.path.insert(0, "bindings/python"); import uol
m = uol.load("examples/bindings.uol")
print(m.add(2, 3))                # 5
print(m.greet("world"))           # hello, world
print(m.functions["add"])         # {"name": "add", "params": [...], "returns": "int"}'
```

Or install it: `pip install -e bindings/python`.

Errors are UOL's own: a wrong number of arguments raises
`uol.UolError` with `code == "UOL-ARITY-001"`, an unknown function
`UOL-NAME-004`. A Python value with no UOL type (a set, bytes, a non-string map
key) is refused as `UOL-BIND-001` before the call. A module that declares a node,
holds a secure zone or prints at the top level is refused at load
(`UOL-BIND-004`, `UOL-BIND-003`), and a function that reaches for the sidecar is
refused when it runs (`UOL-BIND-005`), because the bindings do not start one.

The library is found through `UOL_ABI` if set, otherwise in `target/debug` or
`target/release` of the checkout.
