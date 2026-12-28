# Bindings: calling a UOL module from another language

A UOL module is a set of functions. The bindings make those functions callable
from a host language in process, so a Python or JavaScript program gets a real
return value instead of a subprocess and a string to parse.

The bindings are not a second implementation of the language. They load a
shared library built from this repository, which holds the same interpreter
`uol run` uses, so a module that works on the command line works here, with the
same checks and the same codes.

## Python

```console
$ cargo build                      # builds target/debug/libuol_abi.so
$ pip install -e bindings/python   # or: sys.path.insert(0, "bindings/python")
```

```python
import uol

module = uol.load("examples/bindings.uol")
module.add(2, 3)            # 5
module.greet("world")       # "hello, world"
module.total([1, 2, 3, 4])  # 10
module.functions["add"]     # {'name': 'add', 'params': [{'name': 'a', 'type': 'int'}, ...], 'returns': 'int'}
module.mode                 # "audit"
```

`module.close()` frees the module; the object also works as a context manager.
After `close()`, a call raises `UOL-BIND-002` rather than using freed memory.

Errors are `uol.UolError`, with `.code`, `.message` and `.line`:

```python
>>> module.add(1)
uol.UolError: UOL-ARITY-001 at line 1: add takes 2 argument(s), got 1
```

The codes are the ones UOL already uses: `UOL-ARITY-001` for a wrong number of
arguments and `UOL-NAME-004` for an unknown function are the same codes the
interpreter and `uol check` produce, because it is the same code path. The
`UOL-BIND-*` family covers only what exists at a boundary and nowhere else:

| code | meaning |
| --- | --- |
| `UOL-BIND-000` | the shared library is not built, or returned nothing |
| `UOL-BIND-001` | a host value with no UOL counterpart: a set, bytes, a non-string map key, a float that is not finite, or keyword arguments (UOL functions take positional arguments) |
| `UOL-BIND-002` | a null or already-closed module |
| `UOL-BIND-003` | a module-level statement with an effect: it would run on import |
| `UOL-BIND-004` | a module that needs a chain, a key or a sandbox: a node, a secure zone, entropy, an agent, or `mode sign` |
| `UOL-BIND-005` | a function that reached for the sidecar, which the bindings do not start |

**The boundary does not add a type check the language does not have.** UOL
checks argument counts and, at compile time, what it can see; it does not
type-check a call's arguments against declared parameter types at runtime, so
`module.add(2, "x")` returns `"2x"` here exactly as `add(2, "x")` would in a UOL
program. Inventing a stricter rule at the boundary would mean a module that runs
under `uol run` could fail under Python, which is the kind of divergence this
project treats as a bug. What the boundary does refuse is a host value that has
no UOL value at all, because there is nothing to pass.

**What a module may contain.** Functions and top-level `let`s. A module is
imported, not executed, so anything that would do something on import is refused
when it loads (`UOL-BIND-003`), and top-level `let`s are evaluated at the start
of each call, so no state leaks between calls and two calls to the same function
with the same arguments return the same value. A module with a chain, a key or a
sandbox is refused at load (`UOL-BIND-004`) rather than failing halfway through a
call.

## JavaScript

```console
$ uol build examples/bindings.uol --target js --exports --out module.mjs
```

```javascript
import { add, greet, total } from "./module.mjs";

add(2, 3);            // 5
greet("world");       // "hello, world"
total([1, 2, 3, 4]);  // 10
```

The emitted file is an ES module that exports one function per UOL function, plus
a default object with the same names. It is the JavaScript target with an export
list instead of a program body: the same helpers, the same expressions, no
second implementation of the language.

Every exported function checks its own argument count first and throws an
`Error` carrying `code === "UOL-ARITY-001"`, the code the interpreter uses:

```javascript
try { add(1); } catch (e) { e.code; }   // "UOL-ARITY-001"
```

A module-level statement with an effect is refused at build (`UOL-BIND-003`), for
the same reason as in Python: a module is imported, not executed. Top-level
`let`s become module-level constants, so they are visible inside the functions.
`--exports` with a target that exports a program rather than functions (`c`,
`rust`, `java`, `oci`) is refused (`UOL-BIND-006`).

The difference from the Python binding is worth stating: Python calls the
interpreter through the ABI, so a call is interpreted. JavaScript gets compiled
code, so a call is as fast as the JavaScript target is, and the values are
whatever the JavaScript target computes. Both are diffed against the interpreter
in CI, which is what keeps that from becoming a divergence.

## Go

```console
$ cargo build                      # builds target/debug/libuol_abi.so
```

```go
import uol "github.com/simomistralii/uol/bindings/go"

module, err := uol.Load("examples/bindings.uol")
if err != nil {
	return err // a *uol.Error with .Code, .Message and .Line
}
defer module.Close()

sum, err := module.Call("add", 2, 3)             // int64(5), nil
greeting, err := module.Call("greet", "world")   // "hello, world", nil
total, err := module.Call("total", []int{1, 2, 3, 4}) // int64(10), nil
module.Mode()                                    // "audit"
module.Functions()                               // [{add [{a int} {b int}] int} ...]
```

The package is cgo over the same five functions the Python package uses. It
opens the library at run time (`UOL_ABI`, or `target/debug` and `target/release`
of the checkout it sits in), so a Go program builds without the library and
says `UOL-BIND-000` if it is missing when it runs.

What crosses the boundary: `nil`, `bool`, every integer type (a `uint64` that
does not fit an `int64` is refused), finite floats, strings, slices and arrays,
and maps with string keys. Bytes, structs, channels, functions, maps with other
keys and a float that is not finite are refused with `UOL-BIND-001` before the
call. A result's integers are `int64`, its other numbers `float64`, its lists
`[]any` and its maps `map[string]any`.

A `Module` may be shared between goroutines: calls into one module are
serialised, and each call and the read of its error stay on one OS thread,
because the library keeps its last error per thread. After `Close`, a call is
refused with `UOL-BIND-002`.

## How it is proven

* `cargo test -p uol-abi` exercises the ABI directly: a call returns its value,
  a wrong arity keeps `UOL-ARITY-001`, an unknown function keeps
  `UOL-NAME-004`, a module that prints at the top level is refused at load, a
  module with a node is refused at load, top-level constants are visible inside a
  call, a function that needs the sidecar says so, and strings and lists cross
  the boundary.
* `tests/test_bindings.py` drives the same thing through the Python package and
  compares the values against what the interpreter prints for the same
  expressions, so the bindings are checked against the language rather than
  against themselves. It does the same for the JavaScript module: it builds
  `--exports`, imports it under node, and compares the returned values with the
  interpreter's output, including the arity code.
* `bindings/go` has its own tests, run in CI with the race detector
  (`go test -race`): they run the same calls through `uol run` and compare
  the printed values, check that the interpreter's codes and the boundary's
  arrive unchanged, refuse each Go value with no UOL type, and call one module
  from eight goroutines at once.
* All of them run in CI on every push. A binding nobody executed would be a claim.

## The ABI, if you are writing a binding for another language

Five functions, all in `crates/uol-abi/src/lib.rs`, all owning their results:

```c
Module *uol_module_new(const char *source, size_t len);   /* NULL on refusal */
void    uol_module_free(Module *module);
char   *uol_module_functions(Module *module);  /* {"ok":true,"functions":[...]} */
char   *uol_module_mode(Module *module);       /* {"ok":true,"mode":"audit"} */
char   *uol_module_call(Module *module, const char *name, const char *args_json);
char   *uol_last_error(void);                  /* {"ok":false,"error":{...}} or NULL */
void    uol_string_free(char *text);
```

`uol_module_call` takes a JSON array of arguments and returns
`{"ok":true,"value":...}` or `{"ok":false,"error":{"code","message","line"}}`.
A JSON number becomes an Int when it is integral and a Float otherwise; arrays
become lists, objects become maps, and `null`, `true`, `false` and strings map
one to one.

## Not built

* Kotlin and Swift: no toolchain in this environment, so they refuse by name
  rather than shipping as code nobody has run.
* Go on Windows: the package opens the library with `dlopen`, which is POSIX.
  Linux and macOS are what it is written for, and Linux is what CI runs.
* Thread safety: one module is one interpreter, and the ABI does not lock it.
  Call a module from one thread, or give each thread its own module.
* A module-level `print` is refused, so there is no captured-output channel to
  expose; a function that needs to produce text returns it.
