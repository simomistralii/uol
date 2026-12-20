"""Call a UOL module from Python, in process.

    import uol

    module = uol.load("examples/bindings.uol")
    module.add(2, 3)          # 5
    module.greet("world")     # "hello, world"

The module is compiled and checked by UOL itself: this package does not
reimplement the language, it loads the shared library built from `crates/uol-abi`
and calls the same interpreter `uol run` uses. Errors arrive as
`uol.UolError` carrying the code the compiler or the interpreter produced, so a
Python caller sees `UOL-ARITY-001` for a wrong number of arguments exactly as a
UOL programmer would.

A module is a set of functions with no chain, no key and no network. A module
that declares a node, holds a secure zone, or prints at the top level is refused
when it loads (`UOL-BIND-004`, `UOL-BIND-003`); a function that reaches for the
sidecar is refused when it runs (`UOL-BIND-005`).

The shared library is found through `UOL_ABI` if that is set, otherwise in
`target/debug` or `target/release` of the UOL checkout. Build it with
`cargo build`.
"""

from __future__ import annotations

import ctypes
import json
import math
import os
import sys
from typing import Any, Callable

__all__ = ["load", "load_source", "Module", "UolError", "__version__"]
__version__ = "0.2.0"


class UolError(Exception):
    """A refusal from UOL: a compiler code, an interpreter code, or a boundary code."""

    def __init__(self, code: str, message: str, line: int | None = None):
        self.code = code
        self.message = message
        self.line = line
        where = " at line %d" % line if line else ""
        super().__init__("%s%s: %s" % (code, where, message))


def _library_names() -> list[str]:
    if sys.platform == "darwin":
        return ["libuol_abi.dylib"]
    if sys.platform in ("win32", "cygwin"):
        return ["uol_abi.dll"]
    return ["libuol_abi.so"]


def _candidates() -> list[str]:
    here = os.path.dirname(os.path.abspath(__file__))
    # bindings/python/uol -> the checkout that holds target/
    root = os.path.abspath(os.path.join(here, "..", "..", ".."))
    found = []
    env = os.environ.get("UOL_ABI")
    if env:
        found.append(env)
    for profile in ("debug", "release"):
        for name in _library_names():
            found.append(os.path.join(root, "target", profile, name))
    return found


def _load_library() -> ctypes.CDLL:
    for path in _candidates():
        if os.path.exists(path):
            lib = ctypes.CDLL(path)
            lib.uol_module_new.restype = ctypes.c_void_p
            lib.uol_module_new.argtypes = [ctypes.c_char_p, ctypes.c_size_t]
            lib.uol_module_free.restype = None
            lib.uol_module_free.argtypes = [ctypes.c_void_p]
            lib.uol_module_functions.restype = ctypes.c_void_p
            lib.uol_module_functions.argtypes = [ctypes.c_void_p]
            lib.uol_module_mode.restype = ctypes.c_void_p
            lib.uol_module_mode.argtypes = [ctypes.c_void_p]
            lib.uol_module_call.restype = ctypes.c_void_p
            lib.uol_module_call.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_char_p]
            lib.uol_last_error.restype = ctypes.c_void_p
            lib.uol_last_error.argtypes = []
            lib.uol_string_free.restype = None
            lib.uol_string_free.argtypes = [ctypes.c_void_p]
            return lib
    raise UolError(
        "UOL-BIND-000",
        "the UOL shared library is not built; run `cargo build` in the UOL checkout "
        "or set UOL_ABI to its path (looked in: %s)" % ", ".join(_candidates()),
    )


_LIB: ctypes.CDLL | None = None


def _lib() -> ctypes.CDLL:
    global _LIB
    if _LIB is None:
        _LIB = _load_library()
    return _LIB


def _take(pointer: int | None) -> Any:
    """Read a JSON string the library returned and free it."""
    if not pointer:
        return None
    try:
        raw = ctypes.cast(pointer, ctypes.c_char_p).value or b"{}"
    finally:
        _lib().uol_string_free(pointer)
    return json.loads(raw.decode("utf-8"))


def _error(payload: dict | None, fallback: str = "UOL-BIND-000") -> UolError:
    if not payload:
        return UolError(fallback, "the library returned nothing")
    error = payload.get("error") or {}
    return UolError(
        error.get("code", fallback),
        error.get("message", ""),
        error.get("line") or None,
    )


def _to_uol(value: Any, where: str) -> Any:
    """A Python value as something the boundary can carry.

    A value with no UOL counterpart is refused by name rather than coerced: a
    set is not a list, and bytes are not a string.
    """
    if value is None or isinstance(value, (bool, int, str)):
        return value
    if isinstance(value, float):
        if not math.isfinite(value):
            raise UolError("UOL-BIND-001", "%s is %r, and a float that is not finite has no UOL value"
                           % (where, value))
        return value
    if isinstance(value, list):
        return [_to_uol(item, "%s[%d]" % (where, index)) for index, item in enumerate(value)]
    if isinstance(value, tuple):
        return [_to_uol(item, "%s[%d]" % (where, index)) for index, item in enumerate(value)]
    if isinstance(value, dict):
        out = {}
        for key, item in value.items():
            if not isinstance(key, str):
                raise UolError("UOL-BIND-001", "%s has a %s key, and a UOL map has string keys"
                               % (where, type(key).__name__))
            out[key] = _to_uol(item, "%s[%r]" % (where, key))
        return out
    raise UolError("UOL-BIND-001", "%s is a %s, which has no UOL type"
                   % (where, type(value).__name__))


class Module:
    """A loaded UOL module. Its functions are attributes."""

    def __init__(self, handle: int, source: str):
        self._handle = handle
        self.source = source
        functions = _take(_lib().uol_module_functions(handle)) or {}
        if not functions.get("ok"):
            raise _error(functions)
        self._signatures = {item["name"]: item for item in functions["functions"]}
        mode = _take(_lib().uol_module_mode(handle)) or {}
        self.mode = mode.get("mode")

    # -- introspection -----------------------------------------------------
    @property
    def functions(self) -> dict[str, dict]:
        """The module's functions: name, parameters with their declared types, return type."""
        return dict(self._signatures)

    def __dir__(self) -> list[str]:
        return sorted(set(list(super().__dir__()) + list(self._signatures)))

    def __repr__(self) -> str:
        names = ", ".join(sorted(self._signatures)) or "(none)"
        return "<uol.Module mode=%s functions=%s>" % (self.mode, names)

    def __getattr__(self, name: str) -> Callable[..., Any]:
        if name.startswith("_") or name not in self._signatures:
            raise AttributeError("this UOL module has no function %r" % name)
        return lambda *args, **kwargs: self.call(name, *args, **kwargs)

    # -- calling -----------------------------------------------------------
    def call(self, name: str, *args: Any, **kwargs: Any) -> Any:
        """Call `name` with positional arguments. Keyword arguments are not UOL's."""
        if kwargs:
            raise UolError(
                "UOL-BIND-001",
                "UOL functions take positional arguments; got %s" % ", ".join(sorted(kwargs)),
            )
        if not self._handle:
            raise UolError("UOL-BIND-002", "this module has been closed")
        carried = [_to_uol(arg, "argument %d" % (index + 1)) for index, arg in enumerate(args)]
        payload = json.dumps(carried, allow_nan=False)
        pointer = _lib().uol_module_call(
            self._handle, name.encode("utf-8"), payload.encode("utf-8")
        )
        result = _take(pointer)
        if not result or not result.get("ok"):
            raise _error(result)
        return result.get("value")

    def close(self) -> None:
        if self._handle:
            _lib().uol_module_free(self._handle)
            self._handle = 0

    def __enter__(self) -> "Module":
        return self

    def __exit__(self, *exc_info) -> None:
        self.close()

    def __del__(self) -> None:
        try:
            self.close()
        except Exception:  # a closed interpreter at shutdown is not an error
            pass


def load_source(source: str) -> Module:
    """Load a module from UOL source text."""
    if not isinstance(source, str):
        raise UolError("UOL-BIND-001", "load_source takes a string of UOL source")
    encoded = source.encode("utf-8")
    handle = _lib().uol_module_new(encoded, len(encoded))
    if not handle:
        raise _error(_take(_lib().uol_last_error()))
    return Module(handle, source)


def load(path: str) -> Module:
    """Load a module from a .uol file."""
    with open(path, "rb") as handle:
        text = handle.read().decode("utf-8")
    module = load_source(text)
    module.path = path
    return module
