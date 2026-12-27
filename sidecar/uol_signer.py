"""The bridge to uol-signer, the Rust process that does every operation on a
secret: BIP-32 and SLIP-0010 derivation, ECDSA and Ed25519 signatures.

uol-signer is built from audited crates (RustCrypto k256, ed25519-dalek) whose
arithmetic on secrets runs in constant time. The Python arithmetic in
uol_crypto is a readable reference that does not: its point multiplication
branches on the bits of the key. So when uol-signer is present, every secret
operation goes to it, and the Python code only encodes what is public
(addresses, transactions).

It is found through UOL_SIGNER, or in this repository's target/ directory.
UOL_SIGNER=uol means the signer is the uol process that started this sidecar:
each request goes back to it on stdout, as {"signer": request}, and its answer
is the next line on stdin. That is how `uol run` works, so that a phrase the
program holds stays in uol and this process only ever sees a seed handle.
UOL_SIGNER=python forces the reference path, which the tests use to compare
the two.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import threading

_HERE = os.path.dirname(os.path.abspath(__file__))
_lock = threading.Lock()
_proc = None
_path = None
_failed = False
_generation = 0      # one more each time a signer process starts
_to_close = []       # seed handles no Python object refers to any more

NATIVE = "uol-signer (k256, ed25519-dalek)"
REFERENCE = "python reference (not constant time)"


def _locate():
    env = os.environ.get("UOL_SIGNER")
    if env:
        return None if env == "python" else env
    root = os.path.dirname(_HERE)
    for profile in ("release", "debug"):
        cand = os.path.join(root, "target", profile, "uol-signer")
        if os.path.isfile(cand) and os.access(cand, os.X_OK):
            return cand
    return None


class _InUol:
    """The signer is the uol process at the other end of stdin and stdout."""

    def exchange(self, line: str) -> str:
        # a request for the signer, written straight to the pipe uol reads
        # (not through sys.stdout, which is for the sidecar's own answers)
        sys.stdout.flush()
        data = ('{"signer": %s}\n' % line).encode("utf-8")
        while data:
            data = data[os.write(sys.stdout.fileno(), data):]
        return sys.stdin.readline()


def _process():
    global _proc, _path, _failed, _generation
    if _failed:
        return None
    if isinstance(_proc, _InUol) or (_proc is not None and _proc.poll() is None):
        return _proc
    _path = _locate()
    if _path is None:
        return None
    if _path == "uol":
        _generation = 1   # it lives as long as this sidecar
        _proc = _InUol()
        return _proc
    try:
        _to_close.clear()  # a new process holds none of the old seeds
        _generation += 1
        _proc = subprocess.Popen(
            [_path], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL, text=True, bufsize=1,
        )
    except OSError:
        if os.environ.get("UOL_SIGNER") not in (None, "", "python"):
            raise RuntimeError("UOL-KEY-010: UOL_SIGNER is set to %r, which could not be started" % _path)
        _failed = True
        return None
    return _proc


def available() -> bool:
    with _lock:
        return _process() is not None


def name() -> str:
    return NATIVE if available() else REFERENCE


def _send(proc, line: str) -> str:
    if isinstance(proc, _InUol):
        return proc.exchange(line)
    proc.stdin.write(line + "\n")
    proc.stdin.flush()
    return proc.stdout.readline()


def call(op: str, **fields) -> dict:
    """One request to uol-signer. The answer never carries an input back."""
    with _lock:
        proc = _process()
        if proc is None:
            raise RuntimeError("uol-signer is not available")
        while _to_close:
            # seeds whose last Key went away: wiped in the signer before anything else
            _send(proc, json.dumps({"op": "close", "handle": _to_close.pop()}))
        req = dict(fields)
        if req.pop("_generation", _generation) != _generation:
            raise RuntimeError("UOL-KEY-013: uol-signer restarted since this key was opened, so its seed is "
                               "gone; derive the account again")
        req["op"] = op
        line = _send(proc, json.dumps(req))
    if not line:
        raise RuntimeError("UOL-KEY-011: uol-signer stopped answering")
    answer = json.loads(line)
    if "error" in answer:
        if str(answer["error"]).startswith("UOL-KEY-017:"):
            # locked memory is required (UOL_REQUIRE_MLOCK=1) and the signer has none
            raise ValueError(answer["error"])
        raise ValueError("UOL-KEY-012: uol-signer refused: %s" % answer["error"])
    return answer


# --------------------------------------------------------------------------
# keys the Python process does not hold
# --------------------------------------------------------------------------


class _Seed:
    """A BIP-39 seed kept in uol-signer. When the last Key that refers to it
    goes away, the signer is told to wipe it (at the next request, since a
    finaliser must not wait on the signer's lock)."""

    __slots__ = ("handle", "generation", "owned", "__weakref__")

    def __init__(self, handle: str, generation: int, owned: bool = True):
        self.handle = handle
        self.generation = generation
        # a seed uol opened for a phrase the program holds is uol's to close
        self.owned = owned

    def __del__(self):
        try:
            if self.owned and self.generation == _generation:
                _to_close.append(self.handle)
        except Exception:  # noqa: BLE001 - at interpreter exit the module may be half gone
            pass


class Key:
    """A private key. With uol-signer it is a seed handle and a path: the 32
    bytes are derived inside the signer for each operation and never cross
    into Python. Without it (the Python reference), it holds the bytes, and
    says so. It has no hex form and no str form that shows a secret."""

    __slots__ = ("_seed", "path", "curve", "_raw")

    def __init__(self, curve: str, path: str | None = None, seed: _Seed | None = None, raw: bytes | None = None):
        if (seed is None) == (raw is None):
            raise ValueError("a Key is a signer seed and a path, or raw bytes for the reference")
        self._seed, self.path, self.curve, self._raw = seed, path, curve, raw

    @property
    def native(self) -> bool:
        return self._seed is not None

    def fields(self) -> dict:
        """What a signer request needs to name this key."""
        if self._seed is None:
            return {"private_key": self._raw.hex()}
        if self._seed.generation != _generation:
            raise RuntimeError("UOL-KEY-013: uol-signer restarted since this key was opened, so its seed is "
                               "gone; derive the account again")
        return {"handle": self._seed.handle, "path": self.path, "curve": self.curve,
                "_generation": self._seed.generation}

    def raw(self) -> bytes:
        """The bytes, for the Python reference only."""
        if self._raw is None:
            raise TypeError("UOL-KEY-014: this key lives in uol-signer and has no bytes in Python")
        return self._raw

    def __repr__(self) -> str:
        return "<%s key %s>" % (self.curve, "in uol-signer" if self.native else "(python reference)")

    __str__ = __repr__

    def __reduce__(self):
        raise TypeError("UOL-KEY-014: a private key is not serialisable")


def sealed(mnemonic) -> bool:
    """A phrase uol kept: the sidecar was given the handle of its seed, {"seed": "s…"}."""
    return isinstance(mnemonic, dict) and isinstance(mnemonic.get("seed"), str)


def seed_of(mnemonic) -> _Seed:
    """The seed uol opened for a phrase it kept. Only uol's own signer holds it."""
    with _lock:
        proc = _process()
    if not isinstance(proc, _InUol):
        raise RuntimeError("UOL-KEY-016: a seed handle from uol needs the signer in uol (UOL_SIGNER=uol)")
    return _Seed(mnemonic["seed"], _generation, owned=False)


def open_seed(mnemonic_nfkd: str, passphrase_nfkd: str) -> _Seed:
    """The BIP-39 seed of a mnemonic, computed and kept in uol-signer."""
    out = call("open", mnemonic=mnemonic_nfkd, passphrase=passphrase_nfkd)
    return _Seed(out["handle"], _generation)


def key_fields(key) -> dict:
    """The request fields for a Key, or for raw bytes from a caller that holds them."""
    if isinstance(key, Key):
        return key.fields()
    return {"private_key": bytes(key).hex()}


def raw(key) -> bytes:
    """The bytes of a reference Key, or the bytes themselves."""
    return key.raw() if isinstance(key, Key) else bytes(key)
