"""The bridge to uol-signer, the Rust process that does every operation on a
secret: BIP-32 and SLIP-0010 derivation, ECDSA and Ed25519 signatures.

uol-signer is built from audited crates (RustCrypto k256, ed25519-dalek) whose
arithmetic on secrets runs in constant time. The Python arithmetic in
uol_crypto is a readable reference that does not: its point multiplication
branches on the bits of the key. So when uol-signer is present, every secret
operation goes to it, and the Python code only encodes what is public
(addresses, transactions).

It is found through UOL_SIGNER (the uol CLI sets it to the binary built next
to itself), or in this repository's target/ directory. UOL_SIGNER=python
forces the reference path, which the tests use to compare the two.
"""

from __future__ import annotations

import json
import os
import subprocess
import threading

_HERE = os.path.dirname(os.path.abspath(__file__))
_lock = threading.Lock()
_proc = None
_path = None
_failed = False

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


def _process():
    global _proc, _path, _failed
    if _failed:
        return None
    if _proc is not None and _proc.poll() is None:
        return _proc
    _path = _locate()
    if _path is None:
        return None
    try:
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


def call(op: str, **fields) -> dict:
    """One request to uol-signer. The answer never carries an input back."""
    with _lock:
        proc = _process()
        if proc is None:
            raise RuntimeError("uol-signer is not available")
        req = dict(fields)
        req["op"] = op
        proc.stdin.write(json.dumps(req) + "\n")
        proc.stdin.flush()
        line = proc.stdout.readline()
    if not line:
        raise RuntimeError("UOL-KEY-011: uol-signer stopped answering")
    answer = json.loads(line)
    if "error" in answer:
        raise ValueError("UOL-KEY-012: uol-signer refused: %s" % answer["error"])
    return answer
