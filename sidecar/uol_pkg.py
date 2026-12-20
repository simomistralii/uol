"""Signed UOL packages: a manifest, per-file hashes, and an Ed25519 signature.

What a package is: a directory with a `uolpkg.json` manifest (name, version,
entry, the sha256 of every file, and the registry reference it is pinned to) and
a `uolpkg.sig` holding the Ed25519 signature over the manifest's canonical bytes.

What verification means here: the manifest's signature must check out against a
public key the caller already trusts (a trust file, not a key carried inside the
package, which would prove only that whoever wrote the package also signed it),
and every file on disk must hash to what the signed manifest says. A package
that fails either check is refused with a code.

What this is not: a registry client. There is no fetch, no dependency
resolution, and no version solver in this build; those are documented refusals.
"""

from __future__ import annotations

import hashlib
import json
import os

import uol_crypto

MANIFEST = "uolpkg.json"
SIGNATURE = "uolpkg.sig"
# files that are part of the format, never part of the payload
FORMAT_FILES = {MANIFEST, SIGNATURE}
# the only registry this build knows: a local directory
REGISTRIES = {"local"}


class PkgError(Exception):
    def __init__(self, code: str, message: str):
        super().__init__("%s: %s" % (code, message))
        self.code = code


def _sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _payload_files(root: str) -> list:
    out = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if not d.startswith("."))
        for name in sorted(filenames):
            full = os.path.join(dirpath, name)
            rel = os.path.relpath(full, root).replace(os.sep, "/")
            if rel in FORMAT_FILES or rel.startswith("."):
                continue
            out.append(rel)
    return out


def canonical(manifest: dict) -> bytes:
    """The bytes that get signed: sorted keys, no whitespace, no surprises."""
    return json.dumps(manifest, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def build_manifest(root: str, name: str, version: str, entry: str, registry: str = "local") -> dict:
    if registry not in REGISTRIES:
        raise PkgError("UOL-PKG-005", "unknown registry %r; this build knows: %s" % (registry, ", ".join(sorted(REGISTRIES))))
    if version.startswith("^") or version.startswith("~") or version in ("*", "latest"):
        raise PkgError("UOL-PKG-006", "version %r floats; a package pins an exact version" % version)
    if not os.path.exists(os.path.join(root, entry)):
        raise PkgError("UOL-PKG-007", "entry %r is not in the package" % entry)
    files = {}
    for rel in _payload_files(root):
        files[rel] = _sha256_file(os.path.join(root, rel))
    if not files:
        raise PkgError("UOL-PKG-008", "the package has no files")
    return {"format": 1, "name": name, "version": version, "entry": entry, "registry": registry, "files": files}


def sign(root: str, seed_hex: str, name: str, version: str, entry: str, registry: str = "local") -> dict:
    seed = bytes.fromhex(seed_hex)
    if len(seed) != 32:
        raise PkgError("UOL-PKG-009", "the signing seed must be 32 bytes of hex")
    manifest = build_manifest(root, name, version, entry, registry)
    body = canonical(manifest)
    signature = uol_crypto.ed25519_sign(seed, body)
    public_key = uol_crypto.ed25519_pubkey(seed)
    with open(os.path.join(root, MANIFEST), "w", encoding="utf-8") as fh:
        json.dump(manifest, fh, indent=2, sort_keys=True)
        fh.write("\n")
    with open(os.path.join(root, SIGNATURE), "w", encoding="utf-8") as fh:
        json.dump({"scheme": "ed25519", "public_key": public_key.hex(), "signature": signature.hex()}, fh, indent=2)
        fh.write("\n")
    return {
        "signed": True,
        "name": manifest["name"],
        "version": manifest["version"],
        "files": len(manifest["files"]),
        "public_key": public_key.hex(),
        "manifest_sha256": hashlib.sha256(body).hexdigest(),
    }


def read_trust(path: str) -> set:
    keys = set()
    with open(path, "r", encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            keys.add(line.split()[0].lower())
    return keys


def verify(root: str, trust_path: str | None = None) -> dict:
    manifest_path = os.path.join(root, MANIFEST)
    signature_path = os.path.join(root, SIGNATURE)
    if not os.path.exists(manifest_path) or not os.path.exists(signature_path):
        raise PkgError("UOL-PKG-001", "the package is not signed: %s and %s are both required" % (MANIFEST, SIGNATURE))
    with open(manifest_path, "r", encoding="utf-8") as fh:
        manifest = json.load(fh)
    with open(signature_path, "r", encoding="utf-8") as fh:
        sig = json.load(fh)
    if sig.get("scheme") != "ed25519":
        raise PkgError("UOL-PKG-003", "unsupported signature scheme %r" % sig.get("scheme"))
    if trust_path is None:
        raise PkgError(
            "UOL-PKG-004",
            "no trust anchor: pass the file listing the public keys you trust (a key inside the package proves nothing)",
        )
    trusted = read_trust(trust_path)
    public_key = str(sig.get("public_key", "")).lower()
    if public_key not in trusted:
        raise PkgError("UOL-PKG-004", "signed by %s, which is not in %s" % (public_key, trust_path))
    body = canonical(manifest)
    try:
        good = uol_crypto.ed25519_verify(bytes.fromhex(public_key), body, bytes.fromhex(str(sig.get("signature", ""))))
    except ValueError:
        good = False
    if not good:
        raise PkgError("UOL-PKG-003", "the manifest signature does not verify")
    # the signature covers the manifest; the manifest covers every file
    listed = manifest.get("files") or {}
    present = set(_payload_files(root))
    missing = sorted(set(listed) - present)
    extra = sorted(present - set(listed))
    if missing:
        raise PkgError("UOL-PKG-002", "missing from the package: %s" % ", ".join(missing))
    if extra:
        raise PkgError("UOL-PKG-002", "not in the signed manifest: %s" % ", ".join(extra))
    for rel, expected in sorted(listed.items()):
        actual = _sha256_file(os.path.join(root, rel))
        if actual != expected:
            raise PkgError("UOL-PKG-002", "%s hashes to %s, the manifest says %s" % (rel, actual[:12], expected[:12]))
    return {
        "verified": True,
        "name": manifest.get("name"),
        "version": manifest.get("version"),
        "entry": manifest.get("entry"),
        "files": len(listed),
        "public_key": public_key,
        "manifest_sha256": hashlib.sha256(body).hexdigest(),
    }
