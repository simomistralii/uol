"""Hash-chained audit log.

Every event that matters (key access, signing, broadcast, node call) appends an
entry. Each entry carries the hash of the previous one, so removing, reordering
or editing an entry breaks the chain at a point a verifier can name.

The verifier lives in the Rust CLI (`uol audit verify <file>`), not here: a log
that only its own writer can check is not evidence.
"""

from __future__ import annotations

import hashlib
import json
import os
import time

GENESIS = "0" * 64


def _canonical(entry: dict) -> bytes:
    return json.dumps(entry, sort_keys=True, separators=(",", ":")).encode()


class AuditLog:
    def __init__(self, path: str | None = None):
        self.path = path
        self.entries: list[dict] = []
        self.prev = GENESIS

    def append(self, kind: str, detail: dict) -> dict:
        entry = {
            "seq": len(self.entries),
            "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "kind": kind,
            "detail": detail,
            "prev": self.prev,
        }
        entry["hash"] = hashlib.sha256(self.prev.encode() + _canonical(entry)).hexdigest()
        self.prev = entry["hash"]
        self.entries.append(entry)
        if self.path:
            # append as we go: a crash mid-run must not lose the entries that
            # explain what the process had already done
            new_file = not os.path.exists(self.path)
            with open(self.path, "a", encoding="utf-8") as fh:
                fh.write(json.dumps(entry, sort_keys=True) + "\n")
            if new_file:
                os.chmod(self.path, 0o600)
        return entry

    def write(self, path: str | None = None) -> str:
        target = path or self.path
        if not target:
            raise ValueError("no audit log path: pass --audit-log PATH or set UOL_AUDIT_LOG")
        with open(target, "w", encoding="utf-8") as fh:
            for entry in self.entries:
                fh.write(json.dumps(entry, sort_keys=True) + "\n")
        os.chmod(target, 0o600)
        return target

    def summary(self) -> dict:
        counts: dict[str, int] = {}
        for entry in self.entries:
            counts[entry["kind"]] = counts.get(entry["kind"], 0) + 1
        return {"entries": len(self.entries), "head": self.prev, "kinds": counts}
