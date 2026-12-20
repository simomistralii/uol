"""The audit log's chain, and the independent verifier in the CLI."""

import hashlib
import json
import os
import subprocess
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "sidecar"))

import uol_auditlog  # noqa: E402

BIN = os.path.join(ROOT, "target", "debug", "uol")


class Chain(unittest.TestCase):
    def test_entries_chain_and_are_deterministic_given_the_same_events(self):
        log = uol_auditlog.AuditLog()
        log.append("key_access", {"what": "derive", "chain": "eth-devnet"})
        log.append("sign", {"chain": "eth-devnet"})
        log.append("broadcast", {"chain": "eth-devnet"})
        self.assertEqual(len(log.entries), 3)
        prev = "0" * 64
        for entry in log.entries:
            self.assertEqual(entry["prev"], prev)
            body = {k: v for k, v in entry.items() if k != "hash"}
            expected = hashlib.sha256(prev.encode() + json.dumps(body, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
            self.assertEqual(entry["hash"], expected)
            prev = entry["hash"]

    def test_editing_an_entry_breaks_the_chain(self):
        log = uol_auditlog.AuditLog()
        log.append("sign", {"chain": "eth-devnet", "address": "0xabc"})
        log.append("broadcast", {"chain": "eth-devnet"})
        tampered = json.loads(json.dumps(log.entries))
        tampered[0]["detail"]["address"] = "0xattacker"
        body = {k: v for k, v in tampered[0].items() if k != "hash"}
        recomputed = hashlib.sha256(("0" * 64).encode() + json.dumps(body, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
        self.assertNotEqual(recomputed, tampered[0]["hash"])
        # and the second entry no longer points at a hash that exists
        self.assertNotEqual(tampered[1]["prev"], recomputed)

    def test_write_is_private(self):
        path = "/tmp/uol-audit-test.jsonl"
        if os.path.exists(path):
            os.unlink(path)
        log = uol_auditlog.AuditLog(path)
        log.append("rpc", {"method": "eth_getBalance"})
        self.assertEqual(oct(os.stat(path).st_mode & 0o777), "0o600")
        os.unlink(path)


@unittest.skipUnless(os.path.exists(BIN), "build first: cargo build")
class CliVerifier(unittest.TestCase):
    def test_verify_accepts_a_good_log_and_names_a_bad_one(self):
        good = "/tmp/uol-audit-good.jsonl"
        bad = "/tmp/uol-audit-bad.jsonl"
        log = uol_auditlog.AuditLog(good)
        log.append("key_access", {"what": "derive"})
        log.append("sign", {"chain": "eth-devnet"})
        log.write(good)
        ok = subprocess.run([BIN, "audit", "verify", good], capture_output=True, text=True)
        self.assertEqual(ok.returncode, 0, ok.stderr)
        self.assertIn("chain intact", ok.stdout)

        lines = open(good).read().splitlines()
        entry = json.loads(lines[0])
        entry["detail"]["what"] = "something else"
        lines[0] = json.dumps(entry, sort_keys=True)
        open(bad, "w").write("\n".join(lines) + "\n")
        broken = subprocess.run([BIN, "audit", "verify", bad], capture_output=True, text=True)
        self.assertEqual(broken.returncode, 1)
        self.assertIn("hash mismatch", broken.stderr)


if __name__ == "__main__":
    unittest.main()
