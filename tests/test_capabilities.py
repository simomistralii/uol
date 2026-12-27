"""Capabilities per function and per agent, and the secure zone.

`@capability(net.read, wallet.sign)` on a `fn` or an `agent` says what it may
do. The checker infers what each one needs, through every function it calls
and agent it spawns, and refuses a need that was not declared (UOL-CAP-003);
what it cannot see (a computed raw_rpc method, a computed watch argument, a
plan's steps) is refused as it runs (UOL-CAP-004). A capability above the mode
is refused (UOL-CAP-001). `@zone(secure)` makes a function's body a secure zone
that only a secure zone may call (UOL-CAP-005). docs/deviations.md section 134.
"""

from __future__ import annotations

import json
import os
import subprocess
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BIN = os.environ.get("UOL_BIN") or os.path.join(ROOT, "target", "debug", "uol")
EXAMPLE = os.path.join(ROOT, "examples", "capabilities.uol")
# a port nothing listens on: every refusal here comes before a node is asked
NODE = 'node eth = rpc("http://127.0.0.1:1") chain "eth-devnet" network "devnet"\n'


@unittest.skipUnless(os.path.exists(BIN), "build first: cargo build")
class Capabilities(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()

    def write(self, name, text):
        path = os.path.join(self.dir, name)
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(text)
        return path

    def uol(self, *args):
        return subprocess.run([BIN, *args], capture_output=True, text=True, cwd=ROOT, timeout=120)

    def refused(self, code, text, command="check"):
        out = self.uol(command, self.write("p.uol", text))
        self.assertEqual(out.returncode, 1, out.stdout + out.stderr)
        self.assertIn(code, out.stderr)
        return out.stderr

    def test_a_declared_capability_allows_the_call(self):
        src = ("mode read\n" + NODE + "@capability(net.read) fn height()\n  return tip(eth)\nend\n"
               "@capability() fn twice(x)\n  return x * 2\nend\nprint(twice(2))\n")
        out = self.uol("run", self.write("ok.uol", src))
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertEqual(out.stdout.strip(), "4")

    def test_a_missing_capability_is_refused_with_the_function_and_the_builtin(self):
        err = self.refused("UOL-CAP-003", "mode read\n" + NODE + "@capability(fs) fn f()\n  return tip(eth)\nend\nprint(1)\n")
        self.assertIn("fn f calls tip", err)
        self.assertIn("net.read", err)
        # transitively, through a function that declares nothing
        err = self.refused("UOL-CAP-003", "mode read\n" + NODE
                           + "fn inner()\n  return tip(eth)\nend\n@capability() fn outer()\n  return inner()\nend\nprint(1)\n")
        self.assertIn("fn outer calls tip through inner", err)

    def test_a_capability_above_the_mode_is_refused(self):
        err = self.refused("UOL-CAP-001", "mode read\n@capability(wallet.sign) fn f()\n  return 1\nend\nprint(f())\n")
        self.assertIn("mode read", err)
        self.refused("UOL-CAP-001", "mode audit\n@capability(net.read) fn f()\n  return 1\nend\nprint(f())\n")
        self.refused("UOL-CAP-002", "mode sign\n@capability(net.raed) fn f()\n  return 1\nend\nprint(f())\n")

    def test_what_the_check_cannot_see_is_refused_as_it_runs(self):
        src = ("mode sign\n" + NODE + "@capability(net.read) fn call(m)\n  return raw_rpc(eth, m, [])\nend\n"
               'print(call("eth_sendRawTransaction"))\n')
        self.assertEqual(self.uol("check", self.write("rt.uol", src)).returncode, 0)
        err = self.refused("UOL-CAP-004", src, "run")
        self.assertIn("net.write", err)
        # a plan's step, from an agent that declares no effect
        plan = ("mode read\n" + NODE + "@capability() agent proposer(n: node) mode read budget 10\n"
                '  return [{"action": "tip", "args": [n]}]\nend\n'
                'let p = plan(spawn proposer(eth))\nprint(p["status"])\nprint(act(p))\n')
        err = self.refused("UOL-CAP-004", plan, "run")
        self.assertIn("agent proposer", err)

    def test_a_secure_zone_function_is_called_from_a_secure_zone_only(self):
        zone = ('mode sign\n@test-only entropy deterministic("t")\n'
                '@zone(secure) fn fresh()\n  @secret let p = mnemonic(12)\n  return derive(p, "eth-devnet")["address"]\nend\n')
        err = self.refused("UOL-CAP-005", zone + "print(fresh())\n")
        self.assertIn("fresh is @zone(secure)", err)
        self.refused("UOL-CAP-006", "mode sign\n@zone(secure) let x = 1\nprint(x)\n")
        # no compiled target takes one
        path = self.write("z.uol", "mode audit\n@zone(secure) fn f()\n  return 1\nend\nprint(1)\n")
        for target in ("js", "c", "rust", "wasm"):
            out = self.uol("build", path, "--target", target, "--out", os.path.join(self.dir, "out." + target))
            self.assertEqual(out.returncode, 1, target)
            self.assertIn("UOL-CODEGEN-004", out.stderr, target)

    def test_three_languages_give_one_ast(self):
        en = ("mode read\n" + NODE + "@capability(net.read, agent.spawn) fn f(a)\n  return balance(eth, a)\nend\n"
              "@zone(secure) fn g()\n  return 1\nend\nprint(1)\n")
        fr = ("mode read\n" + NODE.replace("node", "nœud", 1) + "@capability(net.read, agent.lance) fonction f(a)\n"
              "  retourner solde(eth, a)\nfin\n@zone(sécurisé) fonction g()\n  retourner 1\nfin\nafficher(1)\n")
        ar = ("mode read\n" + NODE.replace("node", "عقدة", 1) + "@capability(net.read, agent.أطلق) دالة f(a)\n"
              "  أرجع رصيد(eth, a)\nنهاية\n@zone(آمن) دالة g()\n  أرجع 1\nنهاية\nاطبع(1)\n")
        asts = []
        for name, text in (("en.uol", en), ("fr.uol", fr), ("ar.uol", ar)):
            out = self.uol("ast", self.write(name, text))
            self.assertEqual(out.returncode, 0, out.stderr)
            asts.append(out.stdout)
        self.assertEqual(asts[0], asts[1])
        self.assertEqual(asts[0], asts[2])
        self.assertIn('"capability(net.read, agent.spawn)"', asts[0])

    def test_describe_and_check_json_list_each_units_capabilities(self):
        out = self.uol("describe", EXAMPLE)
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertIn("fn ready: declared net.read; needs net.read (funds -> balance)", out.stdout)
        self.assertIn("fn enough: declared none; needs none", out.stdout)
        self.assertIn("fn fresh_account [zone secure]: declared key.derive, entropy", out.stdout)
        out = self.uol("check", EXAMPLE, "--json")
        self.assertEqual(out.returncode, 0, out.stderr)
        units = {u["name"]: u for u in json.loads(out.stdout)["capabilities"]}
        self.assertEqual(units[""]["kind"], "program")
        self.assertEqual(units["funds"]["declared"], ["net.read"])
        self.assertEqual(units["funds"]["needs"], {"net.read": "balance"})
        self.assertEqual(units["fresh_account"]["zone"], "secure")
        self.assertEqual(units["ready"]["mode"], "read")

    def test_fmt_keeps_the_annotations(self):
        path = self.write("f.uol", "mode read\n@capability(net.read, fs) fn f()\n  return 1\nend\nprint(f())\n")
        out = self.uol("fmt", path)
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertIn("@capability(net.read, fs) fn f()", out.stdout)
        again = self.uol("ast", self.write("g.uol", out.stdout))
        self.assertEqual(again.stdout, self.uol("ast", path).stdout)

    def test_the_example_runs(self):
        out = self.uol("run", EXAMPLE)
        self.assertEqual(out.returncode, 0, out.stderr)
        lines = out.stdout.strip().splitlines()
        self.assertTrue(lines[0].startswith("0x") and len(lines[0]) == 42, lines)
        self.assertEqual(lines[-1], "true")


if __name__ == "__main__":
    unittest.main()
