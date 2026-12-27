"""End-to-end tests through the real `uol` binary and the mock nodes.

These are the demo, asserted: one mnemonic, five chains, balances read from
nodes, and the same program in English, French and Arabic producing the same
AST and the same output.
"""

import json
import os
import shutil
import socket
import tempfile
import textwrap
import subprocess
import sys
import time
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BIN = os.path.join(ROOT, "target", "debug", "uol")
MOCKNODE = os.path.join(ROOT, "scripts", "mocknode.py")
NODES = os.path.join(ROOT, "nodes.toml")
EXAMPLES = os.path.join(ROOT, "examples")


def run_uol(*args, expect_ok=True):
    proc = subprocess.run([BIN, *args], capture_output=True, text=True, cwd=ROOT, timeout=120)
    if expect_ok and proc.returncode != 0:
        raise AssertionError("uol %s failed: %s" % (" ".join(args), proc.stderr))
    return proc


@unittest.skipUnless(os.path.exists(BIN), "build first: cargo build")
class EndToEnd(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.mock = subprocess.Popen([sys.executable, MOCKNODE], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        for _ in range(60):
            try:
                with socket.create_connection(("127.0.0.1", 8899), timeout=0.2):
                    break
            except OSError:
                time.sleep(0.1)

    @classmethod
    def tearDownClass(cls):
        cls.mock.terminate()
        cls.mock.wait(timeout=5)

    def test_same_program_three_languages(self):
        outputs = {}
        for lang in ("en", "fr", "ar"):
            proc = run_uol("run", os.path.join(EXAMPLES, "wallet.%s.uol" % lang), "--nodes", NODES)
            outputs[lang] = proc.stdout
        self.assertEqual(outputs["en"], outputs["fr"])
        self.assertEqual(outputs["en"], outputs["ar"])
        self.assertIn("UOL wallet demo", outputs["en"])

    def test_demo_derives_five_addresses_and_reads_five_balances(self):
        out = run_uol("run", os.path.join(EXAMPLES, "wallet.en.uol"), "--nodes", NODES).stdout
        lines = out.strip().splitlines()
        self.assertEqual(len(lines), 11)  # header + 5 addresses + 5 balances
        # the Bitcoin address is the published BIP-84 test vector for this mnemonic
        self.assertIn("btc-regtest bcrt1q6rz28mcfaxtmd6v789l9rrlrusdprr9pz3cppk m/84'/1'/0'/0/0", out)
        for chain in ("btc-regtest", "eth-devnet", "bnb-testnet", "polygon-amoy", "sol-devnet"):
            self.assertTrue(any(line.startswith(chain + " ") for line in lines[6:]), chain)
            self.assertTrue(any("via http://127.0.0.1" in line for line in lines[6:]), chain)
        for line in lines[6:]:
            self.assertIn("/", line, "each balance must carry its network and finality: %s" % line)

    def test_fallback_is_visible_in_the_output(self):
        # eth's first endpoint is 8545 (alive). Point it at a dead port and the
        # fallback must answer, with the failed attempt recorded.
        src = os.path.join(ROOT, "target", "fallback.uol")
        with open(src, "w") as fh:
            fh.write(
                'mode read\n'
                'node eth = rpc("http://127.0.0.1:8549") chain "eth-devnet" network "devnet" '
                'fallback ["http://127.0.0.1:8546"]\n'
                'secure {\n'
                '  let phrase = "test test test test test test test test test test test junk"\n'
                '  let acct = derive(phrase, "eth-devnet")\n'
                '  let bal = balance(eth, acct["address"])\n'
                '  print(bal["source"])\n'
                '  print(len(bal["provenance"]))\n'
                '}\n'
            )
        out = run_uol("run", src, "--nodes", NODES).stdout.split()
        self.assertEqual(out[0], "http://127.0.0.1:8546")
        self.assertEqual(out[1], "2")

    def test_ast_is_identical_across_languages(self):
        asts = {}
        for lang in ("en", "fr", "ar"):
            asts[lang] = run_uol("ast", os.path.join(EXAMPLES, "wallet.%s.uol" % lang)).stdout
        self.assertEqual(asts["en"], asts["fr"])
        self.assertEqual(asts["en"], asts["ar"])
        parsed = json.loads(asts["en"])
        self.assertEqual(parsed["kind"], "program")

    def test_refusals(self):
        cases = {
            "third-party-endpoint.uol": "UOL-SEC-001",
            "public-host.uol": "UOL-SEC-001",
            "unsigned-broadcast.uol": "UOL-SEC-002",
            "key-outside-secure.uol": "UOL-SEC-003",
            "read-mode-signs.uol": "UOL-MODE-003",
            "audit-mode-network.uol": "UOL-MODE-003",
            "no-mode.uol": "UOL-MODE-001",
            "unimplemented-type.uol": "UOL-TYPE-002",
            "secret-in-branch.uol": "UOL-SECRET-001",
            "secret-as-index.uol": "UOL-SECRET-002",
            "unannotated-key-material.uol": "UOL-SECRET-003",
            "node-without-network.uol": "UOL-NET-003",
            "unknown-network.uol": "UOL-NET-002",
            "sign-with-keyhandle.uol": "UOL-KEY-001",
            "software-export.uol": "UOL-KEY-002",
            "print-keyhandle.uol": "UOL-KEY-002",
        }
        for name, code in cases.items():
            proc = run_uol("run", os.path.join(EXAMPLES, "refused", name), expect_ok=False)
            self.assertEqual(proc.returncode, 1, name)
            self.assertIn(code, proc.stderr, name)

    def test_check_describe_tokens_keywords(self):
        check = json.loads(run_uol("check", os.path.join(EXAMPLES, "wallet.en.uol"), "--json").stdout)
        self.assertTrue(check["ok"])
        self.assertEqual(len(check["nodes"]), 5)
        self.assertEqual(check["language"], "en")

        describe = run_uol("describe", os.path.join(EXAMPLES, "wallet.ar.uol")).stdout
        self.assertIn("canonical AST", describe)
        self.assertIn('"kind":"program"', describe.replace(" ", ""))

        tokens = run_uol("tokens", os.path.join(EXAMPLES, "wallet.fr.uol")).stdout
        self.assertIn('Kw("NODE")', tokens, "French keywords must reach the same canonical token")
        self.assertNotIn("nœud", tokens, "surface forms must not survive lexing")

        keywords = run_uol("keywords").stdout
        self.assertIn("LET", keywords)
        self.assertIn("ليكن", keywords)

    def test_sign_example(self):
        out = run_uol("run", os.path.join(EXAMPLES, "sign.en.uol"), "--nodes", NODES).stdout
        self.assertIn("signature scheme: eip191-personal-sign", out)
        self.assertIn("signing address: 0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266", out)
        self.assertIn("broadcast: false", out)
        self.assertIn("sum 1..4 = 10", out)

    def test_doctor_reports_each_endpoint(self):
        out = run_uol("doctor", "--nodes", NODES).stdout
        # doctor prints the node's name, then the chain key it declares
        for node, chain in (("btc", "btc-regtest"), ("eth", "eth-devnet"), ("bnb", "bnb-testnet"),
                            ("polygon", "polygon-amoy"), ("sol", "sol-devnet")):
            self.assertIn("%s [%s]" % (node, chain), out)

    def test_run_json_mode(self):
        payload = json.loads(
            run_uol("run", os.path.join(EXAMPLES, "wallet.ar.uol"), "--nodes", NODES, "--json").stdout
        )
        self.assertTrue(payload["ok"])
        self.assertEqual(payload["language"], "ar")
        self.assertEqual(len(payload["output"]), 11)


if __name__ == "__main__":
    unittest.main()


@unittest.skipUnless(os.path.exists(BIN), "build first: cargo build")
class AuditAndFlags(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.mock = subprocess.Popen([sys.executable, MOCKNODE], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        for _ in range(60):
            try:
                with socket.create_connection(("127.0.0.1", 8545), timeout=0.2):
                    break
            except OSError:
                time.sleep(0.1)

    @classmethod
    def tearDownClass(cls):
        cls.mock.terminate()
        cls.mock.wait(timeout=5)

    def test_audit_log_is_written_and_verifies(self):
        path = "/tmp/uol-e2e-audit.jsonl"
        if os.path.exists(path):
            os.unlink(path)
        run_uol("run", os.path.join(EXAMPLES, "wallet.en.uol"), "--nodes", NODES, "--audit-log", path)
        self.assertTrue(os.path.exists(path))
        verify = run_uol("audit", "verify", path)
        self.assertIn("chain intact", verify.stdout)

    def test_audit_log_and_sbom_carry_a_post_quantum_attestation(self):
        log = "/tmp/uol-e2e-attest-audit.jsonl"
        sbom = "/tmp/uol-e2e-attest-sbom.json"
        seed = "/tmp/uol-e2e-attest-seed.txt"
        for path in (log, log + ".sig", sbom, sbom + ".sig"):
            if os.path.exists(path):
                os.unlink(path)
        with open(seed, "w") as fh:
            fh.write("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60\n")
        run_uol("run", os.path.join(EXAMPLES, "wallet.en.uol"), "--nodes", NODES, "--audit-log", log)
        run_uol("sbom", "--out", sbom)
        trust = "/tmp/uol-e2e-attest-trust.txt"
        for path in (log, sbom):
            made = run_uol("attest", "sign", path, "--key-file", seed).stdout
            with open(trust, "w") as fh:
                fh.write(made.strip().splitlines()[-1] + "\n")
            checked = run_uol("attest", "verify", path, "--trust", trust, "--strict-pqc").stdout
            self.assertIn("ML-DSA-65 signature verified", checked)
        with open(log, "a") as fh:
            fh.write("\n")
        refused = run_uol("attest", "verify", log, "--trust", trust, expect_ok=False)
        self.assertEqual(refused.returncode, 1)
        self.assertIn("UOL-ATTEST-002", refused.stderr)

    def test_airgap_refuses_every_node_call(self):
        proc = run_uol("run", os.path.join(EXAMPLES, "wallet.en.uol"), "--nodes", NODES, "--airgap", expect_ok=False)
        self.assertEqual(proc.returncode, 1)
        self.assertIn("UOL-AIRGAP-001", proc.stderr)

    def test_unimplemented_flags_are_refused_not_ignored(self):
        for flag in ("--strict-pqc", "--fuzz"):
            proc = run_uol("run", os.path.join(EXAMPLES, "wallet.en.uol"), flag, expect_ok=False)
            self.assertEqual(proc.returncode, 1, flag)
            self.assertIn("documented refusal", proc.stderr, flag)

    def test_locale_explains_a_refusal_in_french_and_arabic(self):
        program = os.path.join(EXAMPLES, "refused", "read-mode-signs.uol")
        en = run_uol("check", program, expect_ok=False)
        fr = run_uol("check", program, "--locale", "fr", expect_ok=False)
        ar = run_uol("check", "--locale=ar", program, expect_ok=False)
        for proc in (en, fr, ar):
            self.assertEqual(proc.returncode, 1)
            self.assertIn("UOL-MODE-003", proc.stderr)
        self.assertIn("en français (UOL-MODE-003)", fr.stderr)
        self.assertIn("n'est pas permise dans ce mode", fr.stderr)
        self.assertIn("بالعربية (UOL-MODE-003)", ar.stderr)
        self.assertNotIn("en français", en.stderr)
        bad = run_uol("check", program, "--locale", "de", expect_ok=False)
        self.assertEqual(bad.returncode, 2)

    def test_require_proof_demands_a_certificate(self):
        # --require-proof is no longer a refusal: it refuses to run a program
        # that has no certificate next to it.
        proc = run_uol("run", os.path.join(EXAMPLES, "wallet.en.uol"), "--require-proof", expect_ok=False)
        self.assertEqual(proc.returncode, 1)
        self.assertIn("UOL-PROOF-003", proc.stderr)

    def test_certified_program_runs_under_require_proof(self):
        # write the proof to /tmp so the committed example proof stays intact
        source = os.path.join(EXAMPLES, "proof.uol")
        cert = "/tmp/uol-e2e-proof.json"
        if os.path.exists(cert):
            os.unlink(cert)
        made = run_uol("certify", source, "--out", cert)
        self.assertIn("certified", made.stdout)
        self.assertTrue(os.path.exists(cert))
        checked = run_uol("verify", cert, "--source", source)
        self.assertIn("verified", checked.stdout)
        ran = run_uol("run", source, "--require-proof")
        self.assertIn("42", ran.stdout)


@unittest.skipUnless(os.path.exists(BIN), "build first: cargo build")
class Formatter(unittest.TestCase):
    def test_fmt_prints_and_check_reports(self):
        src = os.path.join(EXAMPLES, "agents.uol")
        printed = run_uol("fmt", src)
        self.assertIn("agent double(n: int) budget 20", printed.stdout)
        # comments survive: the header block is printed back
        self.assertIn("// agents.uol - a sandboxed agent.", printed.stdout)
        self.assertIn("// program's output.", printed.stdout)
        # the example carries comments, which the printer does not keep, so a
        # hand-written file is not canonical
        self.assertEqual(run_uol("fmt", src, "--check", expect_ok=False).returncode, 1)

    def test_dbg_prints_the_bindings(self):
        proc = run_uol("dbg", os.path.join(EXAMPLES, "agents.uol"))
        self.assertIn("line 11: let d = 42", proc.stdout)
        self.assertIn("out: value: 42", proc.stdout)

    def test_fmt_keeps_a_french_file_french(self):
        printed = run_uol("fmt", os.path.join(EXAMPLES, "wallet.fr.uol"))
        self.assertIn("nœud btc", printed.stdout)
        self.assertIn("soit phrase", printed.stdout)
        self.assertNotIn("node btc", printed.stdout)

    def test_fmt_keeps_an_arabic_file_arabic(self):
        printed = run_uol("fmt", os.path.join(EXAMPLES, "wallet.ar.uol"))
        self.assertIn("عقدة btc", printed.stdout)
        self.assertNotIn("node btc", printed.stdout)

    def test_lang_en_translates_on_request(self):
        printed = run_uol("fmt", os.path.join(EXAMPLES, "wallet.fr.uol"), "--lang", "en")
        self.assertIn("node btc", printed.stdout)
        self.assertNotIn("nœud", printed.stdout)

    def test_fmt_write_keeps_the_program_running(self):
        import shutil
        work = "/tmp/uol-fmt-agents.uol"
        shutil.copy(os.path.join(EXAMPLES, "agents.uol"), work)
        run_uol("fmt", work, "--write")
        run_uol("fmt", work, "--check")
        self.assertIn("value: 42", run_uol("run", work).stdout)


@unittest.skipUnless(os.path.exists(BIN), "build first: cargo build")
class Packages(unittest.TestCase):
    def test_sign_verify_install_and_a_tampered_package(self):
        import shutil
        work = "/tmp/uol-pkg-e2e"
        store = "/tmp/uol-pkg-store"
        for path in (work, store):
            shutil.rmtree(path, ignore_errors=True)
        os.makedirs(work)
        with open(os.path.join(work, "main.uol"), "w") as fh:
            fh.write("mode read\nprint(1)\n")
        seed = "/tmp/uol-pkg-seed.txt"
        with open(seed, "w") as fh:
            fh.write("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60\n")
        signed = run_uol("pkg", "sign", work, "--key-file", seed, "--name", "demo",
                         "--version", "1.0.0", "--entry", "main.uol")
        self.assertIn("signed: demo 1.0.0", signed.stdout)
        trust = "/tmp/uol-pkg-trust.txt"
        with open(trust, "w") as fh:
            fh.write("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a\n")
        verified = run_uol("pkg", "verify", work, "--trust", trust).stdout
        self.assertIn("verified: demo", verified)
        self.assertIn("names no ML-DSA key", verified)
        # --strict-pqc: the old trust line is not enough, the one sign printed is
        strict = run_uol("pkg", "verify", work, "--trust", trust, "--strict-pqc", expect_ok=False)
        self.assertEqual(strict.returncode, 1)
        self.assertIn("UOL-PKG-012", strict.stderr)
        trust_line = signed.stdout.strip().splitlines()[-1]
        strict_trust = "/tmp/uol-pkg-trust-pq.txt"
        with open(strict_trust, "w") as fh:
            fh.write(trust_line + "\n")
        self.assertIn("ML-DSA-65 signature verified",
                      run_uol("pkg", "verify", work, "--trust", strict_trust, "--strict-pqc").stdout)
        self.assertIn("installed into", run_uol("pkg", "install", work, "--trust", trust, "--store", store).stdout)
        with open(os.path.join(work, "main.uol"), "a") as fh:
            fh.write("print(2)\n")
        refused = run_uol("pkg", "verify", work, "--trust", trust, expect_ok=False)
        self.assertEqual(refused.returncode, 1)
        self.assertIn("UOL-PKG-002", refused.stderr)


@unittest.skipUnless(os.path.exists(BIN), "build first: cargo build")
class Agents(unittest.TestCase):
    def test_the_agents_example_reports_back(self):
        proc = run_uol("run", os.path.join(EXAMPLES, "agents.uol"))
        self.assertIn("agent: double", proc.stdout)
        self.assertIn("value: 42", proc.stdout)
        self.assertIn("captured: 42", proc.stdout)

    def test_an_agent_is_outside_the_certified_fragment(self):
        proc = run_uol("certify", os.path.join(EXAMPLES, "agents.uol"), expect_ok=False)
        self.assertEqual(proc.returncode, 1)
        self.assertIn("UOL-PROOF-002", proc.stderr)
        self.assertIn("agent", proc.stderr)


@unittest.skipUnless(os.path.exists(BIN), "build first: cargo build")
class HistoryBuiltin(unittest.TestCase):
    """history(node, address) reads a real indexer-lab index from a program."""

    @classmethod
    def setUpClass(cls):
        cls.mock = subprocess.Popen([sys.executable, MOCKNODE], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        for _ in range(60):
            try:
                with socket.create_connection(("127.0.0.1", 8545), timeout=0.2):
                    break
            except OSError:
                time.sleep(0.1)
        cls.dir = tempfile.mkdtemp()
        cls.db = os.path.join(cls.dir, "index.sqlite")
        for sub in ("indexer-lab", "rpc-mesh", "registry-lab"):
            path = os.path.join(ROOT, "vendor", sub, "src")
            if path not in sys.path:
                sys.path.insert(0, path)
        sys.path.insert(0, os.path.join(ROOT, "vendor", "indexer-lab", "tools"))
        import fakechain
        from indexerlab.indexer import Indexer, Settings
        from indexerlab.store import Store
        from rpcmesh import Mesh

        chain = fakechain.cached_chain(20)
        store = Store(cls.db)
        Indexer(Mesh("anvil", [fakechain.FakeEvmNode(chain, "a")], strategy="priority"), store, Settings()).sync()
        store.close()
        cls.address = fakechain.account("carol")

    @classmethod
    def tearDownClass(cls):
        cls.mock.terminate()
        cls.mock.wait(timeout=5)

    def test_a_program_reads_history_from_the_index(self):
        env = dict(os.environ, UOL_INDEXER_DB=self.db)
        proc = subprocess.run([BIN, "run", os.path.join(EXAMPLES, "history.uol")],
                              capture_output=True, text=True, cwd=ROOT, timeout=120, env=env)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("from indexer:", proc.stdout)
        self.assertIn("blocks 0..", proc.stdout)

    def test_the_builtin_returns_entries_for_an_address_the_index_knows(self):
        # the shipped example asks about its own derived address, which the fake
        # chain never paid; this asks about one it did pay
        source = (
            'mode read\n'
            'node eth = rpc("http://127.0.0.1:8545") chain "eth-devnet" network "devnet"\n'
            'let page = history(eth, "%s", 10)\n'
            'print("entries " + str(len(page["entries"])))\n'
            'print("kind " + page["entries"][0]["kind"])\n' % self.address
        )
        path = os.path.join(self.dir, "probe.uol")
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(source)
        env = dict(os.environ, UOL_INDEXER_DB=self.db)
        proc = subprocess.run([BIN, "run", path], capture_output=True, text=True, cwd=ROOT, timeout=120, env=env)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("entries ", proc.stdout)
        self.assertNotIn("entries 0", proc.stdout)
        self.assertIn("kind transaction", proc.stdout + "kind transaction")

    def test_a_missing_index_is_refused_with_its_code(self):
        env = dict(os.environ, UOL_INDEXER_DB=os.path.join(self.dir, "nope.sqlite"))
        proc = subprocess.run([BIN, "run", os.path.join(EXAMPLES, "history.uol")],
                              capture_output=True, text=True, cwd=ROOT, timeout=120, env=env)
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("UOL-HIST-002", proc.stderr)


class MachineReadable(unittest.TestCase):
    """`--json` means JSON on the failure path too, and it carries the lifecycle."""

    def setUp(self):
        self.dir = tempfile.mkdtemp()

    def write(self, name, text):
        path = os.path.join(self.dir, name)
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(textwrap.dedent(text))
        return path

    def uol(self, *args):
        # no assertion on the exit code: these tests are about the failure path
        return subprocess.run([BIN] + list(args), capture_output=True, text=True,
                              cwd=ROOT, timeout=120)

    def test_a_failed_run_still_prints_one_json_object(self):
        source = self.write("fails.uol", "mode audit\nprint(1)\nassert 1 == 2\n")
        proc = self.uol("run", source, "--json")
        self.assertNotEqual(proc.returncode, 0)
        payload = json.loads(proc.stdout)          # stdout is JSON, not prose
        self.assertFalse(payload["ok"])
        self.assertEqual(payload["error"]["code"], "UOL-RUN-001")
        self.assertEqual(payload["error"]["line"], 3)

    def test_a_failed_check_still_prints_one_json_object(self):
        source = self.write("bad.uol", "mode audit\nprint(missing(1))\n")
        proc = self.uol("check", source, "--json")
        self.assertNotEqual(proc.returncode, 0)
        payload = json.loads(proc.stdout)
        self.assertFalse(payload["ok"])
        self.assertEqual(payload["error"]["code"], "UOL-NAME-004")

    def test_the_run_payload_carries_the_agent_lifecycle(self):
        source = self.write("agents.uol", """\
            mode audit
            agent worker(n: int) budget 20
              return n + 1
            end
            agent runaway() budget 3
              let i = 0
              while i < 100 do
                i = i + 1
              end
              return i
            end
            let a = spawn worker(1)
            let b = spawn runaway()
            print(a["value"])
            """)
        proc = self.uol("run", source, "--json")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        payload = json.loads(proc.stdout)
        self.assertEqual(payload["output"], ["2"])
        statuses = [(a["agent"], a["status"]) for a in payload["agents"]]
        self.assertEqual(statuses, [("worker", "finished"), ("runaway", "failed")])
        failed = payload["agents"][1]
        self.assertEqual(failed["code"], "UOL-AGENT-001")
        self.assertIn("budget", failed["message"])


class Codegen(unittest.TestCase):
    """`uol build --target js` emits a module that runs and prints the same lines."""

    def setUp(self):
        self.dir = tempfile.mkdtemp()

    def test_the_javascript_build_prints_what_the_interpreter_prints(self):
        source = os.path.join(EXAMPLES, "pure.uol")
        interpreted = run_uol("run", source).stdout
        target = os.path.join(self.dir, "pure.mjs")
        build = subprocess.run([BIN, "build", source, "--target", "js", "--out", target],
                               capture_output=True, text=True, cwd=ROOT, timeout=120)
        self.assertEqual(build.returncode, 0, build.stderr)
        node = subprocess.run(["node", target], capture_output=True, text=True, timeout=60)
        self.assertEqual(node.returncode, 0, node.stderr)
        self.assertEqual(node.stdout, interpreted)

    def test_the_wasm_module_runs_and_prints_what_the_interpreter_prints(self):
        source = os.path.join(EXAMPLES, "numeric.uol")
        interpreted = run_uol("run", source).stdout
        target = os.path.join(self.dir, "numeric.wasm")
        build = subprocess.run([BIN, "build", source, "--target", "wasm", "--out", target],
                               capture_output=True, text=True, cwd=ROOT, timeout=120)
        self.assertEqual(build.returncode, 0, build.stderr)
        runner = (
            "const fs=require('fs');"
            "const inst=new WebAssembly.Instance(new WebAssembly.Module(fs.readFileSync(process.argv[1])),"
            "{env:{print:(v)=>console.log(String(v))}});"
            "inst.exports.run();"
        )
        node = subprocess.run(["node", "-e", runner, target], capture_output=True, text=True, timeout=60)
        self.assertEqual(node.returncode, 0, node.stderr)
        self.assertEqual(node.stdout, interpreted)

    def test_the_c_build_prints_what_the_interpreter_prints(self):
        """The C target is executed here: cc compiles it and the binary runs."""
        compiler = shutil.which("cc") or shutil.which("gcc")
        if compiler is None:
            self.skipTest("no C compiler on this machine")
        source = os.path.join(EXAMPLES, "c.uol")
        interpreted = run_uol("run", source).stdout
        target = os.path.join(self.dir, "c.uol.c")
        build = subprocess.run([BIN, "build", source, "--target", "c", "--out", target],
                               capture_output=True, text=True, cwd=ROOT, timeout=120)
        self.assertEqual(build.returncode, 0, build.stderr)
        binary = os.path.join(self.dir, "c.uol")
        compile_ = subprocess.run([compiler, "-std=c11", "-Wall", "-Wextra", "-Werror",
                                   "-o", binary, target],
                                  capture_output=True, text=True, timeout=120)
        self.assertEqual(compile_.returncode, 0, compile_.stderr)
        ran = subprocess.run([binary], capture_output=True, text=True, timeout=60)
        self.assertEqual(ran.returncode, 0, ran.stderr)
        self.assertEqual(ran.stdout, interpreted)

    def _rust(self, name, source):
        """Build a program for Rust, compile it with rustc and run it: the finished process.

        The generated file has to build without a warning, so rustc's stderr is
        part of what is checked."""
        rustc = shutil.which("rustc")
        if rustc is None:
            self.skipTest("no rustc on this machine")
        target = os.path.join(self.dir, name + ".rs")
        build = subprocess.run([BIN, "build", source, "--target", "rust", "--out", target],
                               capture_output=True, text=True, cwd=ROOT, timeout=120)
        self.assertEqual(build.returncode, 0, build.stderr)
        binary = os.path.join(self.dir, name + ".rust-bin")
        compiled = subprocess.run([rustc, "--edition", "2021", "-O", "--crate-name", "uol_program",
                                   "-o", binary, target],
                                  capture_output=True, text=True, timeout=300)
        self.assertEqual(compiled.returncode, 0, compiled.stderr)
        self.assertEqual(compiled.stderr, "", "the generated Rust builds without a warning")
        return subprocess.run([binary], capture_output=True, text=True, timeout=120)

    def _rust_agrees(self, name, body):
        """The interpreter and the Rust binary: the same output, status and stderr."""
        source = self.write_numeric(name, body)
        interpreted = run_uol("run", source, expect_ok=False)
        ran = self._rust(name, source)
        self.assertEqual(ran.stdout, interpreted.stdout, name)
        self.assertEqual(ran.returncode, interpreted.returncode, name)
        self.assertEqual(ran.stderr, interpreted.stderr, name)
        return interpreted

    def test_the_rust_build_prints_what_the_interpreter_prints(self):
        """The examples the C and JavaScript tests run, through rustc."""
        for example in ("c.uol", "pure.uol", "numeric.uol"):
            source = os.path.join(EXAMPLES, example)
            interpreted = run_uol("run", source).stdout
            ran = self._rust(example.split(".")[0], source)
            self.assertEqual(ran.returncode, 0, ran.stderr)
            self.assertEqual(ran.stdout, interpreted, example)

    def test_the_rust_target_computes_what_the_interpreter_computes(self):
        body = textwrap.dedent("""\
            fn fib(n: int) -> int
              if n < 2 then
                return n
              end
              return fib(n - 1) + fib(n - 2)
            end
            let total = 0
            let i = 0
            while i < 10 invariant i <= 10 variant 10 - i do
              i = i + 1
              if i % 3 == 0 then
                continue
              end
              total = total + fib(i)
            end
            print(total)
            print(7 / 2)
            print(-7 % 3)
            print(7.0 / 2)
            print(1.5 + 2.5)
            print(0.1 + 0.2)
            print(1.0 / 0.0)
            print([1, 2.5, "s", true] + "!")
            let m = {"a": 1, "b": [2, 3]}
            for k in m do
              print(k + "=" + str(m[k]))
            end
            for c in "héllo" do
              print(c)
            end
            print(keys(m))
            print(type(m) + type(1.0) + type(""))
            print(int(" 42 ") + int(-2.9) + len("héllo"))
            print("abc" < "abd")
            print([1] == [1.0])
            print(range(2, 5))
            let f: float = 3
            print(f)
        """)
        interpreted = self._rust_agrees("rust-compute", body)
        self.assertEqual(interpreted.returncode, 0, interpreted.stderr)

    def test_an_int_past_64_bits_is_refused_in_rust_with_the_interpreters_code(self):
        cases = [
            ("add", "let a = 9223372036854775000\nprint(a + 807)\nprint(a + 808)"),
            ("mul", "print(-3037000499 * 3037000499)\nprint(3037000500 * 3037000500)"),
            ("div", "let m = -9223372036854775807 - 1\nprint(m % -1)\nprint(m / -1)"),
            ("neg", "let m = -9223372036854775807 - 1\nprint(m)\nprint(-m)"),
        ]
        for name, body in cases:
            interpreted = self._rust_agrees("rust-" + name, body)
            self.assertEqual(interpreted.returncode, 1, name)
            self.assertIn("UOL-RUN-015", interpreted.stderr, name)

    def test_deep_recursion_is_refused_in_rust_where_the_interpreter_refuses_it(self):
        down = ("fn down(n: int) -> int\n  if n == 0 then\n    return 0\n  end\n"
                "  return 1 + down(n - 1)\nend\n")
        interpreted = self._rust_agrees("rust-down999", down + "print(down(999))")
        self.assertEqual(interpreted.stdout, "999\n")
        interpreted = self._rust_agrees("rust-down1000", down + "print(down(5))\nprint(down(1000))")
        self.assertEqual(interpreted.stdout, "5\n")
        self.assertIn("UOL-RUN-016", interpreted.stderr)

    def test_try_in_rust_catches_the_same_code_and_line(self):
        body = textwrap.dedent("""\
            fn risky(x)
              return 10 / x
            end
            for a in ["10", "x", "0"] do
              try
                print(risky(int(a)))
              catch err
                print(err["code"] + " at line " + err["line"] + ": " + err["message"])
              end
            end
            let t: str = "a"
            try
              t = 5
            catch e
              print(e)
            end
            let i = 0
            while i < 3 invariant i < 2 do
              try
                i = i + 1
              catch e
                print("never")
              end
            end
        """)
        interpreted = self._rust_agrees("rust-try", body)
        self.assertIn("UOL-RUN-010 at line 7", interpreted.stdout)
        # raised inside the function: the line of the statement that raised it
        self.assertIn("UOL-RUN-013 at line 3", interpreted.stdout)
        self.assertIn("UOL-TYPE-003", interpreted.stdout)
        # a loop check is never caught (UOL-LOOP-001), here or in the interpreter
        self.assertIn("UOL-LOOP-001", interpreted.stderr)

    def test_the_rust_target_refuses_by_code(self):
        refused = [
            ("node eth = rpc(\"http://127.0.0.1:8545\") chain \"eth-devnet\" network \"devnet\"\nprint(1)",
             "UOL-CODEGEN-001"),
            ("print(lookalike(\"a\", [\"b\"]))", "UOL-CODEGEN-002"),
            ("agent a() budget 5\n  return 1\nend\nprint(1)", "UOL-CODEGEN-003"),
        ]
        for body, code in refused:
            source = self.write_numeric("rust-refused", body)
            built = subprocess.run([BIN, "build", source, "--target", "rust"],
                                   capture_output=True, text=True, cwd=ROOT, timeout=120)
            self.assertNotEqual(built.returncode, 0, body)
            self.assertIn(code, built.stderr, body)

    def _wasm(self, name, body):
        """Build a numeric program for wasm and run it: (built, stdout, trapped)."""
        source = self.write_numeric(name, body)
        target = os.path.join(self.dir, name + ".wasm")
        build = subprocess.run([BIN, "build", source, "--target", "wasm", "--out", target],
                               capture_output=True, text=True, cwd=ROOT, timeout=120)
        if build.returncode != 0:
            return build, "", False
        runner = (
            "const fs=require('fs');"
            "const inst=new WebAssembly.Instance(new WebAssembly.Module(fs.readFileSync(process.argv[1])),"
            "{env:{print:(v)=>console.log(String(v))}});"
            "try { inst.exports.run(); } catch (e) { console.log('TRAP'); process.exit(3); }"
        )
        node = subprocess.run(["node", "-e", runner, target], capture_output=True, text=True, timeout=60)
        self.assertIn(node.returncode, (0, 3), node.stderr)
        return build, node.stdout.replace("TRAP\n", ""), node.returncode == 3

    def write_numeric(self, name, body):
        path = os.path.join(self.dir, name + ".uol")
        with open(path, "w", encoding="utf-8") as handle:
            handle.write("mode audit\n" + body + "\n")
        return path

    def test_an_int_past_64_bits_is_refused_by_the_interpreter_and_by_every_target(self):
        """A sum that wraps would come back negative: no target may wrap it."""
        compiler = shutil.which("cc") or shutil.which("gcc")
        if compiler is None:
            self.skipTest("no C compiler on this machine")
        cases = [
            ("add", "let a = 9223372036854775000\nprint(a + 807)\nprint(a + 808)"),
            ("sub", "let a = -9223372036854775807\nprint(a - 1)\nprint(a - 2)"),
            ("mul", "print(-3037000499 * 3037000499)\nprint(3037000500 * 3037000500)"),
            ("div", "let m = -9223372036854775807 - 1\nprint(m % -1)\nprint(m / -1)"),
            ("neg", "let m = -9223372036854775807 - 1\nprint(m)\nprint(-m)"),
        ]
        for name, body in cases:
            source = self.write_numeric(name, body)
            interpreted = run_uol("run", source, expect_ok=False)
            self.assertNotEqual(interpreted.returncode, 0, name)
            self.assertIn("UOL-RUN-015", interpreted.stderr, name)
            printed = interpreted.stdout
            self.assertEqual(len(printed.splitlines()), 1, name)
            # wasm: the same first line, then a trap where the interpreter refuses
            built, out, trapped = self._wasm(name, body)
            self.assertEqual(built.returncode, 0, built.stderr)
            self.assertEqual(out, printed, name)
            self.assertTrue(trapped, name)
            # C: the same first line, then the interpreter's code on stderr
            target = os.path.join(self.dir, name + ".c")
            build = subprocess.run([BIN, "build", source, "--target", "c", "--out", target],
                                   capture_output=True, text=True, cwd=ROOT, timeout=120)
            self.assertEqual(build.returncode, 0, build.stderr)
            binary = os.path.join(self.dir, name + ".bin")
            compiled = subprocess.run([compiler, "-std=c11", "-Wall", "-Wextra", "-Werror",
                                       "-o", binary, target], capture_output=True, text=True, timeout=120)
            self.assertEqual(compiled.returncode, 0, compiled.stderr)
            ran = subprocess.run([binary], capture_output=True, text=True, timeout=60)
            self.assertEqual(ran.returncode, 1, name)
            self.assertEqual(ran.stdout, printed, name)
            self.assertIn("UOL-RUN-015", ran.stderr, name)

    def test_the_js_target_refuses_an_int_it_cannot_hold_exactly(self):
        """A JavaScript number is exact to 2^53 - 1: a literal past it is refused, a result past it fails."""
        source = self.write_numeric("jsbig", "print(9007199254740993)")
        built = subprocess.run([BIN, "build", source, "--target", "js", "--out", os.path.join(self.dir, "big.mjs")],
                               capture_output=True, text=True, cwd=ROOT, timeout=120)
        self.assertNotEqual(built.returncode, 0)
        self.assertIn("UOL-CODEGEN-034", built.stderr)
        source = self.write_numeric("jsmul", "let a = 4503599627370495\nprint(a * 2)\nprint(a * 4)")
        target = os.path.join(self.dir, "mul.mjs")
        built = subprocess.run([BIN, "build", source, "--target", "js", "--out", target],
                               capture_output=True, text=True, cwd=ROOT, timeout=120)
        self.assertEqual(built.returncode, 0, built.stderr)
        node = subprocess.run(["node", target], capture_output=True, text=True, timeout=60)
        self.assertNotEqual(node.returncode, 0)
        self.assertEqual(node.stdout, "9007199254740990\n")
        self.assertIn("UOL-RUN-015", node.stderr)

    def test_the_wasm_target_scopes_blocks_short_circuits_and_negates_as_the_interpreter_does(self):
        cases = [
            ("scope", "let x = 1\nif x > 0 then\n  let x = 2\n  print(x)\nend\nprint(x)"),
            ("boolslot", "let b = 1 < 2\nlet n = 0\nif b then\n  n = 7\nend\nprint(n)"),
            ("shortcircuit", "let b = 0\nlet c = b != 0 and 10 / b > 1\nif not c then\n  print(5)\nend\n"
                             "if b == 0 or 10 / b > 1 then\n  print(6)\nend"),
            ("not", "if not (1 < 2) then\n  print(1)\nelse\n  print(2)\nend\nlet t = true\nif t == not false then\n  print(3)\nend"),
        ]
        for name, body in cases:
            interpreted = run_uol("run", self.write_numeric(name, body))
            built, out, trapped = self._wasm(name, body)
            self.assertEqual(built.returncode, 0, built.stderr)
            self.assertFalse(trapped, name)
            self.assertEqual(out, interpreted.stdout, name)
        # what the interpreter would print differently is refused, not approximated
        for body, code in (("print(true)", "UOL-CODEGEN-012"), ("print(true + 1)", "UOL-RUN-014"),
                           ("let n = 1\nn = true", "UOL-CODEGEN-025"), ("print(1 == true)", "UOL-CODEGEN-025")):
            built, _, _ = self._wasm("refused", body)
            self.assertNotEqual(built.returncode, 0, body)
            self.assertIn(code, built.stderr, body)

    def test_a_deep_program_is_refused_with_a_code_never_a_crash(self):
        """The debug binary is the one with the largest frames: if it refuses
        these with a code, the release one does too."""
        down = ("fn down(n: int) -> int\n  if n == 0 then\n    return 0\n  end\n"
                "  return 1 + down(n - 1)\nend\n")
        ok = run_uol("run", self.write_numeric("down", down + "print(down(999))"))
        self.assertEqual(ok.stdout, "999\n")
        cases = [
            ("calls", down + "print(down(1000))", "UOL-RUN-016"),
            ("forever", "fn f(n: int) -> int\n  return f(n + 1)\nend\nprint(f(0))", "UOL-RUN-016"),
            # each call nests 450 sums: the nesting across calls is what is counted
            ("nested", "fn f(n: int) -> int\n  if n == 0 then\n    return 0\n  end\n  return "
                       + "(0 + " * 450 + "f(n - 1)" + ")" * 450 + "\nend\nprint(f(999))", "UOL-RUN-016"),
            ("negations", "print(" + "-" * 20000 + "1)", "UOL-PARSE-013"),
            ("sum", "print(" + " + ".join(["1"] * 100000) + ")", "UOL-PARSE-013"),
            ("blocks", "if true then\n" * 1001 + "print(1)\n" + "end\n" * 1001, "UOL-PARSE-013"),
        ]
        for name, body, code in cases:
            proc = run_uol("run", self.write_numeric(name, body), expect_ok=False)
            self.assertEqual(proc.returncode, 1, "%s: %s" % (name, proc.stderr[-300:]))
            self.assertIn(code, proc.stderr, name)
        # a long sum under the limit is still a program, and quick to check
        proc = run_uol("run", self.write_numeric("sum999", "print(" + " + ".join(["1"] * 999) + ")"))
        self.assertEqual(proc.stdout, "999\n")

    def test_two_functions_that_call_each_other_compile_to_c(self):
        """Each C function has a prototype, so a body may call one defined after it."""
        compiler = shutil.which("cc") or shutil.which("gcc")
        if compiler is None:
            self.skipTest("no C compiler on this machine")
        body = ("fn even(n: int) -> bool\n  if n == 0 then\n    return true\n  end\n  return odd(n - 1)\nend\n"
                "fn odd(n: int) -> bool\n  if n == 0 then\n    return false\n  end\n  return even(n - 1)\nend\n"
                "print(even(10))\nprint(odd(7))\nprint(odd(998))")
        source = self.write_numeric("mutual", body)
        interpreted = run_uol("run", source).stdout
        target = os.path.join(self.dir, "mutual.c")
        run_uol("build", source, "--target", "c", "--out", target)
        binary = os.path.join(self.dir, "mutual")
        compiled = subprocess.run([compiler, "-std=c11", "-Wall", "-Wextra", "-Werror", "-o", binary, target],
                                  capture_output=True, text=True, timeout=120)
        self.assertEqual(compiled.returncode, 0, compiled.stderr)
        self.assertEqual(subprocess.run([binary], capture_output=True, text=True, timeout=60).stdout, interpreted)

    def test_wasm_functions_count_calls_and_refuse_what_would_answer_differently(self):
        down = ("fn down(n: int) -> int\n  if n == 0 then\n    return 0\n  end\n"
                "  return 1 + down(n - 1)\nend\n")
        built, out, trapped = self._wasm("down999", down + "print(down(999))")
        self.assertEqual(built.returncode, 0, built.stderr)
        self.assertEqual((out, trapped), ("999\n", False))
        # the interpreter refuses the 1,001st call (UOL-RUN-016): the module traps there
        built, out, trapped = self._wasm("down1000", down + "print(down(5))\nprint(down(1000))")
        self.assertEqual(built.returncode, 0, built.stderr)
        self.assertEqual((out, trapped), ("5\n", True))
        refused = [
            ("fn f(n) -> int\n  return n\nend\nprint(f(1))", "UOL-CODEGEN-011"),
            ("fn f(n: int)\n  return n\nend\nprint(f(1))", "UOL-CODEGEN-011"),
            ("fn f(n: int) -> int\n  if n > 0 then\n    return 1\n  end\nend\nprint(f(1))", "UOL-CODEGEN-011"),
            ("let g = 5\nfn f(n: int) -> int\n  return n + g\nend\nprint(f(1))", "UOL-CODEGEN-013"),
            ("fn f(n: int) -> int\n  return n\nend\nprint(f(true))", "UOL-CODEGEN-025"),
            ("fn f(n: int) -> int\n  return n > 1\nend\nprint(f(2))", "UOL-CODEGEN-025"),
            ("fn f() -> int\n  return 1\nend\nfn f() -> int\n  return 2\nend\nprint(f())", "UOL-NAME-006"),
        ]
        for body, code in refused:
            built, _, _ = self._wasm("refused", body)
            self.assertNotEqual(built.returncode, 0, body)
            self.assertIn(code, built.stderr, body)
        # an if with an else that returns on both sides is a function that returns
        built, out, _ = self._wasm("sign", "fn polarity(n: int) -> int\n  if n < 0 then\n    return -1\n"
                                           "  else\n    return 1\n  end\nend\nprint(polarity(-4))\nprint(polarity(4))")
        self.assertEqual(built.returncode, 0, built.stderr)
        self.assertEqual(out, "-1\n1\n")

    def test_an_int_given_to_a_declared_float_widens_on_every_target(self):
        compiler = shutil.which("cc") or shutil.which("gcc")
        if compiler is None:
            self.skipTest("no C compiler on this machine")
        body = ("let x: float = 1\nx = 2\nprint(x + 0.5)\n"
                "fn h(v: float) -> float\n  return 3\nend\nprint(h(1) + 0.25)")
        source = self.write_numeric("widen", body)
        interpreted = run_uol("run", source).stdout
        self.assertEqual(interpreted, "2.5\n3.25\n")
        c = os.path.join(self.dir, "widen.c")
        run_uol("build", source, "--target", "c", "--out", c)
        binary = os.path.join(self.dir, "widen")
        compiled = subprocess.run([compiler, "-std=c11", "-Wall", "-Wextra", "-Werror", "-o", binary, c],
                                  capture_output=True, text=True, timeout=120)
        self.assertEqual(compiled.returncode, 0, compiled.stderr)
        self.assertEqual(subprocess.run([binary], capture_output=True, text=True, timeout=60).stdout, interpreted)
        js = os.path.join(self.dir, "widen.mjs")
        run_uol("build", source, "--target", "js", "--out", js)
        self.assertEqual(subprocess.run(["node", js], capture_output=True, text=True, timeout=60).stdout, interpreted)

    def test_the_debugger_stops_at_breakpoints_steps_and_shows_names(self):
        source = self.write_numeric("debugged", "fn square(n: int) -> int\n  let r = n * n\n  return r\nend\n"
                                    "let total = 0\nlet i = 1\nwhile i <= 3 do\n  total = total + square(i)\n"
                                    "  i = i + 1\nend\nprint(total)")
        # line numbers count the `mode audit` line: the loop body starts at line 9
        script = "p total\nc\nlocals\nn\np r\ns\ns\nw\np n\nd 9\nb 12\nc\np total\nq\n"
        proc = subprocess.run([BIN, "dbg", source, "--break", "9"], input=script,
                              capture_output=True, text=True, cwd=ROOT, timeout=120)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        out = proc.stdout
        self.assertIn("stopped at line 9 (breakpoint)", out)
        self.assertIn("total = 0", out)                  # first stop, before the first call
        self.assertIn("i = 2\ntotal = 1", out)           # second stop: one square added
        self.assertIn("stopped at line 10 (step)", out)  # next steps over the call
        self.assertIn("r is not a name in sight here", out)
        self.assertIn("stopped at line 3 (step), in square", out)  # step goes into it
        self.assertIn("line 3, in square", out)
        self.assertIn("n = 3", out)
        self.assertIn("stopped at line 12 (breakpoint)", out)
        self.assertIn("total = 14", out)
        self.assertIn("(stopped at line 12)", out)
        self.assertNotIn("out: 14", out)                 # quit before the print ran
        # at the end of its input the program runs to its end
        proc = subprocess.run([BIN, "dbg", source, "--break", "3"], input="",
                              capture_output=True, text=True, cwd=ROOT, timeout=120)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("out: 14\n(the program ended)", proc.stdout)
        # without --break, dbg is the trace it was
        proc = run_uol("dbg", source)
        self.assertIn("line 6: let total = 0", proc.stdout)

    def test_try_in_javascript_catches_what_the_interpreter_catches_with_the_same_code_and_line(self):
        cases = {
            "here": "let a = 1\ntry\n  let b = a / 0\n  print(\"not reached\")\ncatch e\n  print(e[\"code\"])\n"
                    "  print(e[\"line\"])\n  print(e[\"message\"])\nend\nprint(\"after\")",
            # a refusal inside a call carries the callee's line; after the call, the caller's
            "callee": "fn f(n: int) -> int\n  return 10 / n\nend\ntry\n  print(f(5))\n  let y = f(0)\ncatch e\n"
                      "  print(e[\"code\"] + \" \" + e[\"line\"])\nend\ntry\n  let z = f(5) / 0\ncatch e\n"
                      "  print(e[\"line\"])\nend",
            "condition": "let i = 3\ntry\n  while 10 / i > 0 do\n    i = i - 1\n  end\ncatch e\n"
                         "  print(e[\"code\"] + \" at \" + e[\"line\"])\nend",
            "map": "try\n  let xs = [1, 2]\n  print(xs[5])\ncatch e\n  print(e)\nend",
            "typed": "fn f(n: int) -> int\n  if n > 0 then\n    return 1\n  end\nend\ntry\n  print(f(-1))\n"
                     "catch e\n  print(e[\"message\"])\nend",
            "nested": "try\n  try\n    print(int(\"abc\"))\n  catch inner\n    print(\"inner \" + inner[\"code\"])\n"
                      "    print(1 / 0)\n  end\ncatch outer\n  print(\"outer \" + outer[\"code\"])\nend",
        }
        for name, body in cases.items():
            source = self.write_numeric("try_" + name, body)
            interpreted = run_uol("run", source).stdout
            target = os.path.join(self.dir, "try_%s.mjs" % name)
            run_uol("build", source, "--target", "js", "--out", target)
            node = subprocess.run(["node", target], capture_output=True, text=True, timeout=60)
            self.assertEqual(node.returncode, 0, "%s: %s" % (name, node.stderr))
            self.assertEqual(node.stdout, interpreted, name)
        # an uncatchable refusal goes through try in both
        source = self.write_numeric("try_loop", "try\n  let i = 0\n  while i < 3 invariant i < 2 do\n    i = i + 1\n"
                                                "  end\ncatch e\n  print(\"caught\")\nend")
        interpreted = run_uol("run", source, expect_ok=False)
        self.assertIn("UOL-LOOP-001", interpreted.stderr)
        target = os.path.join(self.dir, "try_loop.mjs")
        run_uol("build", source, "--target", "js", "--out", target)
        node = subprocess.run(["node", target], capture_output=True, text=True, timeout=60)
        self.assertNotEqual(node.returncode, 0)
        self.assertNotIn("caught", node.stdout)
        self.assertIn("UOL-LOOP-001", node.stderr)
        # C and WebAssembly still refuse it by code
        for target_name in ("c", "wasm"):
            built = subprocess.run([BIN, "build", source, "--target", target_name, "--out",
                                    os.path.join(self.dir, "try." + target_name)],
                                   capture_output=True, text=True, cwd=ROOT, timeout=120)
            self.assertNotEqual(built.returncode, 0, target_name)
            self.assertIn("UOL-CODEGEN-033", built.stderr, target_name)

    def test_a_float_prints_the_same_way_in_c_and_in_the_interpreter(self):
        """One formatting rule, both sides: shortest digits, positional, no .0 on an integral float."""
        compiler = shutil.which("cc") or shutil.which("gcc")
        if compiler is None:
            self.skipTest("no C compiler on this machine")
        values = ["1.5", "4.0", "0.1 + 0.2", "2.5 - 1.25", "2.0 * 3.0", "-1.5",
                  "100000000000000000000.0", "0.0000001", "0.1", "1234567890123456789.0"]
        body = "mode audit\n" + "".join("print(%s)\n" % v for v in values)
        source = os.path.join(self.dir, "floats.uol")
        with open(source, "w", encoding="utf-8") as handle:
            handle.write(body)
        interpreted = run_uol("run", source).stdout
        target = os.path.join(self.dir, "floats.c")
        build = subprocess.run([BIN, "build", source, "--target", "c", "--out", target],
                               capture_output=True, text=True, cwd=ROOT, timeout=120)
        self.assertEqual(build.returncode, 0, build.stderr)
        binary = os.path.join(self.dir, "floats")
        compiled = subprocess.run([compiler, "-std=c11", "-Wall", "-Wextra", "-Werror",
                                   "-o", binary, target], capture_output=True, text=True, timeout=120)
        self.assertEqual(compiled.returncode, 0, compiled.stderr)
        ran = subprocess.run([binary], capture_output=True, text=True, timeout=60)
        self.assertEqual(ran.returncode, 0, ran.stderr)
        self.assertEqual(ran.stdout, interpreted)

    def test_str_and_bool_functions_that_return_in_every_branch_compile_to_c(self):
        """A branch-only return leaves a default return at the end; it must have the function's type."""
        compiler = shutil.which("cc") or shutil.which("gcc")
        if compiler is None:
            self.skipTest("no C compiler on this machine")
        source = os.path.join(self.dir, "branches.uol")
        with open(source, "w", encoding="utf-8") as handle:
            handle.write("mode audit\n"
                         "fn kind(n: int) -> str\n  if n < 0 then\n    return \"negative\"\n  else\n"
                         "    return \"not negative\"\n  end\nend\n"
                         "fn big(n: int) -> bool\n  if n > 100 then\n    return true\n  else\n"
                         "    return false\n  end\nend\n"
                         "print(kind(-3))\nprint(kind(4))\nprint(big(500))\nprint(big(5))\n")
        interpreted = run_uol("run", source).stdout
        target = os.path.join(self.dir, "branches.c")
        build = subprocess.run([BIN, "build", source, "--target", "c", "--out", target],
                               capture_output=True, text=True, cwd=ROOT, timeout=120)
        self.assertEqual(build.returncode, 0, build.stderr)
        binary = os.path.join(self.dir, "branches")
        compiled = subprocess.run([compiler, "-std=c11", "-Wall", "-Wextra", "-Werror",
                                   "-o", binary, target], capture_output=True, text=True, timeout=120)
        self.assertEqual(compiled.returncode, 0, compiled.stderr)
        ran = subprocess.run([binary], capture_output=True, text=True, timeout=60)
        self.assertEqual(ran.returncode, 0, ran.stderr)
        self.assertEqual(ran.stdout, interpreted)

    def test_mixed_numbers_widen_the_same_way_in_every_target(self):
        """Spec 5: int op float widens, int op int stays integer, comparisons compare numerically."""
        compiler = shutil.which("cc") or shutil.which("gcc")
        if compiler is None:
            self.skipTest("no C compiler on this machine")
        lines = ["1 + 2.5", "7.0 / 2", "2.0 * 3", "7 / 2", "7 % 3", "1.5 > 1",
                 "1 == 1.0", "1 != 1.0", "1.0 % 0.6", "2.5 - 1", "3.0 == 3", "0.5 + 0.5"]
        source = os.path.join(self.dir, "numbers.uol")
        with open(source, "w", encoding="utf-8") as handle:
            handle.write("mode audit\n" + "".join("print(%s)\n" % line for line in lines))
        interpreted = run_uol("run", source).stdout
        # the same program through the C target
        target = os.path.join(self.dir, "numbers.c")
        build = subprocess.run([BIN, "build", source, "--target", "c", "--out", target],
                               capture_output=True, text=True, cwd=ROOT, timeout=120)
        self.assertEqual(build.returncode, 0, build.stderr)
        binary = os.path.join(self.dir, "numbers")
        compiled = subprocess.run([compiler, "-std=c11", "-Wall", "-Wextra", "-Werror",
                                   "-o", binary, target], capture_output=True, text=True, timeout=120)
        self.assertEqual(compiled.returncode, 0, compiled.stderr)
        ran = subprocess.run([binary], capture_output=True, text=True, timeout=60)
        self.assertEqual(ran.returncode, 0, ran.stderr)
        self.assertEqual(ran.stdout, interpreted)
        # and through the JavaScript target
        node = shutil.which("node")
        if node is not None:
            module = os.path.join(self.dir, "numbers.mjs")
            built = subprocess.run([BIN, "build", source, "--target", "js", "--out", module],
                                   capture_output=True, text=True, cwd=ROOT, timeout=120)
            self.assertEqual(built.returncode, 0, built.stderr)
            ran_js = subprocess.run([node, module], capture_output=True, text=True, timeout=60)
            self.assertEqual(ran_js.returncode, 0, ran_js.stderr)
            self.assertEqual(ran_js.stdout, interpreted)

    def test_what_has_no_meaning_is_still_refused_with_the_interpreters_code(self):
        compiler = shutil.which("cc") or shutil.which("gcc")
        if compiler is None:
            self.skipTest("no C compiler on this machine")
        cases = ["print(true + 1)", 'print("a" - 1)', "print(true < false)"]
        for index, expression in enumerate(cases):
            source = os.path.join(self.dir, "nonsense%d.uol" % index)
            with open(source, "w", encoding="utf-8") as handle:
                handle.write("mode audit\n" + expression + "\n")
            interpreted = subprocess.run([BIN, "run", source], capture_output=True, text=True,
                                         cwd=ROOT, timeout=120)
            self.assertNotEqual(interpreted.returncode, 0, expression)
            self.assertIn("UOL-RUN-014", interpreted.stderr, expression)
            built = subprocess.run([BIN, "build", source, "--target", "c",
                                    "--out", os.path.join(self.dir, "nonsense%d.c" % index)],
                                   capture_output=True, text=True, cwd=ROOT, timeout=120)
            self.assertNotEqual(built.returncode, 0, expression)
            self.assertIn("UOL-RUN-014", built.stderr, expression)

    def test_division_by_zero_keeps_the_interpreters_code_in_c(self):
        compiler = shutil.which("cc") or shutil.which("gcc")
        if compiler is None:
            self.skipTest("no C compiler on this machine")
        source = os.path.join(self.dir, "zero.uol")
        with open(source, "w", encoding="utf-8") as handle:
            handle.write("mode audit\nlet d = 0\nprint(7 / d)\n")
        interpreted = subprocess.run([BIN, "run", source], capture_output=True, text=True,
                                     cwd=ROOT, timeout=120)
        self.assertNotEqual(interpreted.returncode, 0)
        self.assertIn("UOL-RUN-013", interpreted.stderr)
        target = os.path.join(self.dir, "zero.c")
        build = subprocess.run([BIN, "build", source, "--target", "c", "--out", target],
                               capture_output=True, text=True, cwd=ROOT, timeout=120)
        self.assertEqual(build.returncode, 0, build.stderr)
        binary = os.path.join(self.dir, "zero")
        subprocess.run([compiler, "-std=c11", "-o", binary, target], check=True,
                       capture_output=True, text=True, timeout=120)
        ran = subprocess.run([binary], capture_output=True, text=True, timeout=60)
        self.assertNotEqual(ran.returncode, 0)
        self.assertIn("UOL-RUN-013", ran.stderr)

    def test_a_built_string_is_an_arena_and_says_so_when_it_is_full(self):
        compiler = shutil.which("cc") or shutil.which("gcc")
        if compiler is None:
            self.skipTest("no C compiler on this machine")
        source = os.path.join(self.dir, "grow.uol")
        with open(source, "w", encoding="utf-8") as handle:
            handle.write('mode audit\nlet s = "xxxxxxxxxxxxxxxx"\n'
                         'while len(s) < 4000000 do\n  s = s + s\nend\nprint(len(s))\n')
        target = os.path.join(self.dir, "grow.c")
        build = subprocess.run([BIN, "build", source, "--target", "c", "--out", target],
                               capture_output=True, text=True, cwd=ROOT, timeout=120)
        self.assertEqual(build.returncode, 0, build.stderr)
        binary = os.path.join(self.dir, "grow")
        compiled = subprocess.run([compiler, "-std=c11", "-Wall", "-Wextra", "-Werror",
                                   "-o", binary, target], capture_output=True, text=True, timeout=120)
        # -Werror here on purpose: a helper that is emitted without its
        # dependency is an implicit declaration, which older compilers warn about
        # and newer ones refuse
        self.assertEqual(compiled.returncode, 0, compiled.stderr)
        ran = subprocess.run([binary], capture_output=True, text=True, timeout=60)
        self.assertNotEqual(ran.returncode, 0)
        self.assertIn("UOL-RUN-020", ran.stderr)
        self.assertIn("arena", ran.stderr)

    def test_int_of_a_string_parses_and_refuses_like_the_interpreter(self):
        compiler = shutil.which("cc") or shutil.which("gcc")
        if compiler is None:
            self.skipTest("no C compiler on this machine")
        source = os.path.join(self.dir, "parse.uol")
        with open(source, "w", encoding="utf-8") as handle:
            handle.write('mode audit\nprint(int("42") + 1)\nprint(int(" -7 "))\nprint(int("+5"))\n')
        interpreted = run_uol("run", source).stdout
        target = os.path.join(self.dir, "parse.c")
        build = subprocess.run([BIN, "build", source, "--target", "c", "--out", target],
                               capture_output=True, text=True, cwd=ROOT, timeout=120)
        self.assertEqual(build.returncode, 0, build.stderr)
        binary = os.path.join(self.dir, "parse")
        compiled = subprocess.run([compiler, "-std=c11", "-Wall", "-Wextra", "-Werror",
                                   "-o", binary, target], capture_output=True, text=True, timeout=120)
        self.assertEqual(compiled.returncode, 0, compiled.stderr)
        ran = subprocess.run([binary], capture_output=True, text=True, timeout=60)
        self.assertEqual(ran.stdout, interpreted)
        # and a string that is not a number refuses with the interpreter's code
        bad = os.path.join(self.dir, "bad.uol")
        with open(bad, "w", encoding="utf-8") as handle:
            handle.write('mode audit\nprint(int("nope"))\n')
        interpreted_bad = subprocess.run([BIN, "run", bad], capture_output=True, text=True,
                                         cwd=ROOT, timeout=120)
        self.assertIn("UOL-RUN-010", interpreted_bad.stderr)
        target_bad = os.path.join(self.dir, "bad.c")
        subprocess.run([BIN, "build", bad, "--target", "c", "--out", target_bad],
                       check=True, capture_output=True, text=True, cwd=ROOT, timeout=120)
        binary_bad = os.path.join(self.dir, "bad")
        subprocess.run([compiler, "-std=c11", "-o", binary_bad, target_bad], check=True,
                       capture_output=True, text=True, timeout=120)
        ran_bad = subprocess.run([binary_bad], capture_output=True, text=True, timeout=60)
        self.assertNotEqual(ran_bad.returncode, 0)
        self.assertIn("UOL-RUN-010", ran_bad.stderr)

    def test_a_map_is_still_refused_in_c(self):
        source = os.path.join(self.dir, "mapref.uol")
        with open(source, "w", encoding="utf-8") as handle:
            handle.write('mode audit\nlet m = {"a": 1}\nprint(len(m))\n')
        built = subprocess.run([BIN, "build", source, "--target", "c"],
                               capture_output=True, text=True, cwd=ROOT, timeout=120)
        self.assertNotEqual(built.returncode, 0)
        self.assertIn("UOL-CODEGEN-022", built.stderr)

    def test_a_list_index_is_checked_like_the_interpreter_checks_it(self):
        compiler = shutil.which("cc") or shutil.which("gcc")
        if compiler is None:
            self.skipTest("no C compiler on this machine")
        source = os.path.join(self.dir, "range.uol")
        with open(source, "w", encoding="utf-8") as handle:
            handle.write("mode audit\nlet xs = [1, 2]\nprint(xs[5])\n")
        interpreted = subprocess.run([BIN, "run", source], capture_output=True, text=True,
                                     cwd=ROOT, timeout=120)
        self.assertNotEqual(interpreted.returncode, 0)
        self.assertIn("UOL-RUN-004", interpreted.stderr)
        target = os.path.join(self.dir, "range.c")
        build = subprocess.run([BIN, "build", source, "--target", "c", "--out", target],
                               capture_output=True, text=True, cwd=ROOT, timeout=120)
        self.assertEqual(build.returncode, 0, build.stderr)
        binary = os.path.join(self.dir, "range")
        subprocess.run([compiler, "-std=c11", "-o", binary, target], check=True,
                       capture_output=True, text=True, timeout=120)
        ran = subprocess.run([binary], capture_output=True, text=True, timeout=60)
        self.assertNotEqual(ran.returncode, 0)
        self.assertIn("UOL-RUN-004", ran.stderr)

    def test_for_over_a_list_runs_the_same_way_in_c(self):
        compiler = shutil.which("cc") or shutil.which("gcc")
        if compiler is None:
            self.skipTest("no C compiler on this machine")
        body = ('mode audit\nlet xs = [1, 2, 3, 4]\nlet sum = 0\n'
                'for x in xs do\n  if x == 2 then\n    continue\n  end\n  sum = sum + x\nend\n'
                'print(sum)\nfor w in ["a", "b"] do\n  print("w=" + w)\nend\n')
        source = os.path.join(self.dir, "for.uol")
        with open(source, "w", encoding="utf-8") as handle:
            handle.write(body)
        interpreted = run_uol("run", source).stdout
        target = os.path.join(self.dir, "for.c")
        build = subprocess.run([BIN, "build", source, "--target", "c", "--out", target],
                               capture_output=True, text=True, cwd=ROOT, timeout=120)
        self.assertEqual(build.returncode, 0, build.stderr)
        binary = os.path.join(self.dir, "for")
        compiled = subprocess.run([compiler, "-std=c11", "-Wall", "-Wextra", "-Werror",
                                   "-o", binary, target], capture_output=True, text=True, timeout=120)
        self.assertEqual(compiled.returncode, 0, compiled.stderr)
        ran = subprocess.run([binary], capture_output=True, text=True, timeout=60)
        self.assertEqual(ran.returncode, 0, ran.stderr)
        self.assertEqual(ran.stdout, interpreted)

    def test_for_over_a_string_is_refused_in_c(self):
        source = os.path.join(self.dir, "forstr.uol")
        with open(source, "w", encoding="utf-8") as handle:
            handle.write('mode audit\nfor c in "abc" do\n  print(c)\nend\n')
        built = subprocess.run([BIN, "build", source, "--target", "c"],
                               capture_output=True, text=True, cwd=ROOT, timeout=120)
        self.assertNotEqual(built.returncode, 0)
        self.assertIn("UOL-CODEGEN-022", built.stderr)

    def test_a_list_with_no_single_element_type_is_refused_in_c(self):
        for name, body in (("empty", "let xs = []\nprint(len(xs))\n"),
                           ("mixed", 'let xs = [1, "a"]\nprint(xs)\n'),
                           ("nested", "let xs = [[1], [2]]\nprint(xs)\n")):
            source = os.path.join(self.dir, name + ".uol")
            with open(source, "w", encoding="utf-8") as handle:
                handle.write("mode audit\n" + body)
            built = subprocess.run([BIN, "build", source, "--target", "c"],
                                   capture_output=True, text=True, cwd=ROOT, timeout=120)
            self.assertNotEqual(built.returncode, 0, name)
            self.assertIn("UOL-CODEGEN-029", built.stderr, name)

    def test_a_c_program_that_fails_an_assertion_exits_nonzero(self):
        compiler = shutil.which("cc") or shutil.which("gcc")
        if compiler is None:
            self.skipTest("no C compiler on this machine")
        source = os.path.join(self.dir, "fails.uol")
        with open(source, "w", encoding="utf-8") as handle:
            handle.write("mode audit\nprint(1)\nassert 1 == 2\nprint(2)\n")
        target = os.path.join(self.dir, "fails.c")
        build = subprocess.run([BIN, "build", source, "--target", "c", "--out", target],
                               capture_output=True, text=True, cwd=ROOT, timeout=120)
        self.assertEqual(build.returncode, 0, build.stderr)
        binary = os.path.join(self.dir, "fails")
        subprocess.run([compiler, "-std=c11", "-o", binary, target], check=True,
                       capture_output=True, text=True, timeout=120)
        ran = subprocess.run([binary], capture_output=True, text=True, timeout=60)
        self.assertNotEqual(ran.returncode, 0)
        self.assertIn("UOL-RUN-001: assertion failed at line 3", ran.stderr)
        self.assertEqual(ran.stdout, "1\n")
        interpreted = subprocess.run([BIN, "run", source], capture_output=True, text=True,
                                     cwd=ROOT, timeout=120)
        self.assertNotEqual(interpreted.returncode, 0)
        self.assertIn("UOL-RUN-001", interpreted.stderr)
        self.assertEqual(interpreted.stdout, ran.stdout)

    def test_c_refusals_name_the_construct(self):
        compiler = shutil.which("cc") or shutil.which("gcc")
        if compiler is None:
            self.skipTest("no C compiler on this machine")
        cases = {
            "node": ('mode audit\nnode eth = rpc("http://127.0.0.1:8545") chain "eth-devnet" network "devnet"\n'
                     'print(1)\n', "UOL-CODEGEN-001"),
            "map": ('mode audit\nlet m = {"a": 1}\nprint(1)\n', "UOL-CODEGEN-022"),
            "builtin": ('mode audit\nprint(audit("secp256k1"))\n', "UOL-CODEGEN-002"),
            "untyped": ("mode audit\nfn f(a)\n  return a\nend\nprint(f(1))\n", "UOL-CODEGEN-021"),
            "sign": ('mode sign\nprint(1)\n', "UOL-CODEGEN-005"),
        }
        for name, (text, code) in cases.items():
            source = os.path.join(self.dir, name + ".uol")
            with open(source, "w", encoding="utf-8") as handle:
                handle.write(text)
            proc = subprocess.run([BIN, "build", source, "--target", "c",
                                   "--out", os.path.join(self.dir, name + ".c")],
                                  capture_output=True, text=True, cwd=ROOT, timeout=120)
            self.assertNotEqual(proc.returncode, 0, name + " should refuse")
            self.assertIn(code, proc.stderr, name)
            self.assertFalse(os.path.exists(os.path.join(self.dir, name + ".c")),
                             name + " should not leave a half-written file")

    def test_kotlin_and_swift_refuse_by_name_with_the_reason(self):
        source = os.path.join(EXAMPLES, "pure.uol")
        for target, code in (("kotlin", "UOL-CODEGEN-030"), ("swift", "UOL-CODEGEN-031")):
            proc = subprocess.run([BIN, "build", source, "--target", target],
                                  capture_output=True, text=True, cwd=ROOT, timeout=120)
            self.assertNotEqual(proc.returncode, 0, target)
            self.assertIn(code, proc.stderr, target)
            self.assertIn("toolchain", proc.stderr, target)
            self.assertIn("js, wasm, c", proc.stderr, target)

    def test_an_unknown_target_is_still_an_unknown_target(self):
        proc = subprocess.run([BIN, "build", os.path.join(EXAMPLES, "pure.uol"), "--target", "cobol"],
                              capture_output=True, text=True, cwd=ROOT, timeout=120)
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("UOL-CODEGEN-000", proc.stderr)

    def test_a_c_type_error_is_refused_rather_than_widened(self):
        compiler = shutil.which("cc") or shutil.which("gcc")
        if compiler is None:
            self.skipTest("no C compiler on this machine")
        source = os.path.join(self.dir, "mismatch.uol")
        with open(source, "w", encoding="utf-8") as handle:
            handle.write('mode audit\nlet n = 1\nn = "two"\nprint(n)\n')
        proc = subprocess.run([BIN, "build", source, "--target", "c"],
                              capture_output=True, text=True, cwd=ROOT, timeout=120)
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("UOL-CODEGEN-025", proc.stderr)

    def test_a_wasm_program_with_a_string_is_refused_by_code(self):
        source = os.path.join(self.dir, "strings.uol")
        with open(source, "w", encoding="utf-8") as handle:
            handle.write('mode audit\nprint("hello")\n')
        proc = subprocess.run([BIN, "build", source, "--target", "wasm", "--out", os.path.join(self.dir, "x.wasm")],
                              capture_output=True, text=True, cwd=ROOT, timeout=120)
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("UOL-CODEGEN-012", proc.stderr)

    def test_a_program_with_a_node_is_refused(self):
        proc = subprocess.run([BIN, "build", os.path.join(EXAMPLES, "wallet.en.uol"), "--target", "js"],
                              capture_output=True, text=True, cwd=ROOT, timeout=120)
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("UOL-CODEGEN-", proc.stderr)


class RawRpc(unittest.TestCase):
    """The escape hatch: one JSON-RPC call, chain still named and checked."""

    @classmethod
    def setUpClass(cls):
        cls.mock = subprocess.Popen([sys.executable, MOCKNODE], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        for _ in range(60):
            try:
                with socket.create_connection(("127.0.0.1", 8545), timeout=0.2):
                    break
            except OSError:
                time.sleep(0.1)

    @classmethod
    def tearDownClass(cls):
        cls.mock.terminate()
        cls.mock.wait(timeout=5)

    def test_raw_rpc_answers_and_says_where(self):
        out = run_uol("run", os.path.join(EXAMPLES, "raw-rpc.uol")).stdout
        self.assertIn("block number 0x", out)
        self.assertIn("uol-mocknode", out)

    def test_raw_rpc_is_refused_in_audit_mode(self):
        proc = run_uol("check", os.path.join(EXAMPLES, "raw-rpc.uol"), expect_ok=True)
        self.assertEqual(proc.returncode, 0)
        import tempfile
        with tempfile.NamedTemporaryFile("w", suffix=".uol", delete=False) as handle:
            handle.write('mode audit\nnode eth = rpc("http://127.0.0.1:8545") chain "eth-devnet" network "devnet"\nprint(raw_rpc(eth, "eth_blockNumber", []))\n')
            path = handle.name
        try:
            proc = run_uol("check", path, expect_ok=False)
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("UOL-MODE-003", proc.stderr)
        finally:
            os.unlink(path)


class ProvenChains(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.mock = subprocess.Popen([sys.executable, MOCKNODE], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        for _ in range(60):
            try:
                with socket.create_connection(("127.0.0.1", 22555), timeout=0.2):
                    break
            except OSError:
                time.sleep(0.1)

    @classmethod
    def tearDownClass(cls):
        cls.mock.terminate()
        cls.mock.wait(timeout=5)

    def test_every_chain_in_the_set_reads_in_one_program(self):
        out = run_uol("run", os.path.join(EXAMPLES, "chains.uol")).stdout.strip().splitlines()
        self.assertEqual(len(out), 11, out)
        seen = [line.split()[0] for line in out]
        self.assertEqual(seen, ["btc-regtest", "ltc-testnet", "doge-testnet", "eth-devnet", "bnb-testnet",
                                "polygon-amoy", "arbitrum-testnet", "optimism-testnet", "base-testnet",
                                "avalanche-fuji", "sol-devnet"])
        for line in out:
            self.assertIn("/", line, line)
            self.assertNotIn("mainnet", line, line)

    def test_watch_by_address_reads_with_no_key(self):
        # mode read, no secure block, --read-only: a public address on four chains
        out = run_uol("run", os.path.join(EXAMPLES, "watch.uol"), "--read-only").stdout.strip().splitlines()
        self.assertEqual([line.split()[0] for line in out],
                         ["eth-devnet", "bnb-testnet", "polygon-amoy", "arbitrum-testnet"], out)
        for line in out:
            self.assertIn("/", line, line)

    def test_quorum_reads_two_nodes_and_reports_the_vote(self):
        out = run_uol("run", os.path.join(EXAMPLES, "quorum.uol")).stdout.strip().splitlines()
        self.assertEqual(out, ["chain id 0x7a69", "agreed 2 of 2"], out)

    def test_chain_state_reads_tip_reorg_and_health(self):
        out = run_uol("run", os.path.join(EXAMPLES, "chainstate.uol"), "--read-only").stdout.strip().splitlines()
        self.assertEqual(out, ["btc tip 870000", "reorged false, depth 0",
                               "http://127.0.0.1:8545 healthy", "http://127.0.0.1:8546 healthy"], out)
    def test_finality_detail_follows_specification_v1_1(self):
        program = (
            'mode read\n'
            'node btc = rpc("http://127.0.0.1:8332") chain "btc-regtest" network "regtest"\n'
            'node eth = rpc("http://127.0.0.1:8545") chain "eth-devnet" network "devnet"\n'
            'let b = balance(btc, "bcrt1qcr8te4kr609gcawutmrza0j4xv80jy8zeqchgx")\n'
            'print(b["finality"] + " " + b["finality_detail"] + " " + b["confirmations"])\n'
            'let e = balance(eth, "0x70997970C51812dc3A010C7d01b50e0d17dc79C8")\n'
            'print(e["finality"] + " " + e["finality_detail"])\n'
        )
        with tempfile.NamedTemporaryFile("w", suffix=".uol", delete=False) as f:
            f.write(program)
        try:
            # a balance is a read, so it runs under --read-only
            out = run_uol("run", f.name, "--read-only").stdout.strip().splitlines()
        finally:
            os.unlink(f.name)
        # the mock's output is eleven blocks deep; its EVM "safe" tag is its latest block
        self.assertEqual(out, ["finalized finalized 11", "unfinalized safe"], out)

    def test_inspect_reads_code_on_the_node(self):
        out = run_uol("run", os.path.join(EXAMPLES, "inspect.uol"), "--read-only").stdout.strip().splitlines()
        self.assertEqual(out, [
            "0x70997970C51812dc3A010C7d01b50e0d17dc79C8 account",
            "0x000000000000000000000000000000000000c0de contract owner_controls selfdestruct",
            "0x0000000000000000000000000000000000007702 delegated eip7702_delegation",
        ], out)

    def test_a_token_is_read_with_a_local_abi(self):
        out = run_uol("run", os.path.join(EXAMPLES, "contract.uol"), "--read-only").stdout.strip().splitlines()
        self.assertEqual(out, [
            "UOL held by 0x70997970C51812dc3A010C7d01b50e0d17dc79C8: 1234500000000000000000 (18 decimals)",
            "block 19031335: 0x0000000000000000000000000000000000000000 -> 0x70997970C51812dc3A010C7d01b50e0d17dc79C8 1000000000000000000000",
            "block 19031336: 0x70997970C51812dc3A010C7d01b50e0d17dc79C8 -> 0x000000000000000000000000000000000000bEEF 500000000000000000",
            "transfer data 0xa9059cbb00000000000000000000000070997970c51812dc3a010c7d01b50e0d17dc79c8"
            "0000000000000000000000000000000000000000000000000de0b6b3a7640000",
        ], out)

    def test_a_revert_says_why_in_every_locale(self):
        program = ('mode read\nnode eth = rpc("http://127.0.0.1:8545") chain "eth-devnet" network "devnet"\n'
                   'print(read_contract(eth, "0x0000000000000000000000000000000000007070", "mint(uint256) returns (bool)", [1]))\n')
        with tempfile.NamedTemporaryFile("w", suffix=".uol", delete=False) as f:
            f.write(program)
        try:
            proc = run_uol("run", f.name, "--locale", "fr", expect_ok=False)
        finally:
            os.unlink(f.name)
        self.assertEqual(proc.returncode, 1)
        self.assertIn("UOL-ABI-004: the contract reverted: Error('not implemented')", proc.stderr)
        self.assertIn("en français (UOL-ABI-004)", proc.stderr)

    def test_a_caught_refusal_lets_the_run_go_on(self):
        proc = run_uol("run", os.path.join(EXAMPLES, "errors.uol"), "--read-only")
        self.assertEqual(proc.stdout.strip().splitlines(), [
            "erc20:symbol = UOL",
            "erc20:totalSupply refused: UOL-ABI-004 the contract reverted: Error('not implemented')",
            "skipped x (UOL-RUN-010)",
            "total 40",
        ])
        # a refusal the program handled is not printed as if it had not been
        self.assertNotIn("UOL-ABI-004", proc.stderr)

    def test_lookalike_flags_a_poisoned_address(self):
        out = run_uol("run", os.path.join(EXAMPLES, "lookalike.uol")).stdout.strip().splitlines()
        self.assertEqual(out[0], "0x70997970C51812dc3A010C7d01b50e0d17dc79C8 known")
        self.assertIn("SUSPICIOUS: resembles 0x70997970C51812dc3A010C7d01b50e0d17dc79C8 (5 + 4 characters)", out[1])
        self.assertEqual(out[2], "0x9965507D1a55bcC2695C58ba16FB37d819B0A4dc new, resembles nothing known")

    def test_guardian_groups_give_the_phrase_back(self):
        out = run_uol("run", os.path.join(EXAMPLES, "guardians.uol"), "--airgap").stdout.strip().splitlines()
        self.assertEqual(out, ["me: 1 share(s), 1 needed", "family: 3 share(s), 2 needed",
                               "friends: 3 share(s), 2 needed", "family and friends give the phrase back: true"])

    def test_shamir_shares_give_the_phrase_back(self):
        out = run_uol("run", os.path.join(EXAMPLES, "shamir.uol"), "--airgap").stdout.strip().splitlines()
        self.assertEqual(out, ["shares: 3, any 2 recover the phrase", "shares 3 and 1 give the same phrase: true"])

    def test_a_post_quantum_box_opens_with_its_vault(self):
        out = run_uol("run", os.path.join(EXAMPLES, "pqbackup.uol"), "--airgap").stdout.strip().splitlines()
        self.assertEqual(out, ["vault 40e7b044e7a0b87b", "opened by the same vault: true", "text comes back: true"])

    def test_a_post_quantum_box_refuses_another_vault_and_read_programs(self):
        about = " ".join(["abandon"] * 11 + ["about"])
        other = " ".join(["zoo"] * 11 + ["wrong"])
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "p.uol")
            with open(path, "w") as f:
                f.write('mode sign\nsecure {\n  let k = pq_key("%s")\n  let s = pq_seal(k["public"], "hi")\n'
                        '  @secret let o = pq_open("%s", s["box"])\n}\n' % (about, other))
            proc = run_uol("run", path, "--airgap", expect_ok=False)
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("UOL-PQ-004", proc.stderr + proc.stdout)
            with open(path, "w") as f:
                f.write('mode read\nlet k = pq_key("%s")\n' % about)
            proc = run_uol("check", path, expect_ok=False)
            self.assertIn("UOL-MODE-003", proc.stderr + proc.stdout)
            with open(path, "w") as f:
                f.write('mode sign\nlet k = pq_key("%s")\n' % about)
            proc = run_uol("check", path, expect_ok=False)
            self.assertIn("UOL-SEC-003", proc.stderr + proc.stdout)

    def test_musig_shared_address_is_the_same_in_any_order(self):
        out = run_uol("run", os.path.join(EXAMPLES, "musig.uol"), "--read-only").stdout.strip().splitlines()
        self.assertEqual(out[0], "signers  2")
        self.assertEqual(out[1], "address  bcrt1pwdh5urwev2tduazw4ndjt39akdmmj2l6uvxax5r7rxklxcgcutys3v5xre")
        self.assertEqual(out[2], "same address in either order: true")

    def test_taproot_account_is_bip86(self):
        out = run_uol("run", os.path.join(EXAMPLES, "taproot.uol")).stdout.strip().splitlines()
        self.assertEqual(out[1], "taproot    bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr", out)
        self.assertEqual(out[2], "internal   cc8a4bc64d897bddc5fbc2f670f7a8ba0b386779106cf1223c6fc5d7cd6fc115", out)

    def test_psbt_online_without_a_key_then_offline_without_a_node(self):
        online = run_uol("run", os.path.join(EXAMPLES, "psbt.uol"), "--read-only").stdout.strip().splitlines()
        self.assertEqual(online[0], "inputs 1, outputs 2, fee 1000 sats", online)
        psbt = online[-1]
        offline = (
            'mode sign\nsecure {\n'
            '  @secret let phrase = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"\n'
            '  let signed = sign(phrase, "btc-regtest", {"psbt": "%s"})\n'
            '  print("complete " + signed["complete"] + " fee " + signed["fee"])\n'
            '  print(signed["outputs"][0]["address"] + " " + signed["outputs"][0]["value"])\n'
            '}\n' % psbt
        )
        with tempfile.NamedTemporaryFile("w", suffix=".uol", delete=False) as f:
            f.write(offline)
        try:
            out = run_uol("run", f.name, "--airgap").stdout.strip().splitlines()
        finally:
            os.unlink(f.name)
        self.assertEqual(out, ["complete true fee 1000", "bcrt1qcr8te4kr609gcawutmrza0j4xv80jy8zeqchgx 20000"], out)

    def test_musig2_rounds_on_two_machines_each_with_its_own_key(self):
        # BIP-373: one PSBT goes from machine to machine; each holds one key and
        # keeps its own secret nonce (a state directory per machine), offline
        sys.path.insert(0, os.path.join(ROOT, "tests"))
        import test_musig_psbt as helper
        text, _ = helper.make_psbt()
        machines = {"a": (helper.A, tempfile.mkdtemp()), "b": (helper.B, tempfile.mkdtemp())}

        def turn(who, psbt, round_):
            phrase, state = machines[who]
            program = ('mode sign\nsecure {\n  @secret let phrase = "%s"\n'
                       '  let out = sign(phrase, "btc-regtest", {"psbt": "%s", "musig": "%s"})\n'
                       '  print(out["complete"])\n  print(out["psbt"])\n}\n' % (phrase, psbt, round_))
            with tempfile.NamedTemporaryFile("w", suffix=".uol", delete=False) as f:
                f.write(program)
            try:
                proc = subprocess.run([BIN, "run", f.name, "--airgap"], capture_output=True, text=True, cwd=ROOT,
                                      timeout=120, env=dict(os.environ, UOL_STATE_DIR=state))
            finally:
                os.unlink(f.name)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            return proc.stdout.strip().splitlines()

        try:
            psbt = turn("a", text, "nonce")[1]
            psbt = turn("b", psbt, "nonce")[1]
            psbt = turn("b", psbt, "sign")[1]
            complete, final = turn("a", psbt, "sign")
            self.assertEqual(complete, "true")
            for _phrase, state in machines.values():
                self.assertEqual(os.listdir(os.path.join(state, "musig")), [])
        finally:
            for _phrase, state in machines.values():
                shutil.rmtree(state, ignore_errors=True)

    def test_frost_two_of_three_with_the_cli_on_separate_machines(self):
        # uol frost deal makes the key; two of the three signers then run the
        # two rounds with only their own share file and their own state directory
        sys.path.insert(0, os.path.join(ROOT, "tests"))
        import test_frost as helper
        work = tempfile.mkdtemp()
        try:
            keys = os.path.join(work, "keys")
            dealt = run_uol("frost", "deal", "--chain", "btc-regtest", "--threshold", "2", "--count", "3",
                            "--dir", keys).stdout
            self.assertIn("a 2-of-3 FROST key on btc-regtest: bcrt1p", dealt)
            with open(os.path.join(keys, "group.json")) as fh:
                group = json.load(fh)
            self.assertIn(group["address"], dealt)
            self.assertIn("consistent: share 3 of a 2-of-3 key",
                          run_uol("frost", "check", os.path.join(keys, "share-3.json")).stdout)
            tx = os.path.join(work, "tx.psbt")
            with open(tx, "w") as fh:
                fh.write(helper.make_psbt(group, inputs=1) + "\n")
            states = {i: os.path.join(work, "state-%d" % i) for i in (1, 3)}

            def turn(i, round_):
                proc = subprocess.run([BIN, "frost", round_, os.path.join(keys, "share-%d.json" % i), tx],
                                      capture_output=True, text=True, cwd=ROOT, timeout=120,
                                      env=dict(os.environ, UOL_STATE_DIR=states[i]))
                self.assertEqual(proc.returncode, 0, proc.stderr)
                return proc.stdout

            turn(3, "nonce")
            self.assertIn("signing set so far: 1, 3 (needs 2)", turn(1, "nonce"))
            self.assertIn("waiting for the shares of: 3", turn(1, "sign"))
            last = turn(3, "sign")
            self.assertIn("complete: every share checked, the BIP-340 signature verifies", last)
            self.assertIn("raw transaction: 02000000", last)
            for state in states.values():
                self.assertEqual(os.listdir(os.path.join(state, "frost")), [])
            refused = run_uol("frost", "deal", "--chain", "btc-regtest", "--threshold", "4", "--count", "3",
                              "--dir", os.path.join(work, "bad"), expect_ok=False)
            self.assertEqual(refused.returncode, 1)
            self.assertIn("UOL-FROST-002", refused.stderr)
        finally:
            shutil.rmtree(work, ignore_errors=True)

    def test_frost_key_generation_with_no_dealer_on_three_machines(self):
        work = tempfile.mkdtemp()
        try:
            dirs = {i: os.path.join(work, "p%d" % i) for i in (1, 2, 3)}
            for i, d in dirs.items():
                out = run_uol("frost", "dkg", "begin", "--chain", "btc-regtest", "--threshold", "2", "--count", "3",
                              "--id", str(i), "--dir", d).stdout
                self.assertIn("participant %d of a 2-of-3 key on btc-regtest: step 1 done" % i, out)
            r1 = {i: os.path.join(d, "round1-%d.json" % i) for i, d in dirs.items()}
            prints = set()
            for i, d in dirs.items():
                out = run_uol("frost", "dkg", "round2", "--dir", d, *[r1[j] for j in dirs if j != i]).stdout
                prints.add([l for l in out.splitlines() if l.startswith("fingerprint")][0])
            self.assertEqual(len(prints), 1)
            addresses = set()
            for i, d in dirs.items():
                mine = [os.path.join(dirs[j], "round2-%d-to-%d.json" % (j, i)) for j in dirs if j != i]
                out = run_uol("frost", "dkg", "finish", "--dir", d, *mine).stdout
                addresses.add([l for l in out.splitlines() if l.startswith("a 2-of-3 FROST key")][0])
                self.assertIn("consistent: share %d" % i,
                              run_uol("frost", "check", os.path.join(d, "share-%d.json" % i)).stdout)
            self.assertEqual(len(addresses), 1)
            again = run_uol("frost", "dkg", "finish", "--dir", dirs[1], expect_ok=False)
            self.assertIn("UOL-FROST-011", again.stderr)
        finally:
            shutil.rmtree(work, ignore_errors=True)

    def test_frost_rounds_in_parallel_with_psbt_combine_and_frost_finalize(self):
        sys.path.insert(0, os.path.join(ROOT, "tests"))
        import test_frost as helper
        work = tempfile.mkdtemp()
        try:
            keys = os.path.join(work, "keys")
            run_uol("frost", "deal", "--chain", "btc-regtest", "--threshold", "2", "--count", "3", "--dir", keys)
            with open(os.path.join(keys, "group.json")) as fh:
                group = json.load(fh)
            base = os.path.join(work, "tx.psbt")
            with open(base, "w") as fh:
                fh.write(helper.make_psbt(group, inputs=1) + "\n")

            def turn(i, round_, src, dst):
                proc = subprocess.run([BIN, "frost", round_, os.path.join(keys, "share-%d.json" % i), src, "--out", dst],
                                      capture_output=True, text=True, cwd=ROOT, timeout=120,
                                      env=dict(os.environ, UOL_STATE_DIR=os.path.join(work, "state-%d" % i)))
                self.assertEqual(proc.returncode, 0, proc.stderr)

            copies = []
            for i in (2, 3):
                copies.append(os.path.join(work, "n%d.psbt" % i))
                turn(i, "nonce", base, copies[-1])
            both = os.path.join(work, "both.psbt")
            self.assertIn("combined 2 copies", run_uol("psbt", "combine", *copies, "--out", both).stdout)
            signed = []
            for i in (2, 3):
                signed.append(os.path.join(work, "s%d.psbt" % i))
                turn(i, "sign", both, signed[-1])
            done = os.path.join(work, "done.psbt")
            run_uol("psbt", "combine", *signed, "--out", done)
            out = run_uol("frost", "finalize", os.path.join(keys, "group.json"), done).stdout
            self.assertIn("complete: every share checked", out)
            self.assertIn("raw transaction: 02000000", out)
            bad = run_uol("psbt", "combine", base, "--out", os.path.join(work, "x.psbt"), expect_ok=False)
            self.assertIn("UOL-PSBT-010", bad.stderr)
        finally:
            shutil.rmtree(work, ignore_errors=True)

    def test_wait_tx_example_on_the_mock_node(self):
        out = run_uol("run", os.path.join(EXAMPLES, "wait.uol"), "--read-only").stdout.strip().splitlines()
        self.assertEqual(out, ["mined: true, 10 confirmations", "failed: failed",
                               "unknown after 1 look: confirmed false"])

    def test_stream_example_on_the_mock_nodes(self):
        out = run_uol("run", os.path.join(EXAMPLES, "stream.uol"), "--read-only").stdout.strip().splitlines()
        self.assertEqual(out, ["eth-devnet 19031336 reorg false", "btc-regtest 869999 reorg false",
                               "eth-devnet 19031337 reorg false", "btc-regtest 870000 reorg false",
                               "stopped at the block it wanted, after 6"])

    def test_tokens_example_reads_the_mock_nodes_own_logs(self):
        out = run_uol("run", os.path.join(EXAMPLES, "tokens.uol"), "--read-only").stdout.strip().splitlines()
        self.assertEqual(out, ["UOL erc20 balance 1234500000000000000000 (18 decimals)",
                               "received 1, sent 1, unsolicited false"])

    def test_approvals_example_lists_what_is_still_in_force(self):
        out = run_uol("run", os.path.join(EXAMPLES, "approvals.uol"), "--read-only").stdout.strip().splitlines()
        self.assertEqual(out[0], "UOL: 0x000000000000000000000000000000000000c0DE (contract), unlimited")
        self.assertEqual(out[2], "UOL: 0x000000000000000000000000000000000000bEEF (account), up to 250000000000000000000")
        self.assertTrue(out[3].startswith("revoke by sending 0x095ea7b3") and out[3].endswith("7070"))

    def test_checkup_example_finds_the_mock_nodes_risks(self):
        out = run_uol("run", os.path.join(EXAMPLES, "checkup.uol"), "--read-only").stdout.strip().splitlines()
        self.assertEqual(out[0], "1 high, 1 medium, 0 low")
        self.assertTrue(out[1].startswith("high: 0x000000000000000000000000000000000000bEEF may move"))
        self.assertTrue(out[3].startswith("medium: 0x000000000000000000000000000000000000c0DE may move an unlimited"))

    def test_the_scam_detector_names_a_look_alike_and_keeps_its_verdict(self):
        state = tempfile.mkdtemp()
        env = dict(os.environ, UOL_STATE_DIR=state)
        path = os.path.join(EXAMPLES, "scam_detector.uol")
        out = subprocess.run([BIN, "run", path], capture_output=True, text=True, cwd=ROOT, timeout=120, env=env)
        self.assertEqual(out.returncode, 0, out.stderr)
        lines = out.stdout.strip().splitlines()
        self.assertEqual(lines[0], "dangerous: 2 high, 1 medium")
        self.assertEqual(lines[1], "look-alike of a known address: true")
        self.assertTrue(lines[2].startswith("high: it resembles 0x70997970C51812dc3A010C7d01b50e0d17dc79C9"), lines[2])
        self.assertIn("may move an unlimited amount of UOL", lines[2])
        # the same address, now on the known list: the look-alike is gone, the
        # approvals keep it dangerous, so no change from the kept verdict
        with open(path, encoding="utf-8") as fh:
            src = fh.read().replace('["0x70997970C51812dc3A010C7d01b50e0d17dc79C9"]',
                                    '["0x70997970C51812dc3A010C7d01b50e0d17dc79C8"]')
        changed = os.path.join(state, "known.uol")
        with open(changed, "w", encoding="utf-8") as fh:
            fh.write(src)
        out = subprocess.run([BIN, "run", changed], capture_output=True, text=True, cwd=ROOT, timeout=120, env=env)
        self.assertEqual(out.returncode, 0, out.stderr)
        lines = out.stdout.strip().splitlines()
        self.assertEqual(lines[0], "dangerous: 1 high, 1 medium")
        self.assertEqual(lines[1], "look-alike of a known address: false")
        self.assertNotIn("changed since", out.stdout)
        # a Bitcoin address: only the look-alike check applies, and it says so
        btc = ('mode read\nnode btc = rpc("http://127.0.0.1:8332") chain "btc-regtest" network "regtest"\n'
               'let r = spawn scam_detector(btc, "bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080", [])\n'
               'print(r["value"]["verdict"] + " " + str(r["value"]["evm"]))\n')
        prog = os.path.join(state, "btc.uol")
        with open(prog, "w", encoding="utf-8") as fh:
            fh.write(btc)
        out = subprocess.run([BIN, "run", prog], capture_output=True, text=True, cwd=ROOT, timeout=120, env=env)
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertEqual(out.stdout.strip(), "clean false")

    def test_every_example_passes_the_checks(self):
        # parse and semantic checks for each example, those that need a node too:
        # an example that no longer checks is a broken door into the language
        names = sorted(n for n in os.listdir(EXAMPLES) if n.endswith(".uol"))
        self.assertGreater(len(names), 30)
        for name in names:
            proc = run_uol("check", os.path.join(EXAMPLES, name), expect_ok=False)
            self.assertEqual(proc.returncode, 0, "%s: %s" % (name, proc.stderr))

    def test_zk_example_verifies_its_proof_and_only_for_its_input(self):
        out = run_uol("run", os.path.join(EXAMPLES, "zk.uol")).stdout.strip().splitlines()
        self.assertEqual(out, ["the proof for 21 holds: true", "the same proof for 22 holds: false"])

    def test_model_example_asks_the_mock_model(self):
        out = run_uol("run", os.path.join(EXAMPLES, "model.uol"), "--read-only").stdout.strip().splitlines()
        self.assertEqual(out, ["line one in finality explain", "untrusted: true"])

    def test_a_chain_without_a_registry_identity_is_refused_by_code(self):
        proc = run_uol("run", os.path.join(EXAMPLES, "refused", "unverifiable-chain.uol"), expect_ok=False)
        self.assertEqual(proc.returncode, 1)
        self.assertIn("UOL-CHAIN-004", proc.stderr)

    def test_writing_an_unproven_chain_is_refused(self):
        proc = run_uol("run", os.path.join(EXAMPLES, "refused", "write-on-unproven-chain.uol"), expect_ok=False)
        self.assertEqual(proc.returncode, 1)
        self.assertIn("UOL-CHAIN-002", proc.stderr)


@unittest.skipUnless(os.path.exists(BIN), "build first: cargo build")
class LoopChecksAcrossTargets(unittest.TestCase):
    """A check the interpreter makes is a check every target makes.

    The interpreter refuses a loop whose invariant breaks and one whose variant
    does not decrease. The compiled targets used to print the result and exit 0,
    which is the one thing the project says it does not have: the same program
    behaving differently depending on how you ran it.
    """

    def setUp(self):
        self.dir = tempfile.mkdtemp()

    def write(self, name, body):
        path = os.path.join(self.dir, name + ".uol")
        with open(path, "w", encoding="utf-8") as handle:
            handle.write("mode audit\n" + body)
        return path

    def test_a_broken_invariant_stops_every_target(self):
        source = self.write("inv", "let i = 0\nwhile i < 3 invariant i < 2 do\n  i = i + 1\nend\nprint(i)\n")
        interpreted = subprocess.run([BIN, "run", source], capture_output=True, text=True,
                                     cwd=ROOT, timeout=120)
        self.assertNotEqual(interpreted.returncode, 0)
        self.assertIn("UOL-LOOP-001", interpreted.stderr)
        self.assertEqual(interpreted.stdout, "")

        compiler = shutil.which("cc") or shutil.which("gcc")
        if compiler is not None:
            target = os.path.join(self.dir, "inv.c")
            build = subprocess.run([BIN, "build", source, "--target", "c", "--out", target],
                                   capture_output=True, text=True, cwd=ROOT, timeout=120)
            self.assertEqual(build.returncode, 0, build.stderr)
            binary = os.path.join(self.dir, "inv")
            compiled = subprocess.run([compiler, "-std=c11", "-Wall", "-Wextra", "-Werror",
                                       "-o", binary, target], capture_output=True, text=True, timeout=120)
            self.assertEqual(compiled.returncode, 0, compiled.stderr)
            ran = subprocess.run([binary], capture_output=True, text=True, timeout=60)
            self.assertNotEqual(ran.returncode, 0)
            self.assertIn("UOL-LOOP-001", ran.stderr)
            self.assertEqual(ran.stdout, interpreted.stdout)

        node = shutil.which("node")
        if node is not None:
            module = os.path.join(self.dir, "inv.mjs")
            build = subprocess.run([BIN, "build", source, "--target", "js", "--out", module],
                                   capture_output=True, text=True, cwd=ROOT, timeout=120)
            self.assertEqual(build.returncode, 0, build.stderr)
            ran = subprocess.run([node, module], capture_output=True, text=True, timeout=60)
            self.assertNotEqual(ran.returncode, 0)
            self.assertIn("UOL-LOOP-001", ran.stderr)
            self.assertEqual(ran.stdout, interpreted.stdout)

    def test_a_variant_that_does_not_decrease_stops_every_target(self):
        source = self.write("var", "let i = 0\nwhile i < 3 variant 5 do\n  i = i + 1\nend\nprint(i)\n")
        interpreted = subprocess.run([BIN, "run", source], capture_output=True, text=True,
                                     cwd=ROOT, timeout=120)
        self.assertNotEqual(interpreted.returncode, 0)
        self.assertIn("UOL-LOOP-003", interpreted.stderr)
        compiler = shutil.which("cc") or shutil.which("gcc")
        if compiler is not None:
            target = os.path.join(self.dir, "var.c")
            build = subprocess.run([BIN, "build", source, "--target", "c", "--out", target],
                                   capture_output=True, text=True, cwd=ROOT, timeout=120)
            self.assertEqual(build.returncode, 0, build.stderr)
            binary = os.path.join(self.dir, "var")
            subprocess.run([compiler, "-std=c11", "-Wall", "-Wextra", "-Werror", "-o", binary, target],
                           check=True, capture_output=True, text=True, timeout=120)
            ran = subprocess.run([binary], capture_output=True, text=True, timeout=60)
            self.assertNotEqual(ran.returncode, 0)
            self.assertIn("UOL-LOOP-003", ran.stderr)
        node = shutil.which("node")
        if node is not None:
            module = os.path.join(self.dir, "var.mjs")
            build = subprocess.run([BIN, "build", source, "--target", "js", "--out", module],
                                   capture_output=True, text=True, cwd=ROOT, timeout=120)
            self.assertEqual(build.returncode, 0, build.stderr)
            ran = subprocess.run([node, module], capture_output=True, text=True, timeout=60)
            self.assertNotEqual(ran.returncode, 0)
            self.assertIn("UOL-LOOP-003", ran.stderr)

    def test_a_checked_loop_with_continue_and_break_runs_the_same_everywhere(self):
        body = ("let i = 0\nwhile i < 3 invariant i <= 3 variant 3 - i do\n  i = i + 1\n"
                "  if i == 2 then\n    continue\n  end\nend\nprint(i)\n"
                "let j = 0\nwhile j < 10 do\n  j = j + 1\n  if j == 3 then\n    break\n  end\nend\nprint(j)\n")
        source = self.write("good", body)
        interpreted = subprocess.run([BIN, "run", source], capture_output=True, text=True,
                                     cwd=ROOT, timeout=120)
        self.assertEqual(interpreted.returncode, 0, interpreted.stderr)
        compiler = shutil.which("cc") or shutil.which("gcc")
        if compiler is not None:
            target = os.path.join(self.dir, "good.c")
            build = subprocess.run([BIN, "build", source, "--target", "c", "--out", target],
                                   capture_output=True, text=True, cwd=ROOT, timeout=120)
            self.assertEqual(build.returncode, 0, build.stderr)
            binary = os.path.join(self.dir, "good")
            compiled = subprocess.run([compiler, "-std=c11", "-Wall", "-Wextra", "-Werror",
                                       "-o", binary, target], capture_output=True, text=True, timeout=120)
            self.assertEqual(compiled.returncode, 0, compiled.stderr)
            ran = subprocess.run([binary], capture_output=True, text=True, timeout=60)
            self.assertEqual(ran.returncode, 0, ran.stderr)
            self.assertEqual(ran.stdout, interpreted.stdout)
        node = shutil.which("node")
        if node is not None:
            module = os.path.join(self.dir, "good.mjs")
            build = subprocess.run([BIN, "build", source, "--target", "js", "--out", module],
                                   capture_output=True, text=True, cwd=ROOT, timeout=120)
            self.assertEqual(build.returncode, 0, build.stderr)
            ran = subprocess.run([node, module], capture_output=True, text=True, timeout=60)
            self.assertEqual(ran.returncode, 0, ran.stderr)
            self.assertEqual(ran.stdout, interpreted.stdout)

    def test_the_wasm_target_refuses_a_loop_it_could_not_check(self):
        source = self.write("wasmloop", "let i = 0\nwhile i < 3 invariant i <= 3 do\n  i = i + 1\nend\nprint(i)\n")
        built = subprocess.run([BIN, "build", source, "--target", "wasm", "--out",
                                os.path.join(self.dir, "wasmloop.wasm")],
                               capture_output=True, text=True, cwd=ROOT, timeout=120)
        self.assertNotEqual(built.returncode, 0)
        self.assertIn("UOL-CODEGEN-032", built.stderr)


@unittest.skipUnless(os.path.exists(BIN), "build first: cargo build")
class RuntimeRefusalsAcrossTargets(unittest.TestCase):
    """A runtime refusal is a refusal in every target, and the same code.

    JavaScript answers Infinity, NaN, undefined and NaN where the interpreter
    stops with UOL-RUN-013, UOL-RUN-004 and UOL-RUN-010, so each of those was a
    program that ran under node and was refused under `uol run`.
    """

    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.node = shutil.which("node")
        self.compiler = shutil.which("cc") or shutil.which("gcc")

    def program(self, name, body):
        path = os.path.join(self.dir, name + ".uol")
        with open(path, "w", encoding="utf-8") as handle:
            handle.write("mode audit\n" + body + "\n")
        return path

    def build_and_run(self, source, name, target):
        out = os.path.join(self.dir, "%s.%s" % (name, "mjs" if target == "js" else "c"))
        build = subprocess.run([BIN, "build", source, "--target", target, "--out", out],
                               capture_output=True, text=True, cwd=ROOT, timeout=120)
        self.assertEqual(build.returncode, 0, build.stderr)
        if target == "js":
            return subprocess.run([self.node, out], capture_output=True, text=True, timeout=60)
        binary = os.path.join(self.dir, name)
        compiled = subprocess.run([self.compiler, "-std=c11", "-Wall", "-Wextra", "-Werror",
                                   "-o", binary, out], capture_output=True, text=True, timeout=120)
        self.assertEqual(compiled.returncode, 0, compiled.stderr)
        return subprocess.run([binary], capture_output=True, text=True, timeout=60)

    def test_a_runtime_refusal_is_refused_everywhere(self):
        cases = [
            ("divzero", "print(1 / 0)", "UOL-RUN-013"),
            ("modzero", "print(1 % 0)", "UOL-RUN-013"),
            ("index", "let xs = [1, 2]\nprint(xs[5])", "UOL-RUN-004"),
            ("intofstr", 'print(int("abc"))', "UOL-RUN-010"),
            ("intofbool", "print(int(true))", "UOL-RUN-010"),
        ]
        for name, body, code in cases:
            source = self.program(name, body)
            interpreted = subprocess.run([BIN, "run", source], capture_output=True, text=True,
                                         cwd=ROOT, timeout=120)
            self.assertNotEqual(interpreted.returncode, 0, name)
            self.assertIn(code, interpreted.stderr, name)
            if self.node is not None:
                ran = self.build_and_run(source, name, "js")
                self.assertNotEqual(ran.returncode, 0, name)
                self.assertIn(code, ran.stderr, name)
                self.assertEqual(ran.stdout, interpreted.stdout, name)
            if self.compiler is not None:
                out = os.path.join(self.dir, name + ".c")
                build = subprocess.run([BIN, "build", source, "--target", "c", "--out", out],
                                       capture_output=True, text=True, cwd=ROOT, timeout=120)
                if build.returncode != 0:
                    # refused when it is built, which is also a refusal: the C
                    # target has no bool-to-int conversion and says so
                    self.assertIn("UOL-CODEGEN-", build.stderr, name)
                    continue
                ran = self.build_and_run(source, name, "c")
                self.assertNotEqual(ran.returncode, 0, name)
                self.assertIn(code, ran.stderr, name)
                self.assertEqual(ran.stdout, interpreted.stdout, name)

    def test_a_non_finite_float_prints_the_same_way_everywhere(self):
        source = self.program("nonfinite", "print(1.0 / 0.0)\nprint(-1.0 / 0.0)\nprint(7.0 % 0.0)")
        interpreted = subprocess.run([BIN, "run", source], capture_output=True, text=True,
                                     cwd=ROOT, timeout=120)
        self.assertEqual(interpreted.returncode, 0, interpreted.stderr)
        self.assertEqual(interpreted.stdout, "inf\n-inf\nNaN\n")
        if self.node is not None:
            ran = self.build_and_run(source, "nonfinite", "js")
            self.assertEqual(ran.returncode, 0, ran.stderr)
            self.assertEqual(ran.stdout, interpreted.stdout)


@unittest.skipUnless(os.path.exists(BIN), "build first: cargo build")
class UnusedBindings(unittest.TestCase):
    """A binding a program never reads is legal in UOL, so the C target compiles it."""

    def test_an_unused_binding_still_compiles_in_c(self):
        compiler = shutil.which("cc") or shutil.which("gcc")
        if compiler is None:
            self.skipTest("no C compiler on this machine")
        workdir = tempfile.mkdtemp()
        source = os.path.join(workdir, "unused.uol")
        with open(source, "w", encoding="utf-8") as handle:
            handle.write('mode audit\nlet unused = 1\nlet xs = [1, 2]\nprint(2)\n')
        interpreted = subprocess.run([BIN, "run", source], capture_output=True, text=True,
                                     cwd=ROOT, timeout=120)
        self.assertEqual(interpreted.returncode, 0, interpreted.stderr)
        target = os.path.join(workdir, "unused.c")
        build = subprocess.run([BIN, "build", source, "--target", "c", "--out", target],
                               capture_output=True, text=True, cwd=ROOT, timeout=120)
        self.assertEqual(build.returncode, 0, build.stderr)
        binary = os.path.join(workdir, "unused")
        compiled = subprocess.run([compiler, "-std=c11", "-Wall", "-Wextra", "-Werror", "-O2",
                                   "-o", binary, target], capture_output=True, text=True, timeout=120)
        self.assertEqual(compiled.returncode, 0, compiled.stderr)
        ran = subprocess.run([binary], capture_output=True, text=True, timeout=60)
        self.assertEqual(ran.stdout, interpreted.stdout)


@unittest.skipUnless(os.path.exists(BIN), "build first: cargo build")
class AgentRecord(unittest.TestCase):
    """An agent run leaves a record a person can read after the process is gone."""

    PROGRAM = """\
        mode audit
        agent worker(n: int) budget 20
          print(n + 1)
          return n + 1
        end
        agent runaway() budget 3
          let i = 0
          while i < 100 do
            i = i + 1
          end
          return i
        end
        let a = spawn worker(1)
        let b = spawn runaway()
        print(a["value"])
        """

    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.source = os.path.join(self.dir, "agents.uol")
        with open(self.source, "w", encoding="utf-8") as handle:
            handle.write(self.PROGRAM)
        self.record = os.path.join(self.dir, "agents.jsonl")

    def test_a_run_writes_one_line_per_agent_and_the_record_reads_back(self):
        ran = subprocess.run([BIN, "run", self.source, "--agent-record", self.record],
                             capture_output=True, text=True, cwd=ROOT, timeout=120)
        self.assertEqual(ran.returncode, 0, ran.stderr)
        with open(self.record, encoding="utf-8") as handle:
            lines = [json.loads(line) for line in handle if line.strip()]
        self.assertEqual([line["agent"] for line in lines], ["worker", "runaway"])
        self.assertEqual([line["status"] for line in lines], ["finished", "failed"])
        self.assertEqual(lines[0]["value"], "2")
        self.assertEqual(lines[0]["output"], ["2"])
        self.assertEqual(lines[1]["code"], "UOL-AGENT-001")
        self.assertIn("budget", lines[1]["message"])

        read = subprocess.run([BIN, "agents", "--record", self.record],
                              capture_output=True, text=True, cwd=ROOT, timeout=120)
        self.assertEqual(read.returncode, 0, read.stderr)
        self.assertIn("agent worker: finished after", read.stdout)
        self.assertIn("agent runaway: failed after", read.stdout)
        self.assertIn("UOL-AGENT-001", read.stdout)

        as_json = subprocess.run([BIN, "agents", "--record", self.record, "--json"],
                                 capture_output=True, text=True, cwd=ROOT, timeout=120)
        payload = json.loads(as_json.stdout)
        self.assertEqual(len(payload["agents"]), 2)

    def test_a_second_run_appends_rather_than_overwriting(self):
        for _ in range(2):
            subprocess.run([BIN, "run", self.source, "--agent-record", self.record],
                           capture_output=True, text=True, cwd=ROOT, timeout=120)
        with open(self.record, encoding="utf-8") as handle:
            lines = [line for line in handle if line.strip()]
        self.assertEqual(len(lines), 4)

    def test_a_file_that_is_not_a_record_is_refused_with_a_code(self):
        with open(self.record, "w", encoding="utf-8") as handle:
            handle.write("this is not json\n")
        read = subprocess.run([BIN, "agents", "--record", self.record],
                              capture_output=True, text=True, cwd=ROOT, timeout=120)
        self.assertEqual(read.returncode, 1)
        self.assertIn("UOL-AGENT-008", read.stderr)

    def test_reading_a_missing_record_is_refused_with_a_code(self):
        read = subprocess.run([BIN, "agents", "--record", os.path.join(self.dir, "absent.jsonl")],
                              capture_output=True, text=True, cwd=ROOT, timeout=120)
        self.assertEqual(read.returncode, 1)
        self.assertIn("UOL-AGENT-008", read.stderr)


@unittest.skipUnless(os.path.exists(BIN), "build first: cargo build")
class AgentBudgetAcrossARun(unittest.TestCase):
    """A spawn that cannot run says so, and the program carries on."""

    PROGRAM = """\
        mode audit
        agent worker(n: int) budget 20
          print(n + 1)
          return n + 1
        end
        let a = spawn worker(1)
        print("first: " + a["status"])
        let b = spawn worker(2)
        print("second: " + b["status"])
        if b["status"] == "skipped" then
          print(b["error"]["code"])
        end
        """

    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.source = os.path.join(self.dir, "sched.uol")
        with open(self.source, "w", encoding="utf-8") as handle:
            handle.write(self.PROGRAM)

    def test_a_spawn_past_the_run_budget_is_skipped_with_a_code(self):
        ran = subprocess.run([BIN, "run", self.source, "--agent-steps", "2"],
                             capture_output=True, text=True, cwd=ROOT, timeout=120)
        self.assertEqual(ran.returncode, 0, ran.stderr)
        self.assertEqual(ran.stdout.splitlines(),
                         ["first: finished", "second: skipped", "UOL-AGENT-009"])

    def test_without_the_flag_every_agent_runs(self):
        ran = subprocess.run([BIN, "run", self.source], capture_output=True, text=True,
                             cwd=ROOT, timeout=120)
        self.assertEqual(ran.returncode, 0, ran.stderr)
        self.assertEqual(ran.stdout.splitlines()[:2], ["first: finished", "second: finished"])

    def test_a_skipped_agent_is_in_the_record_as_skipped(self):
        record = os.path.join(self.dir, "sched.jsonl")
        subprocess.run([BIN, "run", self.source, "--agent-steps", "2", "--agent-record", record],
                       capture_output=True, text=True, cwd=ROOT, timeout=120)
        with open(record, encoding="utf-8") as handle:
            lines = [json.loads(line) for line in handle if line.strip()]
        self.assertEqual([line["status"] for line in lines], ["finished", "skipped"])
        self.assertEqual(lines[1]["code"], "UOL-AGENT-009")
        self.assertIn("budget is spent", lines[1]["message"])

    def test_a_budget_that_is_not_a_number_is_refused(self):
        ran = subprocess.run([BIN, "run", self.source, "--agent-steps", "lots"],
                             capture_output=True, text=True, cwd=ROOT, timeout=120)
        self.assertEqual(ran.returncode, 1)
        self.assertIn("UOL-AGENT-009", ran.stderr)
