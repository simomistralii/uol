"""An agent proposes, the program decides, then it acts: plan and act, end to end.

Each test runs a program through the real `uol` binary, as a user does, and
reads what it printed, how it ended, and the agent record it wrote.
"""

import json
import os
import subprocess
import tempfile
import textwrap
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BIN = os.path.join(ROOT, "target", "debug", "uol")

#: the program's own action, and an agent that proposes two calls of it
HEAD = """\
    mode audit
    fn note(line: str) -> int
      print("note " + line)
      return len(line)
    end
    agent planner(a: str, b: str) mode audit budget 20
      return [{"action": "note", "args": [a]}, {"action": "note", "args": [b]}]
    end
    """


@unittest.skipUnless(os.path.exists(BIN), "build first: cargo build")
class PlanAndAct(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.state = os.path.join(self.dir, "state")
        self.record = os.path.join(self.dir, "agents.jsonl")

    def uol(self, *args, source=None, name="prog.uol"):
        argv = [BIN, *args]
        if source is not None:
            path = os.path.join(self.dir, name)
            with open(path, "w", encoding="utf-8") as handle:
                handle.write(textwrap.dedent(source))
            argv.insert(2, path)
        env = dict(os.environ, UOL_STATE_DIR=self.state)
        return subprocess.run(argv, capture_output=True, text=True, cwd=ROOT, timeout=120, env=env)

    def records(self):
        with open(self.record, encoding="utf-8") as handle:
            return [json.loads(line) for line in handle if line.strip()]

    def test_a_proposed_plan_is_approved_then_acted_and_recorded(self):
        ran = self.uol("run", "--agent-record", self.record, source=HEAD + """\
            let p = plan(spawn planner("ab", "xyz"))
            print(p["status"])
            print(len(p["steps"]))
            if p["status"] == "proposed" and len(p["steps"]) <= 2 then
              let r = act(p)
              print(r["status"])
              print(r["results"])
              print(r["output"])
            end
            """)
        self.assertEqual(ran.returncode, 0, ran.stderr)
        self.assertEqual(ran.stdout.splitlines(), ["proposed", "2", "acted", "[2, 3]", "note ab", "note xyz"])
        lines = self.records()
        self.assertEqual([(l["phase"], l["status"], l["action"]) for l in lines],
                         [("plan", "proposed", None), ("act", "acted", "1/2 note"), ("act", "acted", "2/2 note")])
        self.assertEqual(lines[1]["output"], ["note ab"])
        self.assertEqual(lines[2]["value"], "3")
        read = subprocess.run([BIN, "agents", "--record", self.record], capture_output=True, text=True,
                              cwd=ROOT, timeout=120)
        self.assertEqual(read.returncode, 0, read.stderr)
        self.assertIn("agent planner plan: proposed after", read.stdout)
        self.assertIn("agent planner act 2/2 note: acted after 3 steps", read.stdout)
        # the --json report names the phase of each run too
        as_json = self.uol("run", "--json", source=HEAD + 'let r = act(plan(spawn planner("a", "b")))\n')
        agents = json.loads(as_json.stdout)["agents"]
        self.assertEqual([a["phase"] for a in agents], ["plan", "act", "act"])

    def test_a_plan_changed_after_it_was_proposed_is_refused(self):
        ran = self.uol("run", "--agent-record", self.record, source=HEAD + """\
            let p = plan(spawn planner("ab", "xyz"))
            let forged = {"plan": p["plan"], "agent": p["agent"], "mode": p["mode"], "budget": p["budget"], "steps": [{"action": "note", "args": ["something else"]}], "digest": p["digest"]}
            let r = act(forged)
            print("not reached")
            """)
        self.assertEqual(ran.returncode, 1)
        self.assertIn("UOL-AGENT-016", ran.stderr)
        self.assertNotIn("not reached", ran.stdout)
        lines = self.records()
        self.assertEqual([(l["phase"], l["status"]) for l in lines], [("plan", "proposed"), ("act", "refused")])
        self.assertEqual(lines[1]["code"], "UOL-AGENT-016")

    def test_a_step_above_the_agents_mode_is_refused_before_any_step_runs(self):
        ran = self.uol("run", "--agent-record", self.record, source="""\
            mode read
            node eth = rpc("http://127.0.0.1:1") chain "eth-devnet" network "devnet"
            fn note(line: str)
              print(line)
              return 1
            end
            agent auditor(n: node) mode audit budget 20
              return [{"action": "note", "args": ["first"]}, {"action": "tip", "args": [n]}]
            end
            let r = act(plan(spawn auditor(eth)))
            """)
        self.assertEqual(ran.returncode, 1)
        self.assertIn("UOL-AGENT-017", ran.stderr)
        self.assertIn("step 2 of 2", ran.stderr)
        self.assertTrue(all(l["status"] != "acted" for l in self.records()))

    def test_a_step_that_signs_is_refused_even_in_a_sign_program(self):
        ran = self.uol("run", source="""\
            mode sign
            agent helper() mode read budget 20
              return [{"action": "sign", "args": ["m", "eth-devnet", {"to": "0x00"}]}]
            end
            let r = act(plan(spawn helper()))
            """)
        self.assertEqual(ran.returncode, 1)
        self.assertIn("UOL-AGENT-017", ran.stderr)
        self.assertIn("signs", ran.stderr)

    def test_a_plan_whose_budget_runs_out_stops_and_runs_nothing_after(self):
        ran = self.uol("run", "--agent-record", self.record, source="""\
            mode audit
            fn note(line: str)
              print(line)
              return 1
            end
            agent busy() mode audit budget 4
              return [{"action": "len", "args": ["x"]}, {"action": "note", "args": ["two"]}, {"action": "note", "args": ["three"]}]
            end
            let r = act(plan(spawn busy()))
            print(r["status"] + " " + str(r["done"]) + " " + r["error"]["code"])
            print("the program goes on")
            """)
        self.assertEqual(ran.returncode, 0, ran.stderr)
        self.assertEqual(ran.stdout.splitlines(), ["stopped 2 UOL-AGENT-019", "the program goes on"])
        lines = self.records()
        self.assertEqual([(l["phase"], l["status"]) for l in lines],
                         [("plan", "proposed"), ("act", "acted"), ("act", "acted"), ("act", "stopped")])
        self.assertEqual(lines[-1]["action"], "3/3 note")
        self.assertEqual(lines[-1]["steps"], 0)
        self.assertEqual(lines[-1]["code"], "UOL-AGENT-019")
        self.assertTrue(all("three" not in l["output"] for l in lines))

    def test_the_agents_memory_is_written_only_when_the_plan_is_acted(self):
        source = """\
            mode audit
            agent keeper(tip: int) mode audit budget 20
              let last = recall("tip")
              return [{"action": "remember", "args": ["tip", tip]}]
            end
            let p = plan(spawn keeper(7))
            print(p["status"])
            """
        ran = self.uol("run", source=source)
        self.assertEqual(ran.stdout.splitlines(), ["proposed"])
        # proposing read the memory and wrote nothing
        self.assertFalse(os.path.exists(os.path.join(self.state, "agents")))
        ran = self.uol("run", source=source + "let r = act(p)\nprint(r[\"status\"])\n")
        self.assertEqual(ran.stdout.splitlines(), ["proposed", "acted"], ran.stderr)
        agents = os.path.join(self.state, "agents")
        with open(os.path.join(agents, os.listdir(agents)[0]), encoding="utf-8") as handle:
            self.assertEqual(json.load(handle)["memory"], {"tip": 7})

    def test_the_three_languages_give_one_ast(self):
        body = 'agent triage(n: int) mode audit budget 20\n  return [{"action": "len", "args": ["ab"]}]\nend\n'
        asts = []
        for line in ('let p = plan(spawn triage(1))\nlet r = act(p)\n',
                     'soit p = planifier(lance triage(1))\nsoit r = agir(p)\n',
                     'ليكن p = خطط(أطلق triage(1))\nليكن r = نفّذ(p)\n'):
            proc = self.uol("ast", source="mode audit\n" + body + line)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            asts.append(proc.stdout)
        self.assertEqual(asts[0], asts[1])
        self.assertEqual(asts[0], asts[2])
        self.assertIn('"PLAN"', asts[0])
        self.assertIn('"ACT"', asts[0])

    def test_the_example_runs_and_no_target_compiles_it(self):
        example = os.path.join(ROOT, "examples", "agent_plan.uol")
        ran = self.uol("run", example)
        self.assertEqual(ran.returncode, 0, ran.stderr)
        self.assertEqual(ran.stdout.splitlines()[:2], ["proposed: proposed, 2 step(s)", "acted: acted, 2 step(s)"])
        for target in ("js", "c", "rust", "wasm"):
            built = self.uol("build", example, "--target", target, "--out", os.path.join(self.dir, "out." + target))
            self.assertEqual(built.returncode, 1, target)
            # WebAssembly refuses the example's string function before its agent
            self.assertIn("UOL-CODEGEN-011" if target == "wasm" else "UOL-CODEGEN-003", built.stderr, target)


if __name__ == "__main__":
    unittest.main()
