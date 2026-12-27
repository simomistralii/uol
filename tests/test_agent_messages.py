"""Agents that send each other messages, on a bounded, deterministic schedule.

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

#: two agents passing a number back and forth: `counter` sends on the last
#: number it was sent plus one, `echo` sends back ten times what it got and a
#: copy to the program
PING = """\
    mode audit
    agent counter(start: int) mode audit budget 30
      let n = start
      for m in receive() do
        n = m["value"]
      end
      send("echo", n + 1)
      return n
    end
    agent echo() mode audit budget 30
      let got = receive()
      for m in got do
        send(m["from"], m["value"] * 10)
        send("program", m["value"])
      end
      return len(got)
    end
    """


@unittest.skipUnless(os.path.exists(BIN), "build first: cargo build")
class AgentMessages(unittest.TestCase):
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

    def test_messages_are_delivered_between_rounds_in_order_and_recorded(self):
        ran = self.uol("run", "--agent-record", self.record, source=PING + """\
            send("counter", 5)
            let s = schedule([spawn counter(1), spawn echo()], 3)
            print(s["rounds"])
            print(s["agents"]["counter"]["value"])
            print(receive())
            """)
        self.assertEqual(ran.returncode, 0, ran.stderr)
        # echo runs after counter in each round and still reads counter's
        # message only in the next round: a round's messages are delivered
        # when it ends
        self.assertEqual(ran.stdout.splitlines(), ["3", "60", "[{from: echo, value: 6}, {from: echo, value: 2}]"])
        lines = self.records()
        messages = [(l["agent"], l["action"], l["value"]) for l in lines if l["phase"] == "message"]
        self.assertEqual(messages, [
            ("program", "to counter", "5"), ("counter", "to echo", "6"), ("counter", "to echo", "2"),
            ("echo", "to counter", "60"), ("echo", "to program", "6"), ("counter", "to echo", "61"),
            ("echo", "to counter", "20"), ("echo", "to program", "2"),
        ])
        turns = [(l["agent"], l["action"], l["status"]) for l in lines if l["phase"] == "schedule"]
        self.assertEqual(turns, [(a, "round %d/3" % r, "ran") for r in (1, 2, 3) for a in ("counter", "echo")])
        # a message costs its sender one step, and the record says so
        self.assertTrue(all(l["steps"] == 1 for l in lines if l["phase"] == "message" and l["agent"] != "program"))
        read = subprocess.run([BIN, "agents", "--record", self.record], capture_output=True, text=True,
                              cwd=ROOT, timeout=120)
        self.assertEqual(read.returncode, 0, read.stderr)
        self.assertIn("program message to counter: sent after 0 steps", read.stdout)
        self.assertIn("agent echo message to program: sent after 1 steps", read.stdout)
        self.assertIn("agent counter schedule round 2/3: ran after", read.stdout)
        as_json = self.uol("run", "--json", source=PING + 'let s = schedule([spawn counter(1), spawn echo()], 1)\n')
        phases = [a["phase"] for a in json.loads(as_json.stdout)["agents"]]
        self.assertEqual(phases, ["message", "schedule", "schedule"])

    def test_the_same_program_gives_the_same_schedule(self):
        source = PING + 'send("counter", 5)\nprint(schedule([spawn counter(1), spawn echo()], 5))\nprint(receive())\n'
        first = self.uol("run", "--agent-record", self.record, source=source)
        second = self.uol("run", "--agent-record", self.record + "2", source=source)
        self.assertEqual(first.returncode, 0, first.stderr)
        self.assertEqual(first.stdout, second.stdout)
        with open(self.record + "2", encoding="utf-8") as handle:
            again = [json.loads(line) for line in handle if line.strip()]
        self.assertEqual(self.records(), again)

    def test_a_mailbox_holds_sixteen_messages(self):
        ran = self.uol("run", source="""\
            mode audit
            agent idle()
              return 0
            end
            for i in range(17) do
              send("idle", i)
            end
            print("not reached")
            """)
        self.assertEqual(ran.returncode, 1)
        self.assertIn("UOL-AGENT-024", ran.stderr)
        self.assertIn("holds 16 messages", ran.stderr)
        self.assertNotIn("not reached", ran.stdout)

    def test_an_agent_out_of_budget_stops_and_the_others_go_on(self):
        ran = self.uol("run", "--agent-record", self.record, source="""\
            mode audit
            agent greedy() mode audit budget 8
              let i = 0
              while i < 2 do
                i = i + 1
              end
              return i
            end
            agent steady() mode audit budget 50
              send("program", "tick")
              return 1
            end
            let s = schedule([spawn greedy(), spawn steady()], 3)
            print(s["agents"]["greedy"]["status"] + " " + s["agents"]["greedy"]["error"]["code"])
            print(s["agents"]["steady"]["status"] + " " + str(s["agents"]["steady"]["turns"]))
            print(len(receive()))
            """)
        self.assertEqual(ran.returncode, 0, ran.stderr)
        self.assertEqual(ran.stdout.splitlines(), ["stopped UOL-AGENT-001", "finished 3", "3"])
        greedy = [(l["action"], l["status"]) for l in self.records() if l["agent"] == "greedy"]
        self.assertEqual(greedy, [("round 1/3", "ran"), ("round 2/3", "stopped")])

    def test_a_secret_never_travels_in_a_message(self):
        ran = self.uol("run", source="""\
            mode audit
            @secret let phrase = "abandon abandon abandon"
            agent idle()
              return 0
            end
            send("idle", {"words": phrase})
            """)
        self.assertEqual(ran.returncode, 1)
        self.assertIn("UOL-AGENT-022", ran.stderr)
        self.assertNotIn("abandon", ran.stderr)

    def test_a_message_does_not_lift_an_agent_above_its_mode(self):
        node = 'node eth = rpc("http://127.0.0.1:1") chain "eth-devnet" network "devnet"\n'
        # an audit agent whose body would read a node on request is refused
        # before anything runs
        ran = self.uol("run", source="mode read\n" + node + """\
agent asker() mode audit budget 10
  send("doer", "tip")
  return 0
end
agent doer(n: node) mode audit budget 10
  for m in receive() do
    return tip(n)
  end
  return 0
end
let s = schedule([spawn asker(), spawn doer(eth)], 2)
""")
        self.assertEqual(ran.returncode, 1)
        self.assertIn("UOL-MODE-003", ran.stderr)
        # and no message reaches an agent that signs
        ran = self.uol("run", source="""\
            mode sign
            agent signer_agent() mode sign
              return len(receive())
            end
            agent helper() mode read
              send("signer_agent", "please sign")
              return 0
            end
            let r = spawn helper()
            print(r["error"]["code"])
            let s = schedule([spawn helper(), spawn signer_agent()], 1)
            """)
        self.assertEqual(ran.returncode, 1)
        self.assertEqual(ran.stdout.splitlines(), ["UOL-AGENT-025"])
        self.assertIn("UOL-AGENT-025", ran.stderr)

    def test_an_agent_keeps_its_memory_across_rounds(self):
        ran = self.uol("run", source="""\
            mode audit
            agent tally() mode audit budget 40
              let seen = recall("seen")
              if type(seen) == "Null" then
                seen = 0
              end
              remember("seen", seen + 1)
              return seen + 1
            end
            let s = schedule([spawn tally()], 4)
            print(s["agents"]["tally"]["value"])
            """)
        self.assertEqual(ran.returncode, 0, ran.stderr)
        self.assertEqual(ran.stdout.splitlines(), ["4"])

    def test_the_three_languages_give_one_ast(self):
        body = 'agent a(n: int) mode audit budget 20\n  return n\nend\n'
        asts = []
        for line in ('send("a", 1)\nlet m = receive()\nlet s = schedule([spawn a(1)], 2)\n',
                     'envoyer("a", 1)\nsoit m = recevoir()\nsoit s = ordonnancer([lance a(1)], 2)\n',
                     'أرسل("a", 1)\nليكن m = استقبل()\nليكن s = جدول([أطلق a(1)], 2)\n'):
            proc = self.uol("ast", source="mode audit\n" + body + line)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            asts.append(proc.stdout)
        self.assertEqual(asts[0], asts[1])
        self.assertEqual(asts[0], asts[2])
        for name in ("SEND", "RECEIVE", "SCHEDULE"):
            self.assertIn('"%s"' % name, asts[0])

    def test_the_example_runs_and_no_target_compiles_messages(self):
        example = os.path.join(ROOT, "examples", "agent_messages.uol")
        ran = self.uol("run", example)
        self.assertEqual(ran.returncode, 0, ran.stderr)
        self.assertEqual(ran.stdout.splitlines()[-1], "the program heard: 3 alert(s), the last at height 130")
        path = os.path.join(self.dir, "plain.uol")
        with open(path, "w", encoding="utf-8") as handle:
            handle.write('mode audit\nsend("program", 1)\nprint(receive())\n')
        for target in ("js", "c", "rust", "wasm"):
            built = self.uol("build", path, "--target", target, "--out", os.path.join(self.dir, "out." + target))
            self.assertEqual(built.returncode, 1, target)
            self.assertIn("UOL-CODEGEN-003", built.stderr, target)


if __name__ == "__main__":
    unittest.main()
