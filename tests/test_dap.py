"""`uol dap`: the debugger an editor drives over the Debug Adapter Protocol
(deviations section 137). Each test runs the binary as an editor would: framed
requests on its stdin, framed responses and events read from its stdout."""

from __future__ import annotations

import json
import os
import queue
import random
import subprocess
import tempfile
import threading
import time
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BINARY = next((os.path.join(ROOT, "target", p, "uol") for p in ("release", "debug")
               if os.path.exists(os.path.join(ROOT, "target", p, "uol"))), None)

# line numbers below count from `mode audit`, line 1
LOOP = ("mode audit\nfn square(n: int) -> int\n  let r = n * n\n  return r\nend\n"
        "let total = 0\nlet i = 1\nwhile i < 4 do\n  total = total + square(i)\n  i = i + 1\nend\n"
        "print(total)\n")

SECRET_HEAD = 'mode sign\n@test-only entropy deterministic("dap-scrub")\n'


def frame(message: dict) -> bytes:
    body = json.dumps(message).encode("utf-8")
    return b"Content-Length: %d\r\n\r\n" % len(body) + body


def write(src: str) -> str:
    d = tempfile.mkdtemp()
    path = os.path.join(d, "p.uol")
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(src)
    return path


class Client:
    """A minimal DAP client: it sends requests and keeps every message read."""

    def __init__(self, locale: str = "en-US"):
        self.proc = subprocess.Popen([BINARY, "dap"], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                     stderr=subprocess.PIPE, cwd=ROOT)
        self.seq = 0
        self.raw = b""
        self.messages: list[dict] = []
        self.seen: set[int] = set()
        self.ended = False
        self.inbox: "queue.Queue[dict | None]" = queue.Queue()
        threading.Thread(target=self._read, daemon=True).start()
        caps = self.request("initialize", {"adapterID": "uol", "locale": locale, "linesStartAt1": True})
        assert caps["success"], caps
        self.capabilities = caps["body"]

    def _read(self):
        out = self.proc.stdout
        while True:
            header = b""
            while not header.endswith(b"\r\n\r\n"):
                byte = out.read(1)
                if not byte:
                    self.inbox.put(None)
                    return
                header += byte
            length = int(header.split(b":")[1].strip())
            body = out.read(length)
            self.raw += header + body
            message = json.loads(body)
            self.messages.append(message)
            self.inbox.put(message)

    def send(self, command: str, arguments: dict | None = None) -> int:
        self.seq += 1
        self.proc.stdin.write(frame({"seq": self.seq, "type": "request", "command": command,
                                     "arguments": arguments or {}}))
        self.proc.stdin.flush()
        return self.seq

    def wait(self, predicate, timeout: float = 60) -> dict:
        """The first message not yet waited for that matches, in arrival order."""
        deadline = time.time() + timeout
        while True:
            for i, message in enumerate(list(self.messages)):
                if i not in self.seen and predicate(message):
                    self.seen.add(i)
                    return message
            if self.ended or time.time() >= deadline:
                raise AssertionError("nothing matched; read so far: %s" % json.dumps(self.messages, indent=1)[-4000:])
            try:
                if self.inbox.get(timeout=max(0.01, deadline - time.time())) is None:
                    self.ended = True
            except queue.Empty:
                pass

    def request(self, command: str, arguments: dict | None = None) -> dict:
        seq = self.send(command, arguments)
        return self.wait(lambda m: m.get("type") == "response" and m.get("request_seq") == seq)

    def event(self, name: str) -> dict:
        return self.wait(lambda m: m.get("type") == "event" and m.get("event") == name)

    def events(self, name: str) -> list[dict]:
        return [m for m in self.messages if m.get("type") == "event" and m.get("event") == name]

    def output(self) -> str:
        return "".join(e["body"]["output"] for e in self.events("output"))

    def close(self) -> int:
        try:
            self.proc.stdin.close()
        except OSError:
            pass
        code = self.proc.wait(timeout=60)
        self.stderr = self.proc.stderr.read()
        self.proc.stdout.close()
        self.proc.stderr.close()
        return code


@unittest.skipUnless(BINARY, "build first: cargo build --release")
class Dap(unittest.TestCase):
    def test_a_whole_session(self):
        path = write(LOOP)
        c = Client()
        self.assertTrue(c.capabilities["supportsConfigurationDoneRequest"])
        self.assertTrue(c.capabilities["supportsTerminateRequest"])
        self.assertNotIn("supportsStepBack", [k for k, v in c.capabilities.items() if v is True])
        launch = c.request("launch", {"program": path, "stopOnEntry": True})
        self.assertTrue(launch["success"], launch)
        c.event("initialized")
        bps = c.request("setBreakpoints", {"source": {"path": path}, "breakpoints": [{"line": 9}, {"line": 5}]})
        self.assertEqual([b["verified"] for b in bps["body"]["breakpoints"]], [True, False])
        self.assertIn("no statement", bps["body"]["breakpoints"][1]["message"])
        self.assertTrue(c.request("configurationDone")["success"])
        self.assertEqual(c.event("stopped")["body"]["reason"], "entry")
        self.assertEqual(c.request("threads")["body"]["threads"], [{"id": 1, "name": "main"}])

        self.assertTrue(c.request("continue", {"threadId": 1})["success"])
        stop = c.event("stopped")
        self.assertEqual(stop["body"]["reason"], "breakpoint")
        frames = c.request("stackTrace", {"threadId": 1})["body"]["stackFrames"]
        self.assertEqual(frames[0]["line"], 9)
        self.assertEqual(frames[0]["source"]["path"], os.path.realpath(path))
        scopes = c.request("scopes", {"frameId": frames[0]["id"]})["body"]["scopes"]
        self.assertEqual([s["name"] for s in scopes], ["Locals", "Globals"])
        names = c.request("variables", {"variablesReference": scopes[1]["variablesReference"]})["body"]["variables"]
        self.assertIn({"name": "total", "value": "0", "variablesReference": 0}, names)
        self.assertIn({"name": "i", "value": "1", "variablesReference": 0}, names)

        # into the call, out of it, over the next line
        self.assertTrue(c.request("stepIn", {"threadId": 1})["success"])
        self.assertEqual(c.event("stopped")["body"]["reason"], "step")
        frames = c.request("stackTrace", {"threadId": 1})["body"]["stackFrames"]
        self.assertEqual([(f["name"], f["line"]) for f in frames], [("square", 3), ("program", 9)])
        locals_ = c.request("variables", {"variablesReference": 1})["body"]["variables"]
        self.assertEqual(locals_, [{"name": "n", "value": "1", "variablesReference": 0}])
        self.assertEqual(c.request("evaluate", {"expression": "n", "context": "hover"})["body"]["result"], "1")
        self.assertTrue(c.request("stepOut", {"threadId": 1})["success"])
        c.event("stopped")
        frames = c.request("stackTrace", {"threadId": 1})["body"]["stackFrames"]
        self.assertEqual([(f["name"], f["line"]) for f in frames], [("program", 10)])
        self.assertTrue(c.request("next", {"threadId": 1})["success"])
        c.event("stopped")
        # the breakpoint at 9 again, the second time round
        self.assertEqual(c.request("evaluate", {"expression": "total"})["body"]["result"], "1")

        c.request("setBreakpoints", {"source": {"path": path}, "breakpoints": []})
        self.assertTrue(c.request("continue", {"threadId": 1})["success"])
        self.assertEqual(c.event("exited")["body"]["exitCode"], 0)
        c.event("terminated")
        self.assertIn("14\n", c.output())
        self.assertTrue(c.request("disconnect")["success"])
        self.assertEqual(c.close(), 0)

    def test_no_debug_runs_plainly(self):
        path = write(LOOP)
        c = Client()
        c.request("launch", {"program": path, "noDebug": True})
        c.request("setBreakpoints", {"source": {"path": path}, "breakpoints": [{"line": 9}]})
        c.request("configurationDone")
        self.assertEqual(c.event("exited")["body"]["exitCode"], 0)
        c.event("terminated")
        self.assertEqual(c.events("stopped"), [])
        self.assertEqual(c.output(), "14\n")
        c.request("disconnect")
        self.assertEqual(c.close(), 0)

    def test_no_secret_leaves_through_the_adapter(self):
        run = subprocess.run([BINARY, "run", write(SECRET_HEAD + "secure {\n  @secret let s = mnemonic()\n  print(s)\n}\n")],
                             capture_output=True, text=True, cwd=ROOT, timeout=60)
        self.assertEqual(run.returncode, 0, run.stderr)
        phrase = run.stdout.strip()
        self.assertEqual(len(phrase.split()), 12)
        path = write(SECRET_HEAD + "secure {\n  @secret let s = mnemonic()\n  let y = s + \"!\"\n  print(y)\n"
                     "  @secret let h = key_handle(\"ledger-nano\", \"main\")\n  let z = 1\n  let n = int(s)\n}\n")
        c = Client()
        c.request("launch", {"program": path})
        c.request("setBreakpoints", {"source": {"path": path}, "breakpoints": [{"line": 8}]})
        c.request("configurationDone")
        self.assertEqual(c.event("stopped")["body"]["reason"], "breakpoint")
        values = {v["name"]: v["value"] for v in c.request("variables", {"variablesReference": 1})["body"]["variables"]}
        self.assertEqual(values["s"], "[secret]")
        self.assertEqual(values["y"], "[secret]!")
        self.assertEqual(values["h"], "KeyHandle")
        self.assertEqual(c.request("evaluate", {"expression": "s", "context": "watch"})["body"]["result"], "[secret]")
        self.assertEqual(c.request("evaluate", {"expression": "h"})["body"]["result"], "KeyHandle")
        self.assertFalse(c.request("evaluate", {"expression": "s + \"\""})["success"])
        self.assertIn("[secret]!\n", c.output())
        c.request("continue", {"threadId": 1})
        stop = c.event("stopped")
        self.assertEqual(stop["body"]["reason"], "exception")
        self.assertIn("[secret]", stop["body"]["text"])
        c.request("continue", {"threadId": 1})
        self.assertEqual(c.event("exited")["body"]["exitCode"], 1)
        c.request("disconnect")
        c.close()
        everything = c.raw.decode("utf-8")
        self.assertNotIn(phrase, everything)
        words = phrase.split()
        for a, b in zip(words, words[1:]):
            self.assertNotIn(a + " " + b, everything)

    def test_a_refusal_is_an_exception_stop_then_the_end(self):
        path = write("mode audit\nlet a = 1\nlet b = a - 1\nprint(\"before\")\nprint(a / b)\nprint(\"after\")\n")
        c = Client()
        c.request("launch", {"program": path})
        c.request("configurationDone")
        stop = c.event("stopped")
        self.assertEqual(stop["body"]["reason"], "exception")
        self.assertTrue(stop["body"]["description"].startswith("UOL-RUN-013: "), stop)
        frames = c.request("stackTrace", {"threadId": 1})["body"]["stackFrames"]
        self.assertEqual(frames[0]["line"], 5)
        self.assertEqual(c.request("scopes", {"frameId": frames[0]["id"]})["body"]["scopes"], [])
        self.assertFalse(c.request("evaluate", {"expression": "a"})["success"])
        self.assertIn("before\n", c.output())
        self.assertIn("UOL-RUN-013", "".join(e["body"]["output"] for e in c.events("output")
                                             if e["body"]["category"] == "stderr"))
        c.request("continue", {"threadId": 1})
        self.assertEqual(c.event("exited")["body"]["exitCode"], 1)
        c.event("terminated")
        self.assertNotIn("after", c.output())
        c.request("disconnect")
        self.assertEqual(c.close(), 0)
        # the editor's locale, as for the language server: French adds the meaning
        c = Client(locale="fr-FR")
        c.request("launch", {"program": path})
        c.request("configurationDone")
        text = c.event("stopped")["body"]["text"]
        self.assertIn("UOL-RUN-013", text)
        self.assertGreater(len(text.splitlines()), 1, text)
        c.request("disconnect")
        c.close()

    def test_pause_stops_a_running_program(self):
        path = write("mode audit\nlet i = 0\nwhile i < 100000000 do\n  i = i + 1\nend\nprint(i)\n")
        c = Client()
        c.request("launch", {"program": path})
        c.request("configurationDone")
        time.sleep(0.3)
        self.assertTrue(c.request("pause", {"threadId": 1})["success"])
        self.assertEqual(c.event("stopped")["body"]["reason"], "pause")
        frames = c.request("stackTrace", {"threadId": 1})["body"]["stackFrames"]
        self.assertEqual(frames[0]["line"], 4)
        self.assertTrue(c.request("terminate")["success"])
        c.event("exited")
        c.event("terminated")
        self.assertTrue(c.request("disconnect")["success"])
        self.assertEqual(c.close(), 0)

    def test_malformed_input_and_early_requests_never_crash_it(self):
        c = Client()
        for command in ("stackTrace", "continue", "variables", "evaluate", "configurationDone", "frobnicate", "attach"):
            r = c.request(command, {})
            self.assertFalse(r["success"], r)
            self.assertTrue(r.get("message"), r)
        self.assertFalse(c.request("launch", {"program": "/nonexistent/x.uol"})["success"])
        self.assertFalse(c.request("initialize", {})["success"])
        c.proc.stdin.write(b"Content-Length: 4\r\n\r\nnope")
        c.proc.stdin.flush()
        self.assertIn("not JSON", c.event("output")["body"]["output"])
        self.assertFalse(c.request("pause")["success"])
        c.proc.stdin.write(b"Content-Length: 99999999999999999\r\n\r\n")
        c.proc.stdin.flush()
        self.assertEqual(c.close(), 0)
        self.assertNotIn(b"panicked", c.stderr)

    def test_mutated_sessions_never_crash_it(self):
        """The mutation fuzz of fuzz/parsers.py, on whole sessions: each one ends
        with an exit code of 0 and no panic, and none waits forever."""
        path = write(LOOP)
        requests = [("initialize", {"locale": "fr"}), ("launch", {"program": path, "stopOnEntry": True}),
                    ("setBreakpoints", {"source": {"path": path}, "breakpoints": [{"line": 9}, {"line": 3}]}),
                    ("configurationDone", {}), ("next", {}), ("stepIn", {}), ("stackTrace", {"levels": 2}),
                    ("scopes", {"frameId": 0}), ("variables", {"variablesReference": 2}), ("stepOut", {}),
                    ("evaluate", {"expression": "total"}), ("continue", {}), ("disconnect", {})]
        session = b"".join(frame({"seq": i + 1, "type": "request", "command": c, "arguments": a})
                           for i, (c, a) in enumerate(requests))
        rng = random.Random(7)
        tokens = [b"Content-Length: ", b"\r\n\r\n", b"{", b"}", b"[", b"]", b"null", b'"line"', b"-1",
                  b"18446744073709551616", b'"stepIn"', b'"pause"', b'"request"', b"\xff\xfe"]
        for case in range(60):
            data = bytearray(session)
            for _ in range(rng.randint(1, 8)):
                at = rng.randrange(len(data) + 1)
                choice = rng.random()
                if choice < 0.3 and data:
                    data[min(at, len(data) - 1)] = rng.randrange(256)
                elif choice < 0.6:
                    data[at:at] = rng.choice(tokens)
                else:
                    del data[at:at + rng.randint(1, 40)]
            proc = subprocess.run([BINARY, "dap"], input=bytes(data), capture_output=True, cwd=ROOT, timeout=60)
            self.assertEqual(proc.returncode, 0, (case, bytes(data)[:400], proc.stderr[-400:]))
            self.assertNotIn(b"panicked", proc.stderr, case)


if __name__ == "__main__":
    unittest.main()
