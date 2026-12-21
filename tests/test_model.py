"""ask(): a local model's answer, through the OpenAI-style chat completions API.

A small HTTP server on loopback plays the model here.
"""

import json
import os
import sys
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "sidecar"))

import uol_model as m  # noqa: E402


class Model(BaseHTTPRequestHandler):
    seen = []
    reply = None

    def log_message(self, *args):
        pass

    def do_POST(self):  # noqa: N802
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        Model.seen.append((self.path, body))
        if Model.reply is not None:
            out = Model.reply if isinstance(Model.reply, bytes) else json.dumps(Model.reply).encode()
        else:
            out = json.dumps({"model": "tiny", "choices": [{"finish_reason": "stop", "message": {
                "content": "echo: " + body["messages"][-1]["content"]}}],
                "usage": {"prompt_tokens": 3, "completion_tokens": 4}}).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(out)))
        self.end_headers()
        self.wfile.write(out)


def code(fn, *args):
    try:
        fn(*args)
    except ValueError as exc:
        return str(exc).split(":")[0]
    return None


class Ask(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv = ThreadingHTTPServer(("127.0.0.1", 0), Model)
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()
        cls.url = "http://127.0.0.1:%d" % cls.srv.server_address[1]

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()

    def setUp(self):
        Model.seen.clear()
        Model.reply = None

    def test_the_prompt_goes_to_the_model_and_its_answer_comes_back_marked(self):
        out = m.ask(self.url, "hello there", {"model": "llama3.2", "system": "be brief", "max_tokens": 16})
        self.assertEqual((out["text"], out["served_by"], out["untrusted"], out["local"]),
                         ("echo: hello there", "tiny", True, True))
        self.assertEqual(out["tokens"], {"prompt_tokens": 3, "completion_tokens": 4})
        path, body = Model.seen[0]
        self.assertEqual(path, "/v1/chat/completions")
        self.assertEqual((body["model"], body["max_tokens"], body["temperature"], body["stream"]), ("llama3.2", 16, 0, False))
        self.assertEqual(body["messages"], [{"role": "system", "content": "be brief"},
                                            {"role": "user", "content": "hello there"}])

    def test_only_this_machine_is_asked(self):
        for url in ("http://10.0.0.5:11434", "https://api.example.com", "http://user:pw@127.0.0.1:1", "ftp://127.0.0.1"):
            self.assertEqual(code(m.ask, url, "x"), "UOL-MODEL-001", url)
        self.assertEqual(Model.seen, [])

    def test_bad_prompts_and_options_are_refused_before_asking(self):
        for prompt, opts in (("", {}), ("x" * (m.MAX_PROMPT + 1), {}), ("x", {"max_tokens": 0}),
                             ("x", {"max_tokens": 5000}), ("x", {"temperature": 3}), ("x", {"model": ""}),
                             ("x", {"timeout": True}), ("x", {"system": 5})):
            self.assertEqual(code(m.ask, self.url, prompt, opts), "UOL-MODEL-003", opts)
        self.assertEqual(Model.seen, [])

    def test_an_answer_that_is_not_a_chat_completion_is_refused(self):
        for reply in ({"choices": []}, {"choices": [{"message": {"content": 5}}]}, b"not json", {"error": "x"}):
            Model.reply = reply
            self.assertEqual(code(m.ask, self.url, "x"), "UOL-MODEL-004", reply)

    def test_a_model_that_is_not_there_is_named(self):
        self.assertEqual(code(m.ask, "http://127.0.0.1:9", "x", {"timeout": 2}), "UOL-MODEL-004")


if __name__ == "__main__":
    unittest.main()
