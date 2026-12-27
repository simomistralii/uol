"""The language server: diagnostics, formatting and hover over stdio.

The tests speak the real protocol (Content-Length framing, JSON-RPC) to the real
binary, because a language server that only works through its own API is not a
language server.
"""

import json
import os
import subprocess
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BIN = os.environ.get("UOL_BIN") or os.path.join(ROOT, "target", "debug", "uol")


class LspClient:
    def __init__(self):
        self.proc = subprocess.Popen([BIN, "lsp"], stdin=subprocess.PIPE, stdout=subprocess.PIPE)
        self.next_id = 1

    def send(self, msg):
        body = json.dumps(msg).encode()
        self.proc.stdin.write(b"Content-Length: %d\r\n\r\n" % len(body) + body)
        self.proc.stdin.flush()

    def recv(self):
        headers = b""
        while not headers.endswith(b"\r\n\r\n"):
            byte = self.proc.stdout.read(1)
            if not byte:
                return None
            headers += byte
        length = int(
            [l for l in headers.decode().splitlines() if l.lower().startswith("content-length")][0].split(":")[1]
        )
        return json.loads(self.proc.stdout.read(length))

    def request(self, method, params):
        rid = self.next_id
        self.next_id += 1
        self.send({"jsonrpc": "2.0", "id": rid, "method": method, "params": params})
        return self.recv()

    def notify(self, method, params):
        self.send({"jsonrpc": "2.0", "method": method, "params": params})

    def close(self):
        try:
            self.request("shutdown", {})
            self.notify("exit", {})
            self.proc.wait(timeout=5)
        except Exception:  # noqa: BLE001
            self.proc.kill()


URI = "file:///tmp/lsp-test.uol"


@unittest.skipUnless(os.path.exists(BIN), "build first: cargo build")
class LspTests(unittest.TestCase):
    def setUp(self):
        self.client = LspClient()
        caps = self.client.request("initialize", {"capabilities": {}})["result"]["capabilities"]
        self.caps = caps

    def tearDown(self):
        self.client.close()

    def open(self, text):
        self.client.notify(
            "textDocument/didOpen",
            {"textDocument": {"uri": URI, "languageId": "uol", "version": 1, "text": text}},
        )
        return self.client.recv()

    def change(self, text, version=2):
        self.client.notify(
            "textDocument/didChange",
            {"textDocument": {"uri": URI, "version": version}, "contentChanges": [{"text": text}]},
        )
        return self.client.recv()

    def test_capabilities(self):
        self.assertEqual(self.caps["textDocumentSync"], 1, "the server does full sync, not incremental")
        self.assertTrue(self.caps["documentFormattingProvider"])
        self.assertTrue(self.caps["hoverProvider"])

    def test_a_broken_file_publishes_a_diagnostic(self):
        note = self.open("mode read\nlet x = \n")
        self.assertEqual(note["method"], "textDocument/publishDiagnostics")
        diags = note["params"]["diagnostics"]
        self.assertEqual(len(diags), 1)
        self.assertTrue(diags[0]["code"].startswith("UOL-"), diags)
        self.assertEqual(diags[0]["range"]["start"]["line"], 2)  # the error is at end of file

    def test_fixing_the_file_clears_the_diagnostic(self):
        self.open("mode read\nlet x = \n")
        note = self.change("mode read\nlet x = 1\nprint(x)\n")
        self.assertEqual(note["params"]["diagnostics"], [])

    def test_a_semantic_refusal_is_published(self):
        note = self.open("mode read\nlet x = 1\n")
        # a program with no mode is refused by the semantic pass, not the parser
        note = self.change("let x = 1\n")
        self.assertTrue(note["params"]["diagnostics"])
        self.assertEqual(note["params"]["diagnostics"][0]["code"], "UOL-MODE-001")

    def test_formatting_returns_one_edit(self):
        # deliberately not canonical: no indentation inside the block
        self.open("mode read\nif 1 == 1 then\nprint(1)\nend\n")
        edits = self.client.request("textDocument/formatting", {"textDocument": {"uri": URI}, "options": {}})["result"]
        self.assertEqual(len(edits), 1)
        self.assertEqual(edits[0]["range"]["start"], {"line": 0, "character": 0})
        self.assertIn("  print(1)", edits[0]["newText"])

    def test_formatting_keeps_the_source_language(self):
        french = "mode read\nsoit x = 1\nsi x == 1 alors\n    afficher(x)\nfin\n"
        self.open(french)
        edits = self.client.request("textDocument/formatting", {"textDocument": {"uri": URI}, "options": {}})["result"]
        self.assertEqual(len(edits), 1)
        self.assertIn("soit x = 1", edits[0]["newText"])
        self.assertIn("afficher(x)", edits[0]["newText"])
        self.assertIn("  afficher(x)", edits[0]["newText"], "the indentation should be canonical")

    def test_hover_names_the_keyword_in_every_surface(self):
        self.open("mode read\nlet x = 1\n")
        hover = self.client.request(
            "textDocument/hover", {"textDocument": {"uri": URI}, "position": {"line": 0, "character": 1}}
        )["result"]
        self.assertIn("MODE", hover["contents"]["value"])
        self.assertIn("mode", hover["contents"]["value"])

    def test_a_french_document_is_told_its_refusal_in_french(self):
        note = self.open("soit x = 1\nafficher(x)\n")
        diag = note["params"]["diagnostics"][0]
        self.assertEqual(diag["code"], "UOL-MODE-001")
        # the English detail stays, the meaning follows in French
        first, meaning = diag["message"].split("\n", 1)
        self.assertIn("mode", first)
        self.assertIn("Le programme ne déclare pas de mode", meaning)

    def test_an_arabic_document_is_told_its_refusal_in_arabic(self):
        note = self.open("ليكن x = 1\nاطبع(x)\n")
        diag = note["params"]["diagnostics"][0]
        self.assertEqual(diag["code"], "UOL-MODE-001")
        self.assertRegex(diag["message"].split("\n", 1)[1], "[\u0600-\u06FF]")

    def test_an_english_document_follows_the_editors_locale(self):
        self.assertNotIn("\n", self.open("let x = 1\n")["params"]["diagnostics"][0]["message"])
        french_editor = LspClient()
        try:
            french_editor.request("initialize", {"capabilities": {}, "locale": "fr-FR"})
            french_editor.notify("textDocument/didOpen",
                                 {"textDocument": {"uri": URI, "languageId": "uol", "version": 1, "text": "let x = 1\n"}})
            diag = french_editor.recv()["params"]["diagnostics"][0]
            self.assertIn("Le programme ne déclare pas de mode", diag["message"])
            hover = french_editor.request(
                "textDocument/hover", {"textDocument": {"uri": URI}, "position": {"line": 0, "character": 1}}
            )["result"]
            self.assertIn("le même mot-clé dans chaque langue", hover["contents"]["value"])
        finally:
            french_editor.close()

    def test_hover_on_plain_code_is_empty(self):
        self.open("mode read\nlet x = 1\n")
        hover = self.client.request(
            "textDocument/hover", {"textDocument": {"uri": URI}, "position": {"line": 1, "character": 12}}
        )["result"]
        self.assertIsNone(hover)

    def test_an_unknown_method_is_an_error_not_a_crash(self):
        reply = self.client.request("textDocument/nonsense", {})
        self.assertEqual(reply["error"]["code"], -32601)
        # the server still answers afterwards
        self.assertIn("result", self.client.request("initialize", {"capabilities": {}}))


@unittest.skipUnless(os.path.exists(BIN), "build first: cargo build")
class FramingTests(unittest.TestCase):
    """The Content-Length a client sends is its word, not an allocation size.

    `vec![0; len]` with the client's length aborted the server ("memory
    allocation of 461168601842738790 bytes failed"); tools/covfuzz.py found it,
    and the minimised input is fuzz/crashes/lsp/."""

    def session(self, data: bytes):
        proc = subprocess.run([BIN, "lsp"], input=data, capture_output=True, timeout=30)
        return proc

    def test_a_huge_content_length_ends_the_session_without_an_abort(self):
        for length in (b"461168601842738790", b"18446744073709551615", b"%d" % ((32 << 20) + 1)):
            proc = self.session(b"Content-Length: " + length + b"\r\n\r\n{}")
            self.assertEqual(proc.returncode, 0, (length, proc.stderr[-300:]))
            self.assertNotIn(b"memory allocation", proc.stderr)

    def test_a_length_longer_than_the_body_is_not_read(self):
        proc = self.session(b"Content-Length: 1000\r\n\r\n{\"jsonrpc\": \"2.0\"}")
        self.assertEqual(proc.returncode, 0, proc.stderr[-300:])
        self.assertEqual(proc.stdout, b"")

    def test_the_minimised_input_from_the_fuzzer_still_passes(self):
        d = os.path.join(ROOT, "fuzz", "crashes", "lsp")
        names = sorted(n for n in os.listdir(d) if not n.endswith(".txt")) if os.path.isdir(d) else []
        self.assertTrue(names, "fuzz/crashes/lsp/ holds the input the fuzzer found")
        for name in names:
            with open(os.path.join(d, name), "rb") as fh:
                proc = self.session(fh.read())
            self.assertEqual(proc.returncode, 0, (name, proc.stderr[-300:]))


if __name__ == "__main__":
    unittest.main()
