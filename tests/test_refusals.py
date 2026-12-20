"""The refusal index has to name exactly the codes the repository names.

The index is generated from a fixed list of directories. A code first raised
somewhere else - a binding, an example, a test fixture - would never reach it,
and the page would go on claiming to list every way UOL says no. The other
direction matters as much: a page that names a code nothing raises is a promise
the compiler does not keep.

The codes the fixtures use are built at run time rather than typed, because the
scan this file tests reads the whole repository: a literal code of the sort the index does not know in a
test would itself be a code the index does not know.
"""

from __future__ import annotations

import importlib.util
import os
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def load():
    spec = importlib.util.spec_from_file_location("refusals", os.path.join(ROOT, "tools", "refusals.py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def code(group: str, number: int) -> str:
    """A code that exists only while this test runs."""
    return "UOL-%s-%03d" % (group, number)


def tree(files: dict[str, str]) -> str:
    root = tempfile.mkdtemp()
    for rel, text in files.items():
        path = os.path.join(root, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(text)
    return root


class Drift(unittest.TestCase):
    def setUp(self):
        self.refusals = load()

    def test_the_repository_and_the_index_name_the_same_codes(self):
        entries = self.refusals.rows()
        self.assertEqual(self.refusals.drift(entries), [])

    def test_a_code_raised_outside_the_indexed_directories_is_caught(self):
        root = tree({
            "crates/uol-core/src/lib.rs": 'refuse("%s", "a real one");' % code("REAL", 1),
            "bindings/js/index.js": 'throw new Error("%s: only the binding raises this");' % code("BIND", 900),
            "docs/refusals.md": "",
        })
        problems = self.refusals.drift([(code("REAL", 1), "crates/uol-core/src/lib.rs", "a real one")], root)
        self.assertTrue(problems, "a code in a binding has to be reported")
        self.assertIn(code("BIND", 900), problems[0])
        self.assertIn("bindings/js/index.js", problems[0])

    def test_a_page_naming_a_code_nothing_raises_is_caught(self):
        root = tree({
            "crates/uol-core/src/lib.rs": 'refuse("%s", "a real one");' % code("REAL", 1),
            "docs/limits.md": "refused with `%s`, not silently skipped" % code("GHOST", 7),
            "docs/refusals.md": "",
        })
        problems = self.refusals.drift([(code("REAL", 1), "crates/uol-core/src/lib.rs", "a real one")], root)
        self.assertTrue(problems)
        self.assertTrue(any(code("GHOST", 7) in problem for problem in problems), problems)

    def test_an_index_row_nothing_mentions_is_caught(self):
        root = tree({"crates/uol-core/src/lib.rs": "", "docs/refusals.md": ""})
        problems = self.refusals.drift([(code("DEAD", 1), "crates/uol-core/src/lib.rs", "gone")], root)
        self.assertTrue(problems)
        self.assertIn(code("DEAD", 1), problems[0])


if __name__ == "__main__":
    unittest.main()
