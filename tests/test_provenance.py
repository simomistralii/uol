"""docs/PROVENANCE.md claims a proof per chain; every claim must point at a test.

The page decides what "proven" means everywhere else in the repository, and it is
written by the same hands that wrote the code. This test is what stops it becoming
a green table: each row names a test, that test must exist, and a row that says a
proof does not run in CI must name a binary the suite really skips on.
"""

import os
import re
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DOC = os.path.join(ROOT, "docs", "PROVENANCE.md")
TESTS = os.path.join(ROOT, "tests")

#: the binaries whose absence skips a real-node proof
OPTIONAL = ("bitcoind", "anvil", "solana-test-validator")


def table_rows():
    """The chain table's rows, as dicts keyed by column name."""
    lines = open(DOC, encoding="utf-8").read().splitlines()
    start = next(i for i, line in enumerate(lines) if line.startswith("| chain |"))
    header = [c.strip() for c in lines[start].strip().strip("|").split("|")]
    rows = []
    for line in lines[start + 2:]:
        if not line.startswith("|"):
            break
        cells = [c.strip() for c in line.strip().strip("|").split("|")]
        rows.append(dict(zip(header, cells)))
    return header, rows


def suite_sources():
    sources = {}
    for name in sorted(os.listdir(TESTS)):
        if name.endswith(".py"):
            sources[name[:-3]] = open(os.path.join(TESTS, name), encoding="utf-8").read()
    return sources


class ProvenanceClaims(unittest.TestCase):
    def setUp(self):
        self.header, self.rows = table_rows()
        self.sources = suite_sources()

    def test_the_table_has_the_columns_that_make_it_checkable(self):
        for column in ("chain", "proven by", "in CI"):
            self.assertIn(column, self.header, "PROVENANCE.md has no %r column" % column)

    def test_every_row_names_a_test_that_exists(self):
        for row in self.rows:
            named = re.findall(r"`(test_[a-z0-9_]+\.[A-Za-z]+\.[a-z_]+)`", row["proven by"])
            self.assertTrue(named, "%s names no test: %r" % (row["chain"], row["proven by"]))
            for dotted in named:
                module, klass, method = dotted.split(".")
                self.assertIn(module, self.sources, "%s names a missing module %r" % (row["chain"], module))
                source = self.sources[module]
                self.assertIn("class %s(" % klass, source,
                              "%s names a missing class %r" % (row["chain"], klass))
                self.assertIn("def %s(" % method, source,
                              "%s names a missing test %r" % (row["chain"], method))

    def test_a_row_that_does_not_run_in_ci_names_a_binary_the_suite_skips_on(self):
        checked = 0
        for row in self.rows:
            cell = row["in CI"]
            if cell == "yes":
                continue
            match = re.match(r"^no: needs `([a-z0-9-]+)`$", cell)
            self.assertIsNotNone(match, "%s has an unreadable CI cell: %r" % (row["chain"], cell))
            binary = match.group(1)
            self.assertIn(binary, OPTIONAL, "%s says it needs an unknown binary %r" % (row["chain"], binary))
            # the named test must really be skipped when that binary is absent
            dotted = re.search(r"`(test_[a-z0-9_]+\.[A-Za-z]+\.[a-z_]+)`", row["proven by"]).group(1)
            module = dotted.split(".")[0]
            source = self.sources[module]
            self.assertRegex(source, r"(?s)skip(?:Test|Unless)\(.*?%s" % re.escape(binary),
                             "%s says the proof needs %s, but %s does not skip on it"
                             % (row["chain"], binary, module))
            checked += 1
        self.assertGreater(checked, 0, "no row reports a proof that runs outside CI; is the column real?")

    def test_every_chain_row_states_something_about_ci(self):
        for row in self.rows:
            self.assertTrue(row["in CI"].strip(), "%s has an empty CI cell" % row["chain"])
            self.assertTrue(row["proven by"].strip(), "%s has an empty proof cell" % row["chain"])

    def test_a_real_node_claim_says_so_in_words(self):
        for row in self.rows:
            if "real node" in row["proven by"]:
                self.assertIn("no: needs", row["in CI"],
                              "%s claims a real node and CI at once; no CI runner here has one" % row["chain"])


if __name__ == "__main__":
    unittest.main()
