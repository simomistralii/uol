"""The guide must describe the commands the binary actually has.

Documentation drifts by omission: a command is added, the table is not, and a
reader concludes the feature does not exist. This reads the command dispatch out of
the CLI source and requires every command to appear in the guide's table.
"""

import os
import re
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MAIN = os.path.join(ROOT, "crates", "uol-cli", "src", "main.rs")
GUIDE = os.path.join(ROOT, "docs", "guide.md")


def commands_in_cli():
    text = open(MAIN, encoding="utf-8").read()
    return sorted(set(re.findall(r'"([a-z]+)" => cmd_', text)))


def commands_in_guide():
    text = open(GUIDE, encoding="utf-8").read()
    return set(re.findall(r"`uol ([a-z]+)", text))


class GuideMatchesTheBinary(unittest.TestCase):
    def test_every_command_is_in_the_guide(self):
        missing = [c for c in commands_in_cli() if c not in commands_in_guide()]
        self.assertEqual(missing, [], "commands the guide never mentions: %s" % missing)

    def test_the_guide_does_not_document_a_command_that_does_not_exist(self):
        known = set(commands_in_cli())
        invented = sorted(c for c in commands_in_guide() if c not in known)
        self.assertEqual(invented, [], "the guide documents commands the binary does not have: %s" % invented)


if __name__ == "__main__":
    unittest.main()
