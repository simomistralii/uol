"""A small deterministic program generator for the differential sweep.

The fragment is the part of the language with no chain, no key and no socket, so
every generated program runs in all three targets: the interpreter, the C binary
and node. Programs are built from a seeded random source, terminate by
construction (loops have a literal bound, there is no recursion and no input), and
print as they go, so a divergence shows up in the output and not only at the end.
"""

from __future__ import annotations

import random

INTS = ["0", "1", "2", "3", "7", "-1", "10", "100"]
FLOATS = ["0.5", "1.5", "2.0", "-0.25", "3.75"]
STRS = ['"a"', '"bc"', '"hello"', '""']
WORDS = ["alpha", "beta", "gamma"]
SAFE_DIVISORS = ["1", "2", "3", "7"]


def int_expr(rng: random.Random, names: list[str]) -> str:
    left = rng.choice(INTS + names) if names else rng.choice(INTS)
    op = rng.choice(["+", "-", "*", "/", "%"])
    right = rng.choice(SAFE_DIVISORS) if op in ("/", "%") else rng.choice(INTS + names if names else INTS)
    return "(%s %s %s)" % (left, op, right)


def program(rng: random.Random) -> str:
    """One program, as source text."""
    lines = ["mode audit"]
    ints: list[str] = []
    for index in range(rng.randint(1, 3)):
        name = "n%d" % index
        lines.append("let %s = %s" % (name, rng.choice(INTS)))
        ints.append(name)
    for _ in range(rng.randint(1, 3)):
        shape = rng.choice(["print", "assign", "if", "while", "list", "str", "float", "unused",
                            "fn", "for", "fdiv", "map", "conv", "logic", "strcmp", "nested"])
        if shape == "print":
            lines.append("print(%s)" % int_expr(rng, ints))
        elif shape == "assign":
            lines.append("%s = %s" % (rng.choice(ints), int_expr(rng, ints)))
        elif shape == "unused":
            lines.append("let spare%d = %s" % (rng.randint(0, 99), rng.choice(INTS)))
        elif shape == "if":
            lines.append("if %s %s %s then" % (rng.choice(ints), rng.choice(["<", ">", "==", "!="]),
                                               rng.choice(INTS)))
            lines.append("  print(%s)" % int_expr(rng, ints))
            lines.append("else")
            lines.append("  print(%s)" % rng.choice(INTS))
            lines.append("end")
        elif shape == "while":
            name = "w%d" % rng.randint(0, 99)
            limit = rng.randint(1, 4)
            lines.append("let %s = 0" % name)
            lines.append("while %s < %d invariant %s <= %d variant %d - %s do"
                         % (name, limit, name, limit, limit, name))
            lines.append("  %s = %s + 1" % (name, name))
            if rng.random() < 0.4:
                lines.append("  if %s == 1 then" % name)
                lines.append("    continue")
                lines.append("  end")
            lines.append("end")
            lines.append("print(%s)" % name)
        elif shape == "list":
            name = "xs%d" % rng.randint(0, 99)
            items = ", ".join(rng.choice(INTS) for _ in range(rng.randint(1, 3)))
            lines.append("let %s = [%s]" % (name, items))
            lines.append("print(len(%s))" % name)
            lines.append("print(%s[%d])" % (name, rng.randrange(0, 2)))
        elif shape == "str":
            word = rng.choice(WORDS)
            lines.append('print("%s: " + %s)' % (word, rng.choice(STRS)))
            lines.append('print(len("%s"))' % word)
        elif shape == "float":
            lines.append("print(%s + %s)" % (rng.choice(FLOATS), rng.choice(FLOATS)))
            lines.append("print(%s * %s)" % (rng.choice(FLOATS), rng.choice(INTS)))
        elif shape == "fdiv":
            lines.append("print(%s / %s)" % (rng.choice(FLOATS), rng.choice(["2.0", "3.0", "0.5"])))
        elif shape == "fn":
            # a function with a parameter and an early return, called from the body
            name = "f%d" % rng.randint(0, 99)
            lines.append("fn %s(x: int) -> int" % name)
            lines.append("  if x < 0 then")
            lines.append("    return 0")
            lines.append("  end")
            lines.append("  return x * %s" % rng.choice(["2", "3", "1"]))
            lines.append("end")
            lines.append("print(%s(%s))" % (name, rng.choice(INTS + ints if ints else INTS)))
        elif shape == "for":
            name = "ys%d" % rng.randint(0, 99)
            items = ", ".join(rng.choice(INTS) for _ in range(rng.randint(1, 4)))
            lines.append("let %s = [%s]" % (name, items))
            lines.append("for item in %s do" % name)
            lines.append("  print(item)")
            if rng.random() < 0.4:
                lines.append("  if item == 0 then")
                lines.append("    break")
                lines.append("  end")
            lines.append("end")
        elif shape == "map":
            # C refuses maps on purpose (UOL-CODEGEN-022), which the harness accepts
            # as long as it names the code; the interpreter and JavaScript must agree
            key = rng.choice(["a", "b", "c"])
            lines.append('let m%d = {"%s": %s}' % (rng.randint(0, 99), key, rng.choice(INTS)))
            name = "m%d" % rng.randint(0, 99)
            lines.append('let %s = {"%s": %s}' % (name, key, rng.choice(INTS)))
            lines.append('print(%s["%s"])' % (name, key))
            lines.append("print(keys(%s))" % name)
        elif shape == "conv":
            lines.append("print(str(%s))" % int_expr(rng, ints))
            lines.append("print(type(%s))" % rng.choice(INTS + STRS))
            lines.append('print(int("%s"))' % rng.choice(["0", "7", "-3"]))
        elif shape == "logic":
            lines.append("print(%s %s %s)" % (rng.choice(ints), rng.choice(["<", ">", "=="]),
                                              rng.choice(INTS)))
            lines.append("print(not (%s == %s))" % (rng.choice(ints), rng.choice(INTS)))
            lines.append("print((%s > 1) and (%s < 5))" % (rng.choice(ints), rng.choice(ints)))
        elif shape == "strcmp":
            a, b = rng.choice(WORDS), rng.choice(WORDS)
            lines.append('print("%s" == "%s")' % (a, b))
            lines.append('print("%s" < "%s")' % (a, b))
        elif shape == "nested":
            lines.append("if %s > %s then" % (rng.choice(ints), rng.choice(INTS)))
            lines.append("  if %s == %s then" % (rng.choice(ints), rng.choice(INTS)))
            lines.append("    print(1)")
            lines.append("  else")
            lines.append("    print(2)")
            lines.append("  end")
            lines.append("else")
            lines.append("  print(3)")
            lines.append("end")
        else:
            lines.append("print(%s + %s)" % (rng.choice(FLOATS), rng.choice(FLOATS)))
    return "\n".join(lines) + "\n"
