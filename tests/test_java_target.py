"""The Java target (`uol build --target java`) against the interpreter.

The interpreter is the definition. A program the Java target compiles has to
build with `javac` without a warning (`-Xlint:all`) and, run with `java`, print
what `uol run` prints, write the same bytes to stderr when it stops, and exit
with the same status. A program it cannot compile it refuses when it is built,
with the code the Rust target uses for the same thing.

The cases below are the ones where Java's standard library answers differently
from Rust's, which the interpreter is written in: how a Float prints, what a
character of a text is, which whitespace `int()` trims and which digits it
reads, how two texts compare, how Rust quotes a text in a message. Skipped when
there is no JDK on the machine.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import tempfile
import textwrap
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BIN = os.environ.get("UOL_BIN") or os.path.join(ROOT, "target", "debug", "uol")
EXAMPLES = os.path.join(ROOT, "examples")
CODE = re.compile(r"UOL-[A-Z]+-\d{3}")


def java_env():
    """The environment without the JVM's option variables, whose "Picked up" line
    the JVM writes to stderr, which is compared byte for byte here."""
    env = dict(os.environ)
    for name in ("JAVA_TOOL_OPTIONS", "_JAVA_OPTIONS", "JDK_JAVA_OPTIONS"):
        env.pop(name, None)
    return env


def build_and_run(workdir, name, source, javac, java):
    """("refused", codes) when uol build refuses it, else ("ran", process)."""
    out = os.path.join(workdir, name + ".java")
    built = subprocess.run([BIN, "build", source, "--target", "java", "--out", out],
                           capture_output=True, text=True, cwd=ROOT, timeout=120)
    if built.returncode != 0:
        return "refused", CODE.findall(built.stderr)
    classes = os.path.join(workdir, name + ".classes")
    compiled = subprocess.run([javac, "-Xlint:all", "-d", classes, out],
                              capture_output=True, text=True, timeout=300, env=java_env())
    if compiled.returncode != 0 or compiled.stderr.strip():
        raise AssertionError("%s: javac: %s" % (name, compiled.stderr))
    ran = subprocess.run([java, "-cp", classes, "UolProgram"], capture_output=True, timeout=180,
                         env=java_env())
    return "ran", ran


@unittest.skipUnless(os.path.exists(BIN), "build first: cargo build")
@unittest.skipUnless(shutil.which("javac") and shutil.which("java"), "no JDK (javac, java) on this machine")
class JavaTarget(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.javac = shutil.which("javac")
        self.java = shutil.which("java")

    def write(self, name, body):
        path = os.path.join(self.dir, name + ".uol")
        with open(path, "w", encoding="utf-8") as handle:
            handle.write("mode audit\n" + body + "\n")
        return path

    def agrees(self, name, body):
        """The interpreter and the compiled Java: the same stdout, stderr and status."""
        source = self.write(name, body)
        interpreted = subprocess.run([BIN, "run", source], capture_output=True, cwd=ROOT, timeout=120)
        kind, ran = build_and_run(self.dir, name, source, self.javac, self.java)
        self.assertEqual(kind, "ran", "%s: refused at build: %s" % (name, ran))
        self.assertEqual(ran.stdout.decode("utf-8"), interpreted.stdout.decode("utf-8"), name)
        self.assertEqual(ran.stderr.decode("utf-8"), interpreted.stderr.decode("utf-8"), name)
        self.assertEqual(ran.returncode, interpreted.returncode, name)
        return interpreted

    def test_every_example_the_rust_target_compiles_runs_the_same_in_java(self):
        compiled = 0
        sources = [os.path.join(EXAMPLES, n) for n in sorted(os.listdir(EXAMPLES)) if n.endswith(".uol")]
        refused_dir = os.path.join(EXAMPLES, "refused")
        sources += [os.path.join(refused_dir, n) for n in sorted(os.listdir(refused_dir)) if n.endswith(".uol")]
        for source in sources:
            name = os.path.basename(source)[:-4].replace(".", "_")
            rust = subprocess.run([BIN, "build", source, "--target", "rust"], capture_output=True, text=True,
                                  cwd=ROOT, timeout=120)
            kind, ran = build_and_run(self.dir, name, source, self.javac, self.java)
            if kind == "refused":
                self.assertTrue(ran, "%s: refused with no code" % name)
                self.assertNotEqual(rust.returncode, 0, "%s: Rust compiles it, Java refuses it" % name)
                self.assertEqual(ran[0], CODE.findall(rust.stderr)[0], "%s: another code than Rust's" % name)
                continue
            self.assertEqual(rust.returncode, 0, "%s: Java compiles what Rust refuses" % name)
            compiled += 1
            interpreted = subprocess.run([BIN, "run", source], capture_output=True, cwd=ROOT, timeout=120)
            self.assertEqual((ran.returncode, ran.stdout, ran.stderr),
                             (interpreted.returncode, interpreted.stdout, interpreted.stderr), name)
        self.assertGreaterEqual(compiled, 5, "the examples with no chain compile")

    def test_the_java_target_computes_what_the_interpreter_computes(self):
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
            print(-7 / 2)
            print(-7 % 3)
            print(7 % -3)
            print(7.5 % 2)
            print(-7.5 % 2)
            print([1, 2.5, "s", true] + "!")
            let m = {"a": 1, "b": [2, 3], "a": 5}
            print(m)
            print(m["a"])
            print(len(m))
            for k in m do
              print(k + "=" + str(m[k]))
            end
            print(keys(m))
            print(m.b)
            print(m.zzz)
            print(type(m) + type(1.0) + type("") + type(m.zzz) + type([]) + type(true))
            print({"a": 1} == {"a": 1})
            print({"a": 1, "b": 2} == {"b": 2, "a": 1})
            print([1] == [1.0])
            print(1 == 1.0)
            print(range(2, 5))
            print(range(3))
            print(range(5, 2))
            print(range(1.9, 3.2))
            let f: float = 3
            print(f)
            print(not 0)
            print(not "")
            print(0.0 and 1)
            print("" or [0])
            print({"source": "rpc", "provenance": [1, 2, 3], "v": 7})
            print({"source": "rpc", "v": 7})
        """)
        interpreted = self.agrees("compute", body)
        self.assertEqual(interpreted.returncode, 0, interpreted.stderr)

    def test_a_float_prints_as_the_interpreter_prints_it(self):
        # Java's Double.toString writes 1.0E21 and 0.30000000000000004 alike in
        # its own way; the interpreter writes Rust's shortest digits, plainly
        body = textwrap.dedent("""\
            print(0.1 + 0.2)
            print(1000000000000000000000.0)
            print(100000000000000000000000.0)
            print(0.0000001)
            print(0.1 * 0.000001)
            print(-0.0)
            print(0.0 * -1)
            print(0.0)
            print(1.0)
            print(100.0)
            print(-1.5)
            print(2.0 / 3.0)
            print(1.0 / 3.0 * 3.0)
            print(1.0 / 0.0)
            print(-1.0 / 0.0)
            print(0.0 / 0.0)
            print(0.0 / 0.0 == 0.0 / 0.0)
            print(9007199254740993)
            print(9007199254740993 + 0.0)
            print(233115890514796.125)
            print(-965206802723.28125)
            print(1064340232254.15625)
            print(123456789.123456789)
            let x = 1.0
            let k = 0
            while k < 64 do
              x = x * 1024.0
              k = k + 1
            end
            print(x)
            let y = 1.0
            k = 0
            while k < 1080 do
              y = y / 2.0
              k = k + 1
            end
            print(y)
            let z = 1.0
            k = 0
            while k < 1074 do
              z = z / 2.0
              k = k + 1
            end
            print(z)
            print(z * 3)
            print(str(0.5) + "|" + str(-2.25))
            print([0.1, 1.5, -0.0])
            print(int(2.9) + int(-2.9))
            print(int(1.0 / 0.0))
            print(int(0.0 / 0.0))
        """)
        self.agrees("floats", body)

    def test_thousands_of_doubles_print_as_rust_prints_them(self):
        """Random doubles across the whole range, written as plain decimal literals
        that read back as the same double, printed by both."""
        import random
        import struct
        from decimal import Decimal
        rng = random.Random(139)
        values = []
        for k in range(3000):
            if k % 3 == 0:
                bits = rng.getrandbits(64) & 0x7FFFFFFFFFFFFFFF
                if (bits >> 52) == 0x7FF:
                    continue
                value = struct.unpack("<d", struct.pack("<Q", bits))[0]
            elif k % 3 == 1:
                value = rng.random() * 10 ** rng.randint(-8, 22)
            else:
                value = rng.randint(0, 10 ** 9) / 1000.0
            values.append(value)
        lines = []
        for value in values:
            text = format(Decimal(repr(value)), "f")
            if "." not in text:
                text += ".0"
            lines.append("print(%s)" % text)
            lines.append("print(-%s)" % text)
        interpreted = self.agrees("doubles", "\n".join(lines))
        self.assertEqual(interpreted.returncode, 0, interpreted.stderr)

    def test_a_text_is_counted_indexed_and_compared_by_unicode_scalar(self):
        body = textwrap.dedent("""\
            let t = "héllo😀مرحبا"
            print(len(t))
            print(t[1])
            print(t[5])
            print(t[6])
            for c in t do
              print(c)
            end
            print("\uffff" < "😀")
            print("😀" > "\uffff")
            print("abc" < "abd")
            print("ab" < "abc")
            print("" <= "")
            print("Z" < "a")
            print("é" >= "z")
            print(t + 1 + 2.5 + true + [1] + {"k": t})
            print(t[11])
        """)
        interpreted = self.agrees("texts", body)
        self.assertIn("UOL-RUN-004", interpreted.stderr.decode("utf-8"))

    def test_int_reads_what_rusts_parse_reads(self):
        cases = ['" 42 "', '"+7"', '"-0"', '"\u00a07\u2003"', '"\t\n12\r"',
                 '"-9223372036854775808"', '"9223372036854775807"']
        refused = ['""', '"-"', '"+"', '"1_000"', '"\u0663"', '"\u001c5"', '"9223372036854775808"',
                   '"12a"', '"1.5"', '"a\u0301b\u200b\u00e9 \u0007"', '"tab\there \\" quote\\\\"']
        body = "\n".join("print(int(%s))" % c for c in cases)
        self.agrees("int-ok", body)
        for index, case in enumerate(refused):
            interpreted = self.agrees("int-refused-%d" % index, "print(int(%s))" % case)
            self.assertIn("UOL-RUN-010", interpreted.stderr.decode("utf-8"), case)

    def test_an_int_past_64_bits_is_refused_with_the_interpreters_code(self):
        cases = [
            ("add", "let a = 9223372036854775000\nprint(a + 807)\nprint(a + 808)"),
            ("sub", "let a = -9223372036854775000\nprint(a - 808)\nprint(a - 809)"),
            ("mul", "print(-3037000499 * 3037000499)\nprint(3037000500 * 3037000500)"),
            ("div", "let m = -9223372036854775807 - 1\nprint(m % -1)\nprint(m / -1)"),
            ("neg", "let m = -9223372036854775807 - 1\nprint(m)\nprint(-m)"),
        ]
        for name, body in cases:
            interpreted = self.agrees("overflow-" + name, body)
            self.assertEqual(interpreted.returncode, 1, name)
            self.assertIn("UOL-RUN-015", interpreted.stderr.decode("utf-8"), name)

    def test_deep_recursion_is_refused_where_the_interpreter_refuses_it(self):
        down = ("fn down(n: int) -> int\n  if n == 0 then\n    return 0\n  end\n"
                "  return 1 + down(n - 1)\nend\n")
        interpreted = self.agrees("down999", down + "print(down(999))")
        self.assertEqual(interpreted.stdout, b"999\n")
        interpreted = self.agrees("down1000", down + "print(down(5))\nprint(down(1000))")
        self.assertIn("UOL-RUN-016", interpreted.stderr.decode("utf-8"))
        # caught, and the count goes back down so the next call runs
        interpreted = self.agrees("down-caught", down + "try\n  print(down(5000))\ncatch e\n  print(e.code)\nend\n"
                                  "print(down(900))")
        self.assertEqual(interpreted.stdout, b"UOL-RUN-016\n900\n")

    def test_try_catches_the_same_code_and_line_and_lets_the_uncatchable_through(self):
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
            fn early(n)
              for v in [1, 2, 3] do
                try
                  if v == n then
                    return v * 10
                  end
                  if v == 2 then
                    continue
                  end
                  print(v)
                catch e
                  print("never")
                end
              end
              return -1
            end
            print(early(2))
            print(early(7))
            let i = 0
            while i < 3 invariant i < 2 do
              try
                i = i + 1
              catch e
                print("never")
              end
            end
        """)
        interpreted = self.agrees("try", body)
        out = interpreted.stdout.decode("utf-8")
        self.assertIn("UOL-RUN-010 at line 7", out)
        self.assertIn("UOL-RUN-013 at line 3", out)
        self.assertIn("UOL-TYPE-003", out)
        self.assertIn("UOL-LOOP-001", interpreted.stderr.decode("utf-8"))

    def test_scope_jumps_and_names_as_the_interpreter_has_them(self):
        body = textwrap.dedent("""\
            let g = 1
            fn bump()
              g = g + 1
              return g
            end
            print(g + bump() + g)
            if true then
              let g = 100
              print(g)
            end
            print(g)
            for x in [1, 2, 3] do
              if x == 2 then
                break
              end
              print(x)
            end
            fn nothing()
              let a = 1
            end
            print(nothing())
            fn stops()
              break
              print("never")
            end
            print(stops())
            let w = 0
            while w < 5 variant 5 - w do
              w = w + 1
              if w == 2 then
                continue
              end
              print(w)
            end
            print(later(2))
            fn later(n)
              return n
            end
        """)
        interpreted = self.agrees("scope", body)
        self.assertIn("UOL-NAME-004", interpreted.stderr.decode("utf-8"))
        self.agrees("top-return", "print(1)\nreturn 5\nprint(2)")
        self.agrees("top-break", "print(1)\nbreak\nprint(2)")

    def test_a_long_or_deep_expression_runs_in_the_interpreters_order(self):
        sum_ = " + ".join(str(k) for k in range(200))
        nested = "1"
        for k in range(120):
            nested = "(%s * 1 + %d)" % (nested, k % 3)
        body = textwrap.dedent("""\
            fn say(x)
              print("say " + x)
              return x
            end
            print(%s)
            print(%s)
            print(say(1) + say(2) + say(3) + say(4) + say(5) + say(6) + say(7) + say(8) + say(9) + say(10) + say(11) + say(12) + say(13) + say(14) + say(15) + say(16) + say(17) + say(18) + say(19) + say(20) + say(21) + say(22) + say(23) + say(24) + say(25) + say(26) + say(27) + say(28) + say(29) + say(30) + say(31) + say(32) + say(33) + say(34) + say(35) + say(36) + say(37) + say(38) + say(39) + say(40) + say(41) + say(42) + "!")
            print(%s and say("never") and say("never") or say("right") and say("left"))
        """) % (sum_, nested, " + ".join(["0"] * 45) + " + 0 == 1")
        self.agrees("deep", body)
        self.agrees("deep-fail", "print(" + " + ".join(["1"] * 60) + " + \"a\" - 1)")

    def test_every_runtime_refusal_prints_the_interpreters_bytes(self):
        cases = [
            "assert 1 == 2",
            "assert len([1]) == 2",
            "for x in 5 do\n  print(x)\nend",
            'print(-"a")',
            "let xs = [1, 2]\nprint(xs[5])",
            "let xs = [1, 2]\nprint(xs[-1])",
            'let xs = [1, 2]\nprint(xs["a"])',
            "print(len(5))",
            'print(int("abc"))',
            "print(int([1]))",
            "print(keys(5))",
            'print(range("a"))',
            "print(1 / 0)",
            "print(1 % 0)",
            "print(true + 1)",
            'print("a" < 1)',
            "print([1] < [2])",
            "for i in range(0, 1000001) do\n  print(i)\nend",
            "print(range(-9223372036854775807 - 1, 9223372036854775807))",
            "let i = 0\nwhile i < 3 variant \"x\" do\n  i = i + 1\nend",
            "let i = 0\nwhile i < 3 variant 5 do\n  i = i + 1\nend",
            "let i = 0\nwhile i < 3 invariant i < 0 do\n  i = i + 1\nend",
        ]
        for index, body in enumerate(cases):
            interpreted = self.agrees("refusal-%d" % index, body)
            self.assertEqual(interpreted.returncode, 1, body)

    def test_declared_types_refuse_with_the_interpreters_messages(self):
        cases = [
            'let h: Hash = "abc"',
            'let h: GenesisHash = 12',
            'let f: Finality = "final"',
            'let f: Finality = "confirmed(0)"',
            'let f: Finality = "confirmed(1234567890123456789)"',
            'let n: Network = "moon"',
            'let a: Amount = -1',
            'let a: Amount = 1.5',
            'let a: Amount = "1.2.3"',
            'let c: ChainId = "eth-moon"',
            'let r: FeeRate = 5',
            'let r: FeeRate = {"value": 1, "unit": "sat"}',
            'let r: FeeRate = {"value": -1, "unit": "sat/vB"}',
            'let r: FeeRate = {"value": 1.5, "unit": "wei/gas"}',
            'let s: Signature = "sig"',
            'let s: Signature = {"signed_locally": true, "raw_tx": "0xzz"}',
            'let s: Signature = {"signed_locally": true, "psbt": "abc"}',
            'let s: Signature = {"scheme": "eip712", "signature": "0x12"}',
            'let s: Signature = {"scheme": "bip137", "signature": "x="}',
            'let s: Signature = {"nothing": 1}',
            'let n: int = "1"',
            'let b: bool = 1',
            'let l: list = {"a": 1}',
            'fn f(x: str) -> int\n  return x\nend\nprint(f("a"))',
            'fn f(x: str) -> int\n  return 1\nend\nprint(f(2))',
            'fn f() -> Amount\n  let x = 1\nend\nprint(f())',
            'let m: map = {}\nm = [1]',
        ]
        for index, body in enumerate(cases):
            interpreted = self.agrees("typed-%d" % index, body + "\nprint(\"never\")")
            self.assertIn("UOL-TYPE-003", interpreted.stderr.decode("utf-8"), body)
        fits = textwrap.dedent("""\
            let h: Hash = "0x0000000000000000000000000000000000000000000000000000000000000001"
            let f: Finality = "confirmed(18)"
            let a: Amount = "0.5"
            let r: FeeRate = {"value": 2.5, "unit": "sat/vB"}
            let w: FeeRate = {"value": "30", "unit": "lamports/signature"}
            let s: Signature = {"signed_locally": true, "raw_tx": "AQID", "encoding": "base64"}
            let p: Signature = {"signed_locally": true, "psbt": "cHNidP8BAA=="}
            let x: float = 2
            print([h, f, a, r, w, s, p, x])
        """)
        self.agrees("typed-fits", fits)

    def test_a_secret_is_never_repeated_in_a_refusal(self):
        body = '@secret let s = "correct horse battery"\nprint(len(s))\nprint(int(s))'
        source = self.write("secret", body)
        checked = subprocess.run([BIN, "check", source], capture_output=True, text=True, cwd=ROOT, timeout=60)
        if checked.returncode != 0:
            self.skipTest("@secret outside a secure zone is refused here: %s" % checked.stderr.strip())
        interpreted = self.agrees("secret", body)
        self.assertNotIn("horse", interpreted.stderr.decode("utf-8"))

    def test_what_the_java_target_cannot_compile_is_refused_by_the_rust_targets_code(self):
        refused = [
            ("node eth = rpc(\"http://127.0.0.1:8545\") chain \"eth-devnet\" network \"devnet\"\nprint(1)",
             "UOL-CODEGEN-001"),
            ("print(lookalike(\"a\", [\"b\"]))", "UOL-CODEGEN-002"),
            ("agent a() budget 5\n  return 1\nend\nprint(1)", "UOL-CODEGEN-003"),
            ("secure {\n  print(1)\n}", "UOL-CODEGEN-004"),
            ("budget \"eth-devnet\" 1000\nprint(1)", "UOL-CODEGEN-006"),
            ("let a: Address[btc-regtest] = \"x\"\nprint(a)", "UOL-CODEGEN-036"),
        ]
        for body, code in refused:
            source = self.write("refused", body)
            for target in ("java", "rust"):
                built = subprocess.run([BIN, "build", source, "--target", target],
                                       capture_output=True, text=True, cwd=ROOT, timeout=120)
                self.assertNotEqual(built.returncode, 0, (target, body))
                self.assertEqual(CODE.findall(built.stderr)[:1], [code], (target, built.stderr))

    def test_a_long_program_is_spread_over_methods_the_jvm_can_hold(self):
        body = "let n = 0\n" + "n = n + 1\nprint(n * 2 + 0.5)\n" * 3000 + "print(n)"
        interpreted = self.agrees("long", body)
        self.assertTrue(interpreted.stdout.endswith(b"3000\n"))

    def test_kotlin_and_swift_stay_refused_by_name(self):
        source = self.write("named", "print(1)")
        for target, code in (("kotlin", "UOL-CODEGEN-030"), ("swift", "UOL-CODEGEN-031")):
            built = subprocess.run([BIN, "build", source, "--target", target],
                                   capture_output=True, text=True, cwd=ROOT, timeout=60)
            self.assertNotEqual(built.returncode, 0, target)
            self.assertIn(code, built.stderr, target)


if __name__ == "__main__":
    unittest.main()
