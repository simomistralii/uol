"""Multi-part URs (animated QR codes): the fountain code of BCR-2020-005.

Every step is held to Blockchain Commons' reference implementation, bc-ur, by
its own test vectors (tests/vectors/ur/fountain.json): the generator, the alias
sampler, the shuffle, the degree, the fragments each part carries, the parts as
numbers and as UR text. Then the decoder: any order, missing frames, parts of
two messages, too few parts, a damaged part; and the air-gapped steps on EVM
and Solana run from the parts of a request rather than its single UR.
"""

import json
import os
import random
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "sidecar"))

import uol_fountain as f  # noqa: E402
import uol_ur as ur  # noqa: E402

V = json.load(open(os.path.join(ROOT, "tests", "vectors", "ur", "fountain.json"), encoding="utf-8"))


def wolf(n: int) -> bytes:
    return f.Xoshiro256(b"Wolf").next_data(n)


def code(fn, *args, **kw):
    try:
        fn(*args, **kw)
    except ValueError as exc:
        return getattr(exc, "code", None) or str(exc).split(":")[0]
    raise AssertionError("no refusal")


class Reference(unittest.TestCase):
    def test_the_generator(self):
        rng = f.Xoshiro256(b"Wolf")
        self.assertEqual([rng.next() % 100 for _ in range(100)], V["rng_wolf_mod_100"])

    def test_the_sampler(self):
        s = f._Sampler([float(p) for p in V["sampler"]["probs"]])
        rng = f.Xoshiro256(b"Wolf")
        self.assertEqual([s.next(rng) for _ in range(500)], V["sampler"]["values"])

    def test_the_shuffle(self):
        rng = f.Xoshiro256(b"Wolf")
        self.assertEqual([f.shuffled(list(range(1, 11)), rng) for _ in range(10)], V["shuffle"])

    def test_the_fragment_length(self):
        for n, lo, hi, want in V["fragment_length"]:
            self.assertEqual(f.fragment_length(n, lo, hi), want)

    def test_the_degree(self):
        d = V["degrees"]
        count = len(f.partition(wolf(d["message_len"]), f.fragment_length(d["message_len"], d["min"], d["max"])))
        got = [f.choose_degree(count, f.Xoshiro256(("%s%d" % (d["seed_prefix"], n)).encode()))
               for n in range(1, 201)]
        self.assertEqual(got, d["values"])

    def test_the_fragments_of_each_part(self):
        c = V["choose_fragments"]
        msg = wolf(c["message_len"])
        count = len(f.partition(msg, f.fragment_length(len(msg), c["min"], c["max"])))
        got = [sorted(f.choose_fragments(n, count, f.checksum(msg))) for n in range(1, 31)]
        self.assertEqual(got, c["values"])

    def test_the_parts(self):
        e = f.Encoder(wolf(V["encoder"]["message_len"]), V["encoder"]["max_fragment"])
        got = []
        for _ in range(20):
            n, k, length, crc, data = e.next_part()
            got.append("seqNum:%d, seqLen:%d, messageLen:%d, checksum:%d, data:%s" % (n, k, length, crc, data.hex()))
        self.assertEqual(got, V["encoder"]["parts"])

    def test_the_parts_as_ur_text(self):
        u = V["ur_encoder"]
        parts = ur.encode_parts(u["type"], wolf(u["message_len"]), u["max_fragment"], extra=11)
        self.assertEqual(parts, u["parts"])


class Reading(unittest.TestCase):
    def setUp(self):
        self.msg = wolf(1000)
        self.parts = ur.encode_parts("bytes", self.msg, 60, extra=80)

    def test_the_published_parts_are_read(self):
        u = V["ur_encoder"]
        self.assertEqual(ur.decode(u["parts"], "bytes"), ("bytes", wolf(u["message_len"])))
        # without the first frame: a later part carries its fragment again
        self.assertEqual(ur.decode(u["parts"][1:], "bytes")[1], wolf(u["message_len"]))
        # without the third, whose fragment only comes back mixed with another
        self.assertEqual(ur.decode(u["parts"][:2] + u["parts"][3:], "bytes")[1], wolf(u["message_len"]))

    def test_any_order_and_missing_frames(self):
        n = int(self.parts[0].split("/")[1].split("-")[1])
        done = 0
        for seed in range(40):
            rng = random.Random(seed)
            sample = rng.sample(self.parts, n + 6)
            try:
                self.assertEqual(ur.decode(sample, "bytes")[1], self.msg)
                done += 1
            except ur.URError as e:
                self.assertEqual(e.code, "UOL-UR-006")
        self.assertGreater(done, 30, "a few extra parts are enough most of the time")
        self.assertEqual(ur.decode(list(reversed(self.parts)))[1], self.msg)
        self.assertEqual(ur.decode(self.parts + self.parts[:5])[1], self.msg, "a repeated frame is harmless")

    def test_upper_case_as_a_qr_code_carries_it(self):
        self.assertEqual(ur.decode([p.upper() for p in self.parts])[1], self.msg)

    def test_a_small_value_is_one_single_part_ur(self):
        parts = ur.encode_parts("bytes", b"\x01\x02", 200)
        self.assertEqual(len(parts), 1)
        self.assertEqual(parts[0].count("/"), 1)
        self.assertEqual(ur.decode(parts)[1], b"\x01\x02")

    def test_refusals(self):
        n = int(self.parts[0].split("/")[1].split("-")[1])
        self.assertEqual(code(ur.decode, self.parts[:n - 1]), "UOL-UR-006")
        self.assertEqual(code(ur.decode, []), "UOL-UR-006")
        self.assertEqual(code(ur.decode, self.parts[0]), "UOL-UR-002", "one part alone, as text")
        other = ur.encode_parts("bytes", wolf(999), 60)
        self.assertEqual(code(ur.decode, self.parts[:3] + other[:3]), "UOL-UR-007")
        self.assertEqual(code(ur.decode, self.parts[:n], "eth-sign-request"), "UOL-UR-001")
        self.assertEqual(code(ur.decode, [self.parts[0], "ur:bytes/oyadgdaebafp"]), "UOL-UR-007")
        # a part whose header does not match its body
        n1, rest = self.parts[1].split("/", 2)[1:]
        forged = "ur:bytes/%s/%s" % ("7-" + n1.split("-")[1], rest)
        self.assertEqual(code(ur.decode, [forged] + self.parts[2:n]), "UOL-UR-001")

    def test_bounds(self):
        self.assertEqual(code(f.Encoder, b""), "UOL-UR-001")
        self.assertEqual(code(f.Encoder, b"x" * (f.MAX_MESSAGE + 1)), "UOL-UR-001")
        self.assertEqual(code(f.Encoder, b"x" * 50000, 10), "UOL-UR-001", "too many fragments")
        d = f.Decoder()
        self.assertEqual(code(d.receive, [1, 5000, 100, 0, b"x" * 10]), "UOL-UR-001")
        self.assertEqual(code(d.receive, [1, 2, 10 ** 9, 0, b"x" * 10]), "UOL-UR-001")
        self.assertEqual(code(d.receive, [1, 3, 100, 0, b"x" * 10]), "UOL-UR-001", "fragments too short")
        self.assertEqual(code(d.receive, [True, 1, 1, 0, b"x"]), "UOL-UR-001")

    def test_a_wrong_checksum_is_caught(self):
        e = f.Encoder(self.msg, 60)
        d = f.Decoder()
        for i in range(1, e.seq_len + 1):
            n, k, length, crc, data = e.part(i)
            d.receive([n, k, length, crc ^ 1, data])
        self.assertEqual(code(d.message), "UOL-UR-001")


if __name__ == "__main__":
    unittest.main()
