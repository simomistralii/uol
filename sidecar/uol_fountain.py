"""Multi-part URs: the fountain code of BCR-2020-005, for animated QR codes.

A message too large for one QR code is cut into fragments of equal length. The
first parts carry one fragment each; every part after them carries several
fragments XOR-ed together, chosen by a generator seeded from the part's number
and the message's checksum. A reader that misses frames keeps reading: any
large enough set of parts rebuilds the message, whichever ones they are.

This follows Blockchain Commons' reference (`bc-ur`, C++): Xoshiro256** seeded
with SHA-256 and read big-endian, a degree drawn with the alias method from
weights 1/1, 1/2, ... 1/n, and a shuffle by repeated draws. The tests compare
with the reference's own vectors (`tests/test_fountain.py`), so a part written
here is read by Keystone and the other wallets that speak UR, and theirs here.

A part is the CBOR array [seqNum, seqLen, messageLen, checksum, fragment],
written `ur:type/seqNum-seqLen/bytewords`. Every bound is checked before
anything is rebuilt: parts that disagree with one another, a message larger
than MAX_MESSAGE, more fragments than MAX_FRAGMENTS, or a rebuilt message whose
CRC-32 is not the one the parts announce are refused.
"""

import hashlib
import math
import zlib

MAX_MESSAGE = 64 * 1024
MAX_FRAGMENTS = 1024
MAX_PARTS = 4096
MIN_FRAGMENT = 10
DEFAULT_FRAGMENT = 200

_M64 = (1 << 64) - 1


class FountainError(ValueError):
    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code


class Xoshiro256:
    """xoshiro256** 1.0, seeded as the reference seeds it: SHA-256 of the seed,
    read as four big-endian 64-bit words."""

    def __init__(self, seed: bytes):
        d = hashlib.sha256(seed).digest()
        self.s = [int.from_bytes(d[i * 8:i * 8 + 8], "big") for i in range(4)]

    @staticmethod
    def _rotl(x: int, k: int) -> int:
        return ((x << k) | (x >> (64 - k))) & _M64

    def next(self) -> int:
        s = self.s
        result = (self._rotl((s[1] * 5) & _M64, 7) * 9) & _M64
        t = (s[1] << 17) & _M64
        s[2] ^= s[0]
        s[3] ^= s[1]
        s[1] ^= s[2]
        s[0] ^= s[3]
        s[2] ^= t
        s[3] = self._rotl(s[3], 45)
        return result

    def next_double(self) -> float:
        # the reference converts to a double first, then divides by 2^64
        return float(self.next()) / 18446744073709551616.0

    def next_int(self, low: int, high: int) -> int:
        return int(self.next_double() * (high - low + 1)) + low

    def next_byte(self) -> int:
        return self.next_int(0, 255)

    def next_data(self, n: int) -> bytes:
        return bytes(self.next_byte() for _ in range(n))


class _Sampler:
    """Vose's alias method, with the reference's order of indexes."""

    def __init__(self, probs: list):
        n = len(probs)
        total = sum(probs)  # in order, as std::accumulate does
        p = [x * n / total for x in probs]
        small, large = [], []
        for i in range(n - 1, -1, -1):
            (small if p[i] < 1 else large).append(i)
        self.probs = [0.0] * n
        self.aliases = [0] * n
        while small and large:
            a = small.pop()
            g = large.pop()
            self.probs[a] = p[a]
            self.aliases[a] = g
            p[g] += p[a] - 1
            (small if p[g] < 1 else large).append(g)
        while large:
            self.probs[large.pop()] = 1.0
        while small:
            self.probs[small.pop()] = 1.0

    def next(self, rng: Xoshiro256) -> int:
        r1 = rng.next_double()
        r2 = rng.next_double()
        i = int(len(self.probs) * r1)
        return i if r2 < self.probs[i] else self.aliases[i]


_SAMPLERS: dict = {}


def choose_degree(seq_len: int, rng: Xoshiro256) -> int:
    sampler = _SAMPLERS.get(seq_len)
    if sampler is None:
        sampler = _SAMPLERS[seq_len] = _Sampler([1.0 / i for i in range(1, seq_len + 1)])
    return sampler.next(rng) + 1


def shuffled(items: list, rng: Xoshiro256) -> list:
    remaining = list(items)
    out = []
    while remaining:
        out.append(remaining.pop(rng.next_int(0, len(remaining) - 1)))
    return out


def choose_fragments(seq_num: int, seq_len: int, checksum: int) -> frozenset:
    """Which fragments part `seq_num` carries: one of each in turn for the first
    `seq_len` parts, then a draw seeded by the part's number and the checksum."""
    if seq_num <= seq_len:
        return frozenset([seq_num - 1])
    rng = Xoshiro256(seq_num.to_bytes(4, "big") + checksum.to_bytes(4, "big"))
    degree = choose_degree(seq_len, rng)
    return frozenset(shuffled(list(range(seq_len)), rng)[:degree])


def fragment_length(message_len: int, min_len: int, max_len: int) -> int:
    """The reference's nominal fragment length: the smallest number of equal
    fragments that each fit in `max_len`."""
    max_count = message_len // min_len
    length = None
    for count in range(1, max_count + 1):
        length = math.ceil(message_len / count)
        if length <= max_len:
            break
    if length is None:
        # a message shorter than the minimum fragment is one fragment
        length = message_len
    return length


def partition(message: bytes, length: int) -> list:
    out = []
    for i in range(0, len(message), length):
        out.append(message[i:i + length].ljust(length, b"\x00"))
    return out


def _xor(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b))


def checksum(message: bytes) -> int:
    return zlib.crc32(message) & 0xFFFFFFFF


class Encoder:
    def __init__(self, message: bytes, max_fragment: int = DEFAULT_FRAGMENT, min_fragment: int = MIN_FRAGMENT):
        if not message:
            raise FountainError("UOL-UR-001", "an empty message has nothing to send")
        if len(message) > MAX_MESSAGE:
            raise FountainError("UOL-UR-001", "a message of at most %d bytes" % MAX_MESSAGE)
        if not (MIN_FRAGMENT <= min_fragment <= max_fragment):
            raise FountainError("UOL-UR-001", "a fragment is at least %d bytes" % MIN_FRAGMENT)
        self.message_len = len(message)
        self.checksum = checksum(message)
        self.fragment_len = fragment_length(len(message), min_fragment, max_fragment)
        self.fragments = partition(message, self.fragment_len)
        if len(self.fragments) > MAX_FRAGMENTS:
            raise FountainError("UOL-UR-001", "at most %d fragments: raise the fragment length" % MAX_FRAGMENTS)
        self.seq_num = 0

    @property
    def seq_len(self) -> int:
        return len(self.fragments)

    def part(self, seq_num: int) -> list:
        mixed = bytes(self.fragment_len)
        for i in choose_fragments(seq_num, self.seq_len, self.checksum):
            mixed = _xor(mixed, self.fragments[i])
        return [seq_num, self.seq_len, self.message_len, self.checksum, mixed]

    def next_part(self) -> list:
        self.seq_num += 1
        return self.part(self.seq_num)


class Decoder:
    """Rebuilds a message from parts in any order, with any missing."""

    def __init__(self):
        self.params = None
        self.simple: dict = {}
        self.mixed: list = []
        self.seen: set = set()
        self.parts = 0

    def receive(self, part) -> None:
        if not (isinstance(part, list) and len(part) == 5 and all(isinstance(x, int) and not isinstance(x, bool)
                                                                    for x in part[:4])
                and isinstance(part[4], bytes)):
            raise FountainError("UOL-UR-001", "a part is [seqNum, seqLen, messageLen, checksum, fragment]")
        seq_num, seq_len, message_len, crc, data = part
        if not (1 <= seq_len <= MAX_FRAGMENTS) or not (0 < message_len <= MAX_MESSAGE) or seq_num < 1 \
                or seq_num >= 1 << 32 or not (0 <= crc < 1 << 32):
            raise FountainError("UOL-UR-001", "a part's numbers are out of bounds: at most %d fragments and %d "
                                              "bytes" % (MAX_FRAGMENTS, MAX_MESSAGE))
        params = (seq_len, message_len, crc, len(data))
        if self.params is None:
            if len(data) * seq_len < message_len or (seq_len > 1 and len(data) * (seq_len - 1) >= message_len):
                raise FountainError("UOL-UR-001", "the fragment length does not fit the message length")
            self.params = params
        elif params != self.params:
            raise FountainError("UOL-UR-007", "these parts are not all of one message: their length, count or "
                                              "checksum differ")
        self.parts += 1
        if self.parts > MAX_PARTS:
            raise FountainError("UOL-UR-001", "more than %d parts" % MAX_PARTS)
        if seq_num in self.seen:
            return
        self.seen.add(seq_num)
        self._add(set(choose_fragments(seq_num, seq_len, crc)), data)

    def _add(self, indexes: set, data: bytes) -> None:
        queue = [(indexes, data)]
        while queue:
            idx, d = queue.pop()
            for i in list(idx):
                if i in self.simple:
                    d = _xor(d, self.simple[i])
                    idx.discard(i)
            if not idx:
                continue
            if len(idx) == 1:
                (i,) = idx
                self.simple[i] = d
                # every mixed part that holds this fragment can lose it
                keep = []
                for m_idx, m_d in self.mixed:
                    if i in m_idx:
                        queue.append((m_idx, m_d))
                    else:
                        keep.append((m_idx, m_d))
                self.mixed = keep
            else:
                self.mixed.append((idx, d))

    def _solve(self) -> None:
        """Peeling stops when every mixed part still holds two unknown
        fragments; Gaussian elimination over GF(2) finishes whatever the parts
        determine together."""
        rows = []
        for idx, d in self.mixed:
            mask = 0
            for i in idx:
                mask |= 1 << i
            rows.append([mask, d])
        pivots = []
        for col in range(self.params[0]):
            bit = 1 << col
            r = next((k for k in range(len(pivots), len(rows)) if rows[k][0] & bit), None)
            if r is None:
                continue
            k = len(pivots)
            rows[k], rows[r] = rows[r], rows[k]
            for j in range(len(rows)):
                if j != k and rows[j][0] & bit:
                    rows[j][0] ^= rows[k][0]
                    rows[j][1] = _xor(rows[j][1], rows[k][1])
            pivots.append(col)
        self.mixed = []
        for mask, d in rows:
            if mask:
                self._add({i for i in range(self.params[0]) if mask >> i & 1}, d)

    @property
    def complete(self) -> bool:
        if self.params is None:
            return False
        if len(self.simple) < self.params[0] and self.mixed:
            self._solve()
        return len(self.simple) == self.params[0]

    def message(self) -> bytes:
        if not self.complete:
            have = len(self.simple)
            need = self.params[0] if self.params else "?"
            raise FountainError("UOL-UR-006", "these parts rebuild %s of %s fragments: keep reading the animated QR "
                                              "code and pass more parts" % (have, need))
        seq_len, message_len, crc, _ = self.params
        msg = b"".join(self.simple[i] for i in range(seq_len))[:message_len]
        if checksum(msg) != crc:
            raise FountainError("UOL-UR-001", "the rebuilt message does not match the checksum its parts announce")
        return msg
