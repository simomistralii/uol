"""Contracts without an explorer: the Solidity ABI, encoded and decoded locally.

An ABI cannot be recovered from bytecode (it carries 4-byte selectors, not
names or types), so the program says what it expects, as a signature in the
Solidity form it would find in the contract's source or its verified ABI:

    balanceOf(address owner) view returns (uint256)
    event Transfer(address indexed from, address indexed to, uint256 value)

or names it in an ABI file, `<abi>:<name>`: one of the standard ABIs
registry-lab ships, checked against their ERCs (`erc20:balanceOf`,
`erc721:Transfer`), or a JSON ABI file on this machine
(`out/Token.json:transfer`, the `abi` of a Foundry or Hardhat artifact or a
plain ABI list). An overloaded name takes its types: `Token.json:f(uint256)`.

Everything else happens here, on the user's machine: the selector and the
calldata are computed locally, `eth_call` and `eth_getLogs` go to the user's
own node, and what comes back is decoded locally. No explorer is asked for an
ABI, a name or a decoded log.

What the node returns is outside bytes, so decoding is strict, as Solidity's
own `abi.decode` is: every offset and length is bounded by the data, an integer
must fit its type, an address, a bool and a `bytesN` must be zero-padded, a
string must be UTF-8, and nesting and element counts are capped. Anything else
is `UOL-ABI-003`, never a guess.

Integers come back as decimal strings, as balances do: a uint256 does not fit
the language's integers, and a float would round money.
"""

from __future__ import annotations

import json
import os
import re

import uol_address
import uol_crypto

#: deepest nesting of arrays and tuples, in a signature or in data
MAX_DEPTH = 8
#: most values decoded from one answer, all levels together
MAX_ELEMENTS = 4096
#: longest fixed array a signature may declare
MAX_FIXED_LENGTH = 1024
#: most blocks one events() call may scan
MAX_BLOCK_RANGE = 10_000
#: most logs one events() call returns
MAX_LOGS = 1_000
#: largest JSON ABI file read
MAX_ABI_FILE = 8 * 1024 * 1024

MODIFIERS = {"view", "pure", "payable", "nonpayable", "external", "public", "internal", "anonymous", "virtual",
             "override", "memory", "calldata", "storage"}
ERROR_SELECTOR = "08c379a0"  # Error(string)
PANIC_SELECTOR = "4e487b71"  # Panic(uint256)
PANIC_CODES = {
    0x00: "generic panic", 0x01: "assert failed", 0x11: "arithmetic overflow or underflow",
    0x12: "division or modulo by zero", 0x21: "invalid enum value", 0x22: "bad storage byte array",
    0x31: "pop on an empty array", 0x32: "array index out of bounds", 0x41: "out of memory",
    0x51: "call to an uninitialised function",
}


class AbiError(ValueError):
    def __init__(self, code: str, message: str):
        super().__init__("%s: %s" % (code, message))
        self.code = code


def _sig(message: str) -> AbiError:
    return AbiError("UOL-ABI-001", message)


def _arg(message: str) -> AbiError:
    return AbiError("UOL-ABI-002", message)


def _data(message: str) -> AbiError:
    return AbiError("UOL-ABI-003", message)


# ---------------------------------------------------------------- types

class Type:
    """One ABI type. `kind` is uint, int, address, bool, fixed_bytes, bytes,
    string, array or tuple."""

    __slots__ = ("kind", "size", "elem", "length", "components", "names")

    def __init__(self, kind, size=0, elem=None, length=None, components=None, names=None):
        self.kind = kind
        self.size = size
        self.elem = elem
        self.length = length
        self.components = components or []
        self.names = names or []

    def canonical(self) -> str:
        if self.kind in ("uint", "int"):
            return "%s%d" % (self.kind, self.size)
        if self.kind == "fixed_bytes":
            return "bytes%d" % self.size
        if self.kind == "array":
            return "%s[%s]" % (self.elem.canonical(), "" if self.length is None else self.length)
        if self.kind == "tuple":
            return "(%s)" % ",".join(c.canonical() for c in self.components)
        return self.kind

    def dynamic(self) -> bool:
        if self.kind in ("bytes", "string"):
            return True
        if self.kind == "array":
            return self.length is None or self.elem.dynamic()
        if self.kind == "tuple":
            return any(c.dynamic() for c in self.components)
        return False

    def head_words(self) -> int:
        """Words this type takes in place (a dynamic type takes one: its offset)."""
        if self.dynamic():
            return 1
        if self.kind == "array":
            return self.length * self.elem.head_words()
        if self.kind == "tuple":
            return sum(c.head_words() for c in self.components)
        return 1


def _split_top(text: str) -> list:
    """Split on commas that are not inside parentheses."""
    parts, depth, start = [], 0, 0
    for i, ch in enumerate(text):
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth < 0:
                raise _sig("unbalanced parentheses in %r" % text)
        elif ch == "," and depth == 0:
            parts.append(text[start:i])
            start = i + 1
    if depth != 0:
        raise _sig("unbalanced parentheses in %r" % text)
    parts.append(text[start:])
    if len(parts) == 1 and not parts[0].strip():
        return []
    return parts


def _matching(text: str, open_at: int) -> int:
    depth = 0
    for i in range(open_at, len(text)):
        if text[i] == "(":
            depth += 1
        elif text[i] == ")":
            depth -= 1
            if depth == 0:
                return i
    raise _sig("unbalanced parentheses in %r" % text)


def parse_type(text: str, depth: int = 0) -> Type:
    text = text.strip()
    if depth > MAX_DEPTH:
        raise _sig("types nested deeper than %d" % MAX_DEPTH)
    # array suffixes bind last: T[2][] is an array of T[2]
    m = re.fullmatch(r"(.*)\[(\d*)\]", text, re.S)
    if m and not text.endswith(")"):
        elem = parse_type(m.group(1), depth + 1)
        if m.group(2) == "":
            return Type("array", elem=elem)
        length = int(m.group(2))
        if not 0 < length <= MAX_FIXED_LENGTH:
            raise _sig("a fixed array has 1 to %d elements, not %d" % (MAX_FIXED_LENGTH, length))
        return Type("array", elem=elem, length=length)
    if text.startswith("tuple("):
        text = text[5:]
    if text.startswith("("):
        if _matching(text, 0) != len(text) - 1:
            raise _sig("unexpected text after a tuple in %r" % text)
        params = parse_params(text[1:-1], depth + 1, allow_indexed=False)
        return Type("tuple", components=[p[0] for p in params], names=[p[1] for p in params])
    m = re.fullmatch(r"(u?int)(\d*)", text)
    if m:
        bits = int(m.group(2) or 256)
        if bits % 8 or not 8 <= bits <= 256:
            raise _sig("%s: an integer type has 8 to 256 bits, in steps of 8" % text)
        return Type(m.group(1), bits)
    m = re.fullmatch(r"bytes(\d+)", text)
    if m:
        n = int(m.group(1))
        if not 1 <= n <= 32:
            raise _sig("%s: bytesN has 1 to 32 bytes" % text)
        return Type("fixed_bytes", n)
    if text in ("address", "bool", "bytes", "string"):
        return Type(text)
    if text in ("address payable",):
        return Type("address")
    if text.startswith(("fixed", "ufixed")) or text == "function":
        raise _sig("%s is not supported: Solidity cannot use it either" % text)
    raise _sig("unknown ABI type %r" % text)


def parse_params(text: str, depth: int = 0, allow_indexed: bool = True) -> list:
    """`type [indexed] [name], ...` -> [(Type, name, indexed)]."""
    out = []
    for part in _split_top(text):
        part = part.strip()
        if not part:
            raise _sig("an empty parameter in %r" % text)
        # the type is everything up to the last closing parenthesis or bracket
        # that ends it; the words after it are `indexed`, a location and a name
        if part.startswith(("(", "tuple(")):
            close = _matching(part, part.index("("))
            m = re.match(r"(\[\d*\])*", part[close + 1:])
            end = close + 1 + m.end()
            type_text, rest = part[:end], part[end:].split()
        else:
            words = part.split()
            if words[0] == "address" and len(words) > 1 and words[1] == "payable":
                words = ["address"] + words[2:]
            type_text, rest = words[0], words[1:]
        indexed = False
        name = ""
        for word in rest:
            if word == "indexed":
                if not allow_indexed:
                    raise _sig("indexed is for event parameters only")
                indexed = True
            elif word in ("memory", "calldata", "storage", "payable"):
                continue
            elif re.fullmatch(r"[A-Za-z_$][A-Za-z0-9_$]*", word) and not name:
                name = word
            else:
                raise _sig("unexpected %r in parameter %r" % (word, part))
        out.append((parse_type(type_text, depth), name, indexed))
    return out


class Signature:
    """A parsed function or event signature."""

    def __init__(self, kind, name, inputs, outputs, anonymous=False):
        self.kind = kind
        self.name = name
        self.inputs = inputs      # [(Type, name, indexed)]
        self.outputs = outputs    # [(Type, name, False)]
        self.anonymous = anonymous

    def canonical(self) -> str:
        return "%s(%s)" % (self.name, ",".join(t.canonical() for t, _, _ in self.inputs))

    def selector(self) -> bytes:
        return uol_crypto.keccak256(self.canonical().encode())[:4]

    def topic(self) -> bytes:
        return uol_crypto.keccak256(self.canonical().encode())


#: `<abi>:<name>` or `<abi>:<name>(types)`; a Solidity signature has no colon
_REFERENCE = re.compile(r"\s*([^\s():]+):([A-Za-z_$][A-Za-z0-9_$]*)\s*(\(.*\))?\s*", re.S)
_IDENT = re.compile(r"[A-Za-z_$][A-Za-z0-9_$]*")


def _abi_err(message: str) -> AbiError:
    return AbiError("UOL-ABI-007", message)


def load_abi(source: str) -> list:
    """The entries of an ABI: a standard one registry-lab ships, or a JSON file."""
    import uol_mesh

    try:
        registry = uol_mesh.registry()
        known = registry.abi_names()
    except Exception:  # noqa: BLE001 - without registry-lab, files still work
        registry, known = None, []
    key = source.strip().lower().replace("-", "")
    if registry is not None and key in known:
        return registry.abi(key)
    if not source.lower().endswith(".json"):
        raise _abi_err("%r is neither a standard ABI (%s) nor a .json file" % (source, ", ".join(known) or "none"))
    try:
        size = os.path.getsize(source)
        if size > MAX_ABI_FILE:
            raise _abi_err("%s is %d bytes; an ABI file is at most %d" % (source, size, MAX_ABI_FILE))
        with open(source, "r", encoding="utf-8") as fh:
            doc = json.load(fh)
    except AbiError:
        raise
    except (OSError, ValueError) as exc:
        raise _abi_err("%s cannot be read as JSON: %s" % (source, exc)) from None
    if isinstance(doc, dict):
        doc = doc.get("abi")
    if not isinstance(doc, list) or not all(isinstance(e, dict) for e in doc):
        raise _abi_err("%s holds no ABI: a list of entries, or an object with an \"abi\" list" % source)
    return doc


def _json_param(entry, depth: int, event: bool) -> str:
    if not isinstance(entry, dict) or not isinstance(entry.get("type"), str):
        raise _abi_err("an ABI parameter has no type: %r" % (entry,))
    if depth > MAX_DEPTH:
        raise _sig("types nested deeper than %d" % MAX_DEPTH)
    t = entry["type"]
    if t.startswith("tuple"):
        comps = entry.get("components")
        if not isinstance(comps, list):
            raise _abi_err("a tuple in the ABI has no components")
        t = "(%s)%s" % (",".join(_json_param(c, depth + 1, False) for c in comps), t[len("tuple"):])
    name = entry.get("name")
    words = [t]
    if event and entry.get("indexed") is True:
        words.append("indexed")
    if isinstance(name, str) and _IDENT.fullmatch(name) and name not in MODIFIERS and name != "indexed":
        words.append(name)
    return " ".join(words)


def _from_entry(entry: dict, kind: str) -> str:
    params = ", ".join(_json_param(p, 0, kind == "event") for p in entry.get("inputs") or [])
    if kind == "event":
        return "event %s(%s)%s" % (entry["name"], params, " anonymous" if entry.get("anonymous") else "")
    outputs = ", ".join(_json_param(p, 0, False) for p in entry.get("outputs") or [])
    return "%s(%s)%s" % (entry["name"], params, " returns (%s)" % outputs if outputs else "")


def _from_abi(source: str, name: str, types: str | None, kind: str | None) -> "Signature":
    entries = load_abi(source)
    kinds = [kind] if kind else ["function", "event"]
    found = [e for e in entries if e.get("type") in kinds and e.get("name") == name]
    if not found:
        names = sorted({str(e.get("name")) for e in entries if e.get("type") in kinds and e.get("name")})
        raise _abi_err("%s has no %s %r; it has: %s" % (source, " or ".join(kinds), name, ", ".join(names) or "none"))
    sigs = [parse_signature(_from_entry(e, e["type"]), e["type"]) for e in found]
    if types is not None:
        wanted = "%s%s" % (name, "(%s)" % ",".join(t.canonical() for t, _, _ in parse_params(types[1:-1],
                                                                                              allow_indexed=False)))
        sigs = [s for s in sigs if s.canonical() == wanted]
        if not sigs:
            raise _abi_err("%s has no %s" % (source, wanted))
    if len(sigs) > 1:
        raise _sig("%s is overloaded in %s; name its types: %s" % (
            name, source, ", ".join("%s:%s" % (source, s.canonical()) for s in sigs)))
    return sigs[0]


def parse_signature(text: str, kind: str | None = None) -> Signature:
    """`[function|event] name(params) [modifiers] [returns (params)]`, or
    `<abi>:<name>[(types)]` for an entry of an ABI file."""
    if not isinstance(text, str) or not text.strip():
        raise _sig("a signature is a string such as \"balanceOf(address) returns (uint256)\"")
    ref = _REFERENCE.fullmatch(text)
    if ref:
        return _from_abi(ref.group(1), ref.group(2), ref.group(3), kind)
    text = " ".join(text.strip().rstrip(";").split())
    declared = None
    for word in ("function", "event"):
        if text.startswith(word + " "):
            declared, text = word, text[len(word) + 1:]
    m = re.match(r"([A-Za-z_$][A-Za-z0-9_$]*)\s*\(", text)
    if not m:
        raise _sig("a signature starts with a name and its parameters: %r" % text)
    name = m.group(1)
    close = _matching(text, m.end() - 1)
    params = text[m.end():close]
    rest = text[close + 1:].strip()
    outputs: list = []
    anonymous = False
    while rest:
        if rest.startswith("returns"):
            r = rest[len("returns"):].strip()
            if not r.startswith("("):
                raise _sig("returns is followed by a parenthesised list")
            end = _matching(r, 0)
            outputs = parse_params(r[1:end], allow_indexed=False)
            rest = r[end + 1:].strip()
            continue
        word, _, rest = rest.partition(" ")
        if word not in MODIFIERS:
            raise _sig("unexpected %r after the parameters" % word)
        anonymous = anonymous or word == "anonymous"
        rest = rest.strip()
    is_event = declared == "event" or kind == "event"
    if kind and declared and kind != declared:
        raise _sig("this needs a %s signature, not an %s" % (kind, declared))
    inputs = parse_params(params, allow_indexed=is_event)
    if is_event and outputs:
        raise _sig("an event has no return values")
    if is_event and sum(1 for _, _, ix in inputs if ix) > (4 if anonymous else 3):
        raise _sig("an event has at most three indexed parameters")
    return Signature("event" if is_event else "function", name, inputs, outputs, anonymous)


# ---------------------------------------------------------------- encoding

def _word(n: int) -> bytes:
    return n.to_bytes(32, "big")


def _to_int(value, what: str) -> int:
    if isinstance(value, bool):
        raise _arg("%s: a bool is not a number" % what)
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        s = value.strip()
        try:
            if re.fullmatch(r"-?0[xX][0-9a-fA-F]+", s):
                return int(s, 16)
            if re.fullmatch(r"-?\d+", s):
                return int(s)
        except ValueError:
            pass
    raise _arg("%s: %r is not an integer (a number, a decimal string or 0x hex)" % (what, value))


def _to_bytes(value, what: str) -> bytes:
    if not isinstance(value, str) or not re.fullmatch(r"(0x)?([0-9a-fA-F]{2})*", value):
        raise _arg("%s: bytes are written as 0x hex, got %r" % (what, value))
    return bytes.fromhex(value[2:] if value.startswith("0x") else value)


def _encode_one(t: Type, value, what: str, strict_address: bool) -> bytes:
    if t.kind == "uint":
        n = _to_int(value, what)
        if not 0 <= n < 1 << t.size:
            raise _arg("%s: %d does not fit uint%d" % (what, n, t.size))
        return _word(n)
    if t.kind == "int":
        n = _to_int(value, what)
        if not -(1 << (t.size - 1)) <= n < 1 << (t.size - 1):
            raise _arg("%s: %d does not fit int%d" % (what, n, t.size))
        return _word(n % (1 << 256))
    if t.kind == "address":
        if not isinstance(value, str):
            raise _arg("%s: an address is a string" % what)
        try:
            uol_address.validate("eth", value, strict=strict_address)
        except ValueError as exc:
            raise _arg("%s: %s" % (what, exc)) from None
        return bytes(12) + bytes.fromhex(value[2:])
    if t.kind == "bool":
        if not isinstance(value, bool):
            raise _arg("%s: expected true or false, got %r" % (what, value))
        return _word(int(value))
    if t.kind == "fixed_bytes":
        raw = _to_bytes(value, what)
        if len(raw) != t.size:
            raise _arg("%s: bytes%d takes exactly %d bytes, got %d" % (what, t.size, t.size, len(raw)))
        return raw + bytes(32 - t.size)
    if t.kind in ("bytes", "string"):
        if t.kind == "string":
            if not isinstance(value, str):
                raise _arg("%s: expected a string" % what)
            raw = value.encode()
        else:
            raw = _to_bytes(value, what)
        pad = (-len(raw)) % 32
        return _word(len(raw)) + raw + bytes(pad)
    if t.kind == "array":
        if not isinstance(value, list):
            raise _arg("%s: expected a list" % what)
        if t.length is not None and len(value) != t.length:
            raise _arg("%s: %s takes %d elements, got %d" % (what, t.canonical(), t.length, len(value)))
        body = _encode_seq([t.elem] * len(value), value, what, strict_address)
        return body if t.length is not None else _word(len(value)) + body
    if t.kind == "tuple":
        if isinstance(value, dict):
            if not all(t.names) or set(value) != set(t.names):
                raise _arg("%s: a map for a tuple needs exactly the keys %s" % (what, t.names))
            value = [value[n] for n in t.names]
        if not isinstance(value, list) or len(value) != len(t.components):
            raise _arg("%s: %s takes %d values" % (what, t.canonical(), len(t.components)))
        return _encode_seq(t.components, value, what, strict_address)
    raise _arg("%s: cannot encode %s" % (what, t.kind))


def _encode_seq(types: list, values: list, what: str, strict_address: bool) -> bytes:
    heads, tails = [], []
    head_len = 32 * sum(t.head_words() for t in types)
    tail_len = 0
    for i, (t, v) in enumerate(zip(types, values)):
        enc = _encode_one(t, v, "%s[%d]" % (what, i), strict_address)
        if t.dynamic():
            heads.append(_word(head_len + tail_len))
            tails.append(enc)
            tail_len += len(enc)
        else:
            heads.append(enc)
    return b"".join(heads) + b"".join(tails)


def encode(types: list, values, strict_address: bool = True) -> bytes:
    if not isinstance(values, list):
        raise _arg("the arguments are a list, got %r" % (values,))
    if len(values) != len(types):
        raise _arg("%d arguments given, the signature takes %d" % (len(values), len(types)))
    return _encode_seq(types, values, "argument", strict_address)


def calldata(signature: str, args) -> str:
    """The `data` of a transaction that calls `signature` with `args`.

    An address inside calldata can be where money goes (`transfer(to, amount)`),
    so it needs its EIP-55 checksum, as the destination of a signature does.
    """
    sig = parse_signature(signature, "function")
    return "0x" + (sig.selector() + encode([t for t, _, _ in sig.inputs], args, strict_address=True)).hex()


# ---------------------------------------------------------------- decoding

class _Reader:
    def __init__(self, data: bytes):
        self.data = data
        self.count = 0

    def word(self, at: int) -> bytes:
        if at < 0 or at + 32 > len(self.data):
            raise _data("the data ends at byte %d, a value at byte %d does not fit" % (len(self.data), at))
        return self.data[at:at + 32]

    def tick(self, n: int = 1):
        self.count += n
        if self.count > MAX_ELEMENTS:
            raise _data("more than %d values: refused rather than decoded" % MAX_ELEMENTS)


def _decode_one(r: _Reader, t: Type, base: int, at: int, depth: int):
    """Decode the value of type `t` whose head is at `at`; offsets count from `base`."""
    if depth > MAX_DEPTH:
        raise _data("nested deeper than %d" % MAX_DEPTH)
    r.tick()
    if t.dynamic():
        offset = int.from_bytes(r.word(at), "big")
        start = base + offset
        if start >= len(r.data):
            raise _data("an offset (%d) points past the data" % offset)
        return _decode_in_place(r, t, start, depth)
    return _decode_in_place(r, t, at, depth)


def _decode_in_place(r: _Reader, t: Type, at: int, depth: int):
    if t.kind == "uint":
        n = int.from_bytes(r.word(at), "big")
        if n >> t.size:
            raise _data("a uint%d has bits set above its size" % t.size)
        return str(n)
    if t.kind == "int":
        n = int.from_bytes(r.word(at), "big")
        if n >= 1 << 255:
            n -= 1 << 256
        if not -(1 << (t.size - 1)) <= n < 1 << (t.size - 1):
            raise _data("an int%d is not sign-extended correctly" % t.size)
        return str(n)
    if t.kind == "address":
        w = r.word(at)
        if any(w[:12]):
            raise _data("an address has bits set above its 20 bytes")
        return uol_crypto.eip55(w[12:].hex())
    if t.kind == "bool":
        n = int.from_bytes(r.word(at), "big")
        if n > 1:
            raise _data("a bool is 0 or 1, not %d" % n)
        return n == 1
    if t.kind == "fixed_bytes":
        w = r.word(at)
        if any(w[t.size:]):
            raise _data("a bytes%d is not zero-padded" % t.size)
        return "0x" + w[:t.size].hex()
    if t.kind in ("bytes", "string"):
        length = int.from_bytes(r.word(at), "big")
        if length > len(r.data) - at - 32:
            raise _data("a length of %d runs past the data" % length)
        raw = r.data[at + 32:at + 32 + length]
        if t.kind == "string":
            try:
                return raw.decode("utf-8")
            except UnicodeDecodeError:
                raise _data("a string is not UTF-8") from None
        return "0x" + raw.hex()
    if t.kind == "array":
        if t.length is None:
            n = int.from_bytes(r.word(at), "big")
            # every element takes at least one word of the data
            if n > (len(r.data) - at - 32) // 32:
                raise _data("an array of %d elements cannot fit the data" % n)
            start = at + 32
        else:
            n, start = t.length, at
        r.tick(n)
        return _decode_seq(r, [t.elem] * n, start, depth + 1)
    if t.kind == "tuple":
        values = _decode_seq(r, t.components, at, depth + 1)
        if t.names and all(t.names):
            return dict(zip(t.names, values))
        return values
    raise _data("cannot decode %s" % t.kind)


def _decode_seq(r: _Reader, types: list, base: int, depth: int) -> list:
    out, at = [], base
    for t in types:
        out.append(_decode_one(r, t, base, at, depth))
        at += 32 * t.head_words()
    return out


def decode(types: list, data: bytes) -> list:
    return _decode_seq(_Reader(data), types, 0, 0)


def _shape(params: list, values: list):
    """One value alone; several as a map when every one is named, else a list."""
    if len(values) == 1:
        return values[0]
    names = [p[1] for p in params]
    if names and all(names) and len(set(names)) == len(names):
        return dict(zip(names, values))
    return values


def decode_result(signature: str, data_hex: str):
    sig = parse_signature(signature, "function")
    if not sig.outputs:
        raise _sig("say what %s returns: \"%s returns (uint256)\"" % (sig.name, sig.canonical()))
    if not isinstance(data_hex, str) or not re.fullmatch(r"(0x)?([0-9a-fA-F]{2})*", data_hex):
        raise _data("the node's answer is not 0x hex")
    data = bytes.fromhex(data_hex[2:] if data_hex.startswith("0x") else data_hex)
    if not data:
        raise _data("the call returned nothing: is there a contract at this address, with this function?")
    values = decode([t for t, _, _ in sig.outputs], data)
    return _shape(sig.outputs, values)


def revert_reason(data) -> str:
    """What a revert says: Error(string), Panic(uint256), a custom error's selector, or nothing."""
    if not isinstance(data, str) or not re.fullmatch(r"0x([0-9a-fA-F]{2})*", data or ""):
        return "no reason given"
    raw = bytes.fromhex(data[2:])
    if len(raw) < 4:
        return "no reason given"
    selector, body = raw[:4].hex(), raw[4:]
    try:
        if selector == ERROR_SELECTOR:
            return "Error(%r)" % decode([Type("string")], body)[0]
        if selector == PANIC_SELECTOR:
            code = int(decode([Type("uint", 256)], body)[0])
            return "Panic(0x%02x: %s)" % (code, PANIC_CODES.get(code, "unknown panic code"))
    except AbiError:
        return "a malformed revert reason"
    return "custom error with selector 0x%s" % selector


def decode_log(sig: Signature, topics: list, data_hex: str) -> dict:
    """The arguments of one log, by name (or position)."""
    raw_topics = []
    for t in topics:
        if not isinstance(t, str) or not re.fullmatch(r"0x[0-9a-fA-F]{64}", t):
            raise _data("a topic is 32 bytes of 0x hex, got %r" % (t,))
        raw_topics.append(bytes.fromhex(t[2:]))
    topics = raw_topics
    if not isinstance(data_hex, str) or not re.fullmatch(r"(0x)?([0-9a-fA-F]{2})*", data_hex):
        raise _data("a log's data is 0x hex")
    if not sig.anonymous:
        if not topics or topics[0] != sig.topic():
            raise _data("the log is not %s" % sig.canonical())
        topics = topics[1:]
    indexed = [(t, n) for t, n, ix in sig.inputs if ix]
    if len(topics) != len(indexed):
        raise _data("the log has %d indexed values, %s declares %d" % (len(topics), sig.canonical(), len(indexed)))
    plain = [(t, n) for t, n, ix in sig.inputs if not ix]
    data = bytes.fromhex(data_hex[2:] if data_hex.startswith("0x") else data_hex)
    plain_values = iter(decode([t for t, _ in plain], data))
    indexed_values = iter(topics)
    args = {}
    for i, (t, n, ix) in enumerate(sig.inputs):
        key = n or str(i)
        if ix:
            topic = next(indexed_values)
            if t.dynamic() or t.kind in ("array", "tuple"):
                # an indexed dynamic value is stored as its hash: the value is gone
                args[key] = {"hash": "0x" + topic.hex()}
            else:
                args[key] = _decode_in_place(_Reader(topic), t, 0, 0)
        else:
            args[key] = next(plain_values)
    return args


# ---------------------------------------------------------------- the node

def _node_call(chain, urls, method, params, timeout, network):
    """A read through rpc-mesh, keeping the node's revert data when it says no."""
    import uol_mesh
    import uol_rpc

    for url in urls:
        uol_rpc.check_url(url)
    try:
        return uol_mesh.call(chain, network, urls, method, params, timeout, True)
    except uol_mesh.MeshRefused as exc:
        raise RuntimeError(str(exc)) from None
    except Exception as exc:  # noqa: BLE001
        if type(exc).__name__ == "RpcError" and method == "eth_call":
            raise AbiError("UOL-ABI-004", "the contract reverted: %s" % revert_reason(getattr(exc, "data", None))) from None
        raise RuntimeError(uol_rpc._fallback_message(method, urls, exc)) from None


def _evm_only(chain: str, what: str):
    import uol_rpc

    if uol_crypto.family_of(chain) not in uol_rpc.EVM_CHAIN_IDS:
        raise AbiError("UOL-ABI-005", "%s reads EVM contracts, and %s is not an EVM chain" % (what, chain))


def read(chain: str, urls: list, address: str, signature: str, args, timeout: float = 5.0,
         network: str | None = None) -> dict:
    """`eth_call` on the user's node, encoded and decoded here."""
    import uol_rpc

    _evm_only(chain, "read_contract")
    sig = parse_signature(signature, "function")
    if not sig.outputs:
        raise _sig("say what %s returns: \"%s returns (uint256)\"" % (sig.name, sig.canonical()))
    uol_address.validate(chain, address, strict=False)
    # reads may name an address in any case; only calldata for a signature is strict
    data = sig.selector() + encode([t for t, _, _ in sig.inputs], args if args is not None else [], strict_address=False)
    net = uol_rpc.check_network(chain, network, urls, timeout)
    out = _node_call(chain, urls, "eth_call", [{"to": address, "data": "0x" + data.hex()}, "latest"], timeout, network)
    value = decode_result(signature, out["result"] or "0x")
    return {"value": value, "function": sig.canonical(), "selector": "0x" + sig.selector().hex(), "address": address,
            "chain": chain, "network": net, "source": out.get("source")}


def _block(value, what: str):
    if value in ("latest", "safe", "finalized"):
        return value
    n = _to_int(value, what)
    if n < 0:
        raise _arg("%s: a block number is not negative" % what)
    return n


def events(chain: str, urls: list, address: str, signature: str, from_block, to_block, timeout: float = 10.0,
           network: str | None = None) -> dict:
    """`eth_getLogs` for one event of one contract, decoded here."""
    import uol_rpc

    _evm_only(chain, "events")
    sig = parse_signature(signature, "event")
    if sig.anonymous:
        raise _sig("an anonymous event has no topic to filter on; name a non-anonymous event")
    uol_address.validate(chain, address, strict=False)
    start, end = _block(from_block, "from"), _block(to_block, "to")
    net = uol_rpc.check_network(chain, network, urls, timeout)
    if isinstance(start, str) or isinstance(end, str):
        tip = int(_node_call(chain, urls, "eth_blockNumber", [], timeout, network)["result"], 16)
        start = tip if isinstance(start, str) else start
        end = tip if isinstance(end, str) else end
    if end < start:
        raise _arg("from (%d) is after to (%d)" % (start, end))
    if end - start + 1 > MAX_BLOCK_RANGE:
        raise AbiError("UOL-ABI-006", "%d blocks asked, at most %d per call: split the range"
                       % (end - start + 1, MAX_BLOCK_RANGE))
    flt = {"address": address, "topics": ["0x" + sig.topic().hex()], "fromBlock": hex(start), "toBlock": hex(end)}
    out = _node_call(chain, urls, "eth_getLogs", [flt], timeout, network)
    logs = out["result"] or []
    if not isinstance(logs, list):
        raise _data("the node's answer to eth_getLogs is not a list")
    if len(logs) > MAX_LOGS:
        raise AbiError("UOL-ABI-006", "%d logs in this range, at most %d per call: narrow the range"
                       % (len(logs), MAX_LOGS))
    rows = []
    for log in logs:
        if not isinstance(log, dict):
            raise _data("a log is not an object")
        # the node chose the logs; check them rather than trust the filter
        if str(log.get("address", "")).lower() != address.lower():
            raise _data("the node returned a log of another contract (%s)" % log.get("address"))
        if log.get("removed"):
            continue
        try:
            block = int(log.get("blockNumber"), 16)
            index = int(log.get("logIndex"), 16)
        except (TypeError, ValueError):
            raise _data("a log has no valid block number or log index") from None
        if not start <= block <= end:
            raise _data("the node returned a log from block %d, outside %d..%d" % (block, start, end))
        rows.append({
            "event": sig.name,
            "args": decode_log(sig, list(log.get("topics") or []), log.get("data") or "0x"),
            "block": block,
            "tx": log.get("transactionHash"),
            "log_index": index,
        })
    return {"events": rows, "event": sig.canonical(), "topic": "0x" + sig.topic().hex(), "address": address,
            "from": start, "to": end, "chain": chain, "network": net, "source": out.get("source")}
