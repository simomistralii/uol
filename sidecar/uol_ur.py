"""Uniform Resources (BCR-2020-005), the text that air-gapped wallets put in
QR codes: CBOR (RFC 8949, the subset UR types use), Bytewords (BCR-2020-012)
with its CRC-32 checksum, and the single-part `ur:type/...` form.

A multi-part UR (`ur:type/1-3/...`, fountain-coded for animated QR codes) is
read from a list of its parts and written by `encode_parts`, with the fountain
code of BCR-2020-005 (`uol_fountain`).
"""

from __future__ import annotations

import zlib

import uol_fountain

MAX_UR = 16 * 1024      # characters of one UR
MAX_DEPTH = 16

WORDS = (
    "ableacidalsoapexaquaarchatomauntawayaxisbackbaldbarnbeltbetabiasbluebodybragbrewbulbbuzzcalmcashcatschefcity"
    "clawcodecolacookcostcruxcurlcuspcyandarkdatadaysdelidicedietdoordowndrawdropdrumdulldutyeacheasyechoedgeepic"
    "evenexamexiteyesfactfairfernfigsfilmfishfizzflapflewfluxfoxyfreefrogfuelfundgalagamegeargemsgiftgirlglowgood"
    "graygrimgurugushgyrohalfhanghardhawkheathelphighhillholyhopehornhutsicedideaidleinchinkyintoirisironitemjade"
    "jazzjoinjoltjowljudojugsjumpjunkjurykeepkenokeptkeyskickkilnkingkitekiwiknoblamblavalazyleaflegsliarlimplion"
    "listlogoloudloveluaulucklungmainmanymathmazememomenumeowmildmintmissmonknailnavyneednewsnextnoonnotenumbobey"
    "oboeomitonyxopenovalowlspaidpartpeckplaypluspoempoolposepuffpumapurrquadquizraceramprealredorichroadrockroof"
    "rubyruinrunsrustsafesagascarsetssilkskewslotsoapsolosongstubsurfswantacotasktaxitenttiedtimetinytoiltombtoys"
    "triptunatwinuglyundouniturgeuservastveryvetovialvibeviewvisavoidvowswallwandwarmwaspwavewaxywebswhatwhenwhiz"
    "wolfworkyankyawnyellyogayurtzapszerozestzinczonezoom"
)
_WORD = [WORDS[i * 4:i * 4 + 4] for i in range(256)]
_MINIMAL = {w[0] + w[3]: n for n, w in enumerate(_WORD)}


class URError(ValueError):
    def __init__(self, code: str, msg: str):
        super().__init__("%s: %s" % (code, msg))
        self.code = code


# ------------------------------------------------------------------ CBOR


class Tag:
    """A tagged CBOR value (major type 6)."""

    __slots__ = ("tag", "value")

    def __init__(self, tag: int, value):
        self.tag, self.value = tag, value

    def __eq__(self, other):
        return isinstance(other, Tag) and (self.tag, self.value) == (other.tag, other.value)

    def __repr__(self):
        return "Tag(%d, %r)" % (self.tag, self.value)


def _head(major: int, n: int) -> bytes:
    if n < 24:
        return bytes([major << 5 | n])
    for extra, size in ((24, 1), (25, 2), (26, 4), (27, 8)):
        if n < 1 << (8 * size):
            return bytes([major << 5 | extra]) + n.to_bytes(size, "big")
    raise URError("UOL-UR-003", "an integer too large for CBOR")


def cbor_encode(v) -> bytes:
    """Deterministic CBOR (RFC 8949 section 4.2): shortest heads, map keys sorted."""
    if v is True:
        return b"\xf5"
    if v is False:
        return b"\xf4"
    if v is None:
        return b"\xf6"
    if isinstance(v, int):
        return _head(0, v) if v >= 0 else _head(1, -1 - v)
    if isinstance(v, (bytes, bytearray)):
        return _head(2, len(v)) + bytes(v)
    if isinstance(v, str):
        b = v.encode("utf-8")
        return _head(3, len(b)) + b
    if isinstance(v, (list, tuple)):
        return _head(4, len(v)) + b"".join(cbor_encode(x) for x in v)
    if isinstance(v, dict):
        items = sorted((cbor_encode(k), cbor_encode(x)) for k, x in v.items())
        return _head(5, len(items)) + b"".join(k + x for k, x in items)
    if isinstance(v, Tag):
        return _head(6, v.tag) + cbor_encode(v.value)
    raise URError("UOL-UR-003", "cannot encode a %s in CBOR" % type(v).__name__)


def cbor_decode(data: bytes):
    """One CBOR item, the whole input. Indefinite lengths and floats are refused."""
    value, at = _decode(bytes(data), 0, 0)
    if at != len(data):
        raise URError("UOL-UR-003", "%d bytes after the CBOR item" % (len(data) - at))
    return value


def _decode(d: bytes, at: int, depth: int):
    if depth > MAX_DEPTH:
        raise URError("UOL-UR-003", "CBOR nested too deeply")
    if at >= len(d):
        raise URError("UOL-UR-003", "the CBOR item ends early")
    first = d[at]
    major, info = first >> 5, first & 31
    at += 1
    if major == 7:
        simple = {20: False, 21: True, 22: None}
        if info in simple:
            return simple[info], at
        raise URError("UOL-UR-003", "a CBOR float or simple value UR types do not use")
    if info < 24:
        n = info
    elif info in (24, 25, 26, 27):
        size = 1 << (info - 24)
        if at + size > len(d):
            raise URError("UOL-UR-003", "the CBOR item ends early")
        n = int.from_bytes(d[at:at + size], "big")
        at += size
    else:
        raise URError("UOL-UR-003", "indefinite or reserved CBOR lengths are refused")
    if major == 0:
        return n, at
    if major == 1:
        return -1 - n, at
    if major in (2, 3):
        if at + n > len(d):
            raise URError("UOL-UR-003", "a CBOR string runs past the end")
        raw = d[at:at + n]
        if major == 3:
            try:
                return raw.decode("utf-8"), at + n
            except UnicodeDecodeError:
                raise URError("UOL-UR-003", "a CBOR text is not UTF-8") from None
        return raw, at + n
    if major == 4:
        if n > len(d):
            raise URError("UOL-UR-003", "a CBOR array longer than its input")
        out = []
        for _ in range(n):
            v, at = _decode(d, at, depth + 1)
            out.append(v)
        return out, at
    if major == 5:
        if n > len(d):
            raise URError("UOL-UR-003", "a CBOR map longer than its input")
        out = {}
        for _ in range(n):
            k, at = _decode(d, at, depth + 1)
            if isinstance(k, (list, dict, Tag)):
                raise URError("UOL-UR-003", "a CBOR map key UR types do not use")
            if k in out:
                raise URError("UOL-UR-003", "a CBOR map repeats a key")
            v, at = _decode(d, at, depth + 1)
            out[k] = v
        return out, at
    v, at = _decode(d, at, depth + 1)
    return Tag(n, v), at


# ------------------------------------------------------------------ Bytewords and UR


def _crc(data: bytes) -> bytes:
    return (zlib.crc32(data) & 0xFFFFFFFF).to_bytes(4, "big")


def bytewords_minimal(data: bytes) -> str:
    """Minimal Bytewords (first and last letter of each word) with the CRC-32 appended."""
    return "".join(_WORD[b][0] + _WORD[b][3] for b in data + _crc(data))


def bytewords_words(data: bytes) -> str:
    return " ".join(_WORD[b] for b in data + _crc(data))


def from_bytewords_minimal(text: str) -> bytes:
    text = text.lower()
    if len(text) % 2 or len(text) < 10:
        raise URError("UOL-UR-001", "minimal Bytewords come in pairs of letters, with a 4-byte checksum")
    try:
        raw = bytes(_MINIMAL[text[i:i + 2]] for i in range(0, len(text), 2))
    except KeyError:
        raise URError("UOL-UR-001", "a pair of letters that is no Byteword") from None
    body, crc = raw[:-4], raw[-4:]
    if _crc(body) != crc:
        raise URError("UOL-UR-001", "the checksum does not match: a character was misread or changed")
    return body


def encode(ur_type: str, value) -> str:
    """A single-part UR of a CBOR value: `ur:type/bytewords`."""
    _check_type(ur_type)
    return "ur:%s/%s" % (ur_type, bytewords_minimal(cbor_encode(value)))


def encode_parts(ur_type: str, value, max_fragment: int | None = None, extra: int | None = None) -> list:
    """The parts of a UR for an animated QR code. A value that fits in one
    fragment is a single-part UR, alone in the list. Otherwise the list holds
    every fragment once, then `extra` parts that mix several (as many again by
    default), so that a reader that misses frames can still finish."""
    _check_type(ur_type)
    body = cbor_encode(value)
    enc = uol_fountain.Encoder(body, max_fragment or uol_fountain.DEFAULT_FRAGMENT)
    if enc.seq_len == 1:
        return ["ur:%s/%s" % (ur_type, bytewords_minimal(body))]
    count = enc.seq_len + (enc.seq_len if extra is None else max(0, int(extra)))
    out = []
    for _ in range(count):
        part = enc.next_part()
        out.append("ur:%s/%d-%d/%s" % (ur_type, part[0], part[1], bytewords_minimal(cbor_encode(part))))
    return out


def _split(text: str):
    if not isinstance(text, str) or len(text) > MAX_UR:
        raise URError("UOL-UR-001", "a UR is text of at most %d characters" % MAX_UR)
    t = text.strip().lower()
    if not t.startswith("ur:"):
        raise URError("UOL-UR-001", "a UR starts with \"ur:\"")
    parts = t[3:].split("/")
    if len(parts) not in (2, 3):
        raise URError("UOL-UR-001", "a UR is ur:type/data, or ur:type/seq-count/data for one part of several")
    _check_type(parts[0])
    return parts


def decode(text, want: str | None = None):
    """The type and the CBOR value of a UR: one single-part UR, or the list of
    the parts of a multi-part one, in any order, with frames missing."""
    if isinstance(text, (list, tuple)):
        return _decode_parts(list(text), want)
    parts = _split(text)
    if len(parts) == 3:
        raise URError("UOL-UR-002", "this UR is part %s of an animated QR code: pass every part you read, as a "
                                    "list" % parts[1])
    ur_type, body = parts
    if want is not None and ur_type != want:
        raise URError("UOL-UR-001", "this UR is a %s, not a %s" % (ur_type, want))
    return ur_type, cbor_decode(from_bytewords_minimal(body))


def _decode_parts(texts: list, want: str | None):
    if not texts:
        raise URError("UOL-UR-006", "no part was given")
    if len(texts) > uol_fountain.MAX_PARTS:
        raise URError("UOL-UR-001", "at most %d parts" % uol_fountain.MAX_PARTS)
    split = [_split(t) for t in texts]
    if len(split) == 1 and len(split[0]) == 2:
        return decode(texts[0], want)
    types = {p[0] for p in split}
    if len(types) != 1 or any(len(p) != 3 for p in split):
        raise URError("UOL-UR-007", "these parts are not all of one multi-part UR")
    ur_type = types.pop()
    if want is not None and ur_type != want:
        raise URError("UOL-UR-001", "this UR is a %s, not a %s" % (ur_type, want))
    dec = uol_fountain.Decoder()
    try:
        for seq, body in ((p[1], p[2]) for p in split):
            part = cbor_decode(from_bytewords_minimal(body))
            if not (isinstance(part, list) and len(part) == 5 and "%s-%s" % (part[0], part[1]) == seq):
                raise URError("UOL-UR-001", "a part's header %s does not match what it carries" % seq)
            dec.receive(part)
        return ur_type, cbor_decode(dec.message())
    except uol_fountain.FountainError as e:
        raise URError(e.code, str(e)) from None


def _check_type(ur_type: str) -> None:
    if not ur_type or any(c not in "abcdefghijklmnopqrstuvwxyz0123456789-" for c in ur_type):
        raise URError("UOL-UR-001", "a UR type is lower-case letters, digits and hyphens")
