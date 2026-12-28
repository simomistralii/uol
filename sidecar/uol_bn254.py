"""BN254 (alt_bn128): the curve of Ethereum's pairing precompiles, and Groth16.

The arithmetic is the textbook one, written out so it can be read: G1 over Fq,
G2 over Fq2 = Fq[u]/(u^2 + 1) on the twist y^2 = x^3 + 3/(9 + u), and the
optimal ate pairing into Fq12 = Fq[w]/(w^12 - 18 w^6 + 82), with the final
exponentiation done in one step. It is slow (about a second for a Groth16
check) and is for verifying, never for anything secret: nothing here is
constant time.

`groth16_verify` checks a proof in the format snarkjs writes
(`verification_key.json`, `proof.json`, `public.json`) by the equation
e(-A, B) e(alpha, beta) e(vk_x, gamma) e(C, delta) = 1, with
vk_x = IC[0] + sum(public[i] * IC[i + 1]). Every point is checked to be on its
curve, G2 points to be in the prime-order subgroup, and every public input to be
below the group order, as the precompiles (EIP-196, EIP-197) and snarkjs's own
verifier contract do.
"""

from __future__ import annotations

P = 21888242871839275222246405745257275088696311157297823662689037894645226208583
N = 21888242871839275222246405745257275088548364400416034343698204186575808495617
ATE_LOOP_COUNT = 29793968203157093288
LOG_ATE_LOOP_COUNT = 63

#: the most public inputs a verification key may have here
MAX_PUBLIC = 64


class ZKError(ValueError):
    pass


def _err(code: str, message: str) -> ZKError:
    return ZKError("%s: %s" % (code, message))


# ---------------------------------------------------------------- fields

def _inv(a: int, n: int = P) -> int:
    if a % n == 0:
        raise ZeroDivisionError("no inverse of zero")
    return pow(a, -1, n)


class FQP:
    """An extension field element: coefficients over Fq, reduced by a modulus
    polynomial given by its low coefficients (x^degree = -sum(m_i x^i))."""

    degree = 0
    modulus: tuple = ()

    def __init__(self, coeffs):
        coeffs = [c % P for c in coeffs]
        if len(coeffs) != self.degree:
            raise ValueError("wrong number of coefficients")
        self.c = coeffs

    @classmethod
    def one(cls):
        return cls([1] + [0] * (cls.degree - 1))

    @classmethod
    def zero(cls):
        return cls([0] * cls.degree)

    def __add__(self, other):
        return type(self)([a + b for a, b in zip(self.c, other.c)])

    def __sub__(self, other):
        return type(self)([a - b for a, b in zip(self.c, other.c)])

    def __neg__(self):
        return type(self)([-a for a in self.c])

    def __eq__(self, other):
        return isinstance(other, FQP) and self.c == other.c

    def __hash__(self):
        return hash(tuple(self.c))

    def scale(self, k: int):
        return type(self)([a * k for a in self.c])

    def __mul__(self, other):
        if isinstance(other, int):
            return self.scale(other)
        d = self.degree
        b = [0] * (2 * d - 1)
        for i, x in enumerate(self.c):
            if x:
                for j, y in enumerate(other.c):
                    b[i + j] += x * y
        for exp in range(2 * d - 2, d - 1, -1):
            top = b[exp]
            if top:
                b[exp] = 0
                for i, m in enumerate(self.modulus):
                    b[exp - d + i] -= top * m
        return type(self)(b[:d])

    def __pow__(self, e: int):
        out, base = self.one(), self
        while e:
            if e & 1:
                out = out * base
            base = base * base
            e >>= 1
        return out

    def inv(self):
        # extended Euclid over polynomials, as py_ecc does
        d = self.degree
        lm, hm = [1] + [0] * d, [0] * (d + 1)
        low, high = self.c + [0], list(self.modulus) + [1]
        while _deg(low):
            r = _poly_div(high, low)
            r += [0] * (d + 1 - len(r))
            nm, new = list(hm), list(high)
            for i in range(d + 1):
                for j in range(d + 1 - i):
                    nm[i + j] -= lm[i] * r[j]
                    new[i + j] -= low[i] * r[j]
            nm, new = [x % P for x in nm], [x % P for x in new]
            lm, low, hm, high = nm, new, lm, low
        return type(self)(lm[:d]).scale(_inv(low[0]))

    def __truediv__(self, other):
        return self * other.inv()


def _deg(p):
    d = len(p) - 1
    while d and p[d] == 0:
        d -= 1
    return d


def _poly_div(a, b):
    dega, degb = _deg(a), _deg(b)
    temp = list(a)
    out = [0] * len(a)
    for i in range(dega - degb, -1, -1):
        out[i] = (out[i] + temp[degb + i] * _inv(b[degb])) % P
        for c in range(degb + 1):
            temp[c + i] = (temp[c + i] - out[i] * b[c]) % P
    return [x % P for x in out[:_deg(out) + 1]]


class FQ2(FQP):
    degree = 2
    modulus = (1, 0)


class FQ12(FQP):
    degree = 12
    modulus = (82, 0, 0, 0, 0, 0, -18, 0, 0, 0, 0, 0)


class FQ1:
    """Fq as a one-coefficient field, so the curve code is the same for G1."""

    def __init__(self, v: int):
        self.v = v % P

    def __add__(self, o):
        return FQ1(self.v + o.v)

    def __sub__(self, o):
        return FQ1(self.v - o.v)

    def __neg__(self):
        return FQ1(-self.v)

    def __mul__(self, o):
        return FQ1(self.v * (o if isinstance(o, int) else o.v))

    def __truediv__(self, o):
        return FQ1(self.v * _inv(o.v))

    def __pow__(self, e):
        return FQ1(pow(self.v, e, P))

    def __eq__(self, o):
        return isinstance(o, FQ1) and self.v == o.v

    def __hash__(self):
        return hash(self.v)

    @classmethod
    def zero(cls):
        return cls(0)


# ---------------------------------------------------------------- curves

B1 = FQ1(3)
B2 = FQ2([3, 0]) / FQ2([9, 1])
B12 = FQ12([3] + [0] * 11)

G1 = (FQ1(1), FQ1(2))
G2 = (FQ2([10857046999023057135944570762232829481370756359578518086990519993285655852781,
           11559732032986387107991004021392285783925812861821192530917403151452391805634]),
      FQ2([8495653923123431417604973247489272438418190587263600148770280649306958101930,
           4082367875863433681332203403145435568316851327593401208105741076214120093531]))


def on_curve(pt, b) -> bool:
    if pt is None:
        return True
    x, y = pt
    return y * y - x * x * x == b


def double(pt):
    if pt is None:
        return None
    x, y = pt
    if y == type(y).zero():
        return None
    m = (x * x * 3) / (y * 2)
    nx = m * m - x * 2
    return nx, m * (x - nx) - y


def add(p1, p2):
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    x1, y1 = p1
    x2, y2 = p2
    if x1 == x2:
        return double(p1) if y1 == y2 else None
    m = (y2 - y1) / (x2 - x1)
    nx = m * m - x1 - x2
    return nx, m * (x1 - nx) - y1


def multiply(pt, n: int):
    out = None
    while n:
        if n & 1:
            out = add(out, pt)
        pt = double(pt)
        n >>= 1
    return out


def neg(pt):
    return None if pt is None else (pt[0], -pt[1])


# ---------------------------------------------------------------- the pairing

_W = FQ12([0, 1] + [0] * 10)


def _twist(pt):
    x, y = pt
    xc = [x.c[0] - x.c[1] * 9, x.c[1]]
    yc = [y.c[0] - y.c[1] * 9, y.c[1]]
    nx = FQ12([xc[0]] + [0] * 5 + [xc[1]] + [0] * 5)
    ny = FQ12([yc[0]] + [0] * 5 + [yc[1]] + [0] * 5)
    return nx * (_W * _W), ny * (_W * _W * _W)


def _fq12(pt):
    return FQ12([pt[0].v] + [0] * 11), FQ12([pt[1].v] + [0] * 11)


def _line(p1, p2, t):
    x1, y1 = p1
    x2, y2 = p2
    xt, yt = t
    if x1 != x2:
        m = (y2 - y1) / (x2 - x1)
        return m * (xt - x1) - (yt - y1)
    if y1 == y2:
        m = (x1 * x1 * 3) / (y1 * 2)
        return m * (xt - x1) - (yt - y1)
    return xt - x1


def _miller(q, p):
    """The Miller loop of the optimal ate pairing, before the final exponentiation."""
    if q is None or p is None:
        return FQ12.one()
    r, f = q, FQ12.one()
    for i in range(LOG_ATE_LOOP_COUNT, -1, -1):
        f = f * f * _line(r, r, p)
        r = double(r)
        if ATE_LOOP_COUNT & (1 << i):
            f = f * _line(r, q, p)
            r = add(r, q)
    q1 = (q[0] ** P, q[1] ** P)
    nq2 = (q1[0] ** P, -(q1[1] ** P))
    f = f * _line(r, q1, p)
    r = add(r, q1)
    return f * _line(r, nq2, p)


FINAL_EXPONENT = (P ** 12 - 1) // N


def pairing(q, p) -> FQ12:
    """e(P, Q) for P in G1 and Q in G2."""
    return final_exponentiate(_miller(_twist(q) if q else None, _fq12(p) if p else None))


def final_exponentiate(f: FQ12) -> FQ12:
    return f ** FINAL_EXPONENT


def pairing_check(pairs: list) -> bool:
    """Whether the product of e(P_i, Q_i) is one: what EIP-197's precompile answers."""
    f = FQ12.one()
    for p, q in pairs:
        if p is None or q is None:
            continue
        f = f * _miller(_twist(q), _fq12(p))
    return final_exponentiate(f) == FQ12.one()


# ---------------------------------------------------------------- points from outside

def g1_point(x: int, y: int):
    if not (0 <= x < P and 0 <= y < P):
        raise _err("UOL-ZK-002", "a G1 coordinate is not below the field modulus")
    if x == 0 and y == 0:
        return None
    pt = (FQ1(x), FQ1(y))
    if not on_curve(pt, B1):
        raise _err("UOL-ZK-002", "a G1 point is not on the curve")
    return pt


def g2_point(x0: int, x1: int, y0: int, y1: int):
    """x = x0 + x1 u, y = y0 + y1 u (the order snarkjs writes)."""
    if not all(0 <= c < P for c in (x0, x1, y0, y1)):
        raise _err("UOL-ZK-002", "a G2 coordinate is not below the field modulus")
    if x0 == x1 == y0 == y1 == 0:
        return None
    pt = (FQ2([x0, x1]), FQ2([y0, y1]))
    if not on_curve(pt, B2):
        raise _err("UOL-ZK-002", "a G2 point is not on the twisted curve")
    if multiply(pt, N) is not None:
        raise _err("UOL-ZK-002", "a G2 point is not in the prime-order subgroup")
    return pt


def encode_g1(pt) -> bytes:
    if pt is None:
        return bytes(64)
    return pt[0].v.to_bytes(32, "big") + pt[1].v.to_bytes(32, "big")


def encode_g2(pt) -> bytes:
    """EIP-197 order: each Fq2 element as (imaginary, real)."""
    if pt is None:
        return bytes(128)
    x, y = pt
    return b"".join(c.to_bytes(32, "big") for c in (x.c[1], x.c[0], y.c[1], y.c[0]))


# ---------------------------------------------------------------- Groth16, as snarkjs writes it

def _int(v, what: str) -> int:
    if isinstance(v, bool):
        raise _err("UOL-ZK-001", "%s is a number" % what)
    if isinstance(v, int):
        return v
    if isinstance(v, str) and v.strip().isdigit() and len(v.strip()) <= 80:
        return int(v.strip())
    if isinstance(v, str) and v.startswith(("0x", "0X")) and len(v) <= 66:
        try:
            return int(v, 16)
        except ValueError:
            pass
    raise _err("UOL-ZK-001", "%s is a decimal string or a number" % what)


def _projective(v, what: str, two: bool):
    if not isinstance(v, list) or len(v) not in (2, 3):
        raise _err("UOL-ZK-001", "%s is a point, as snarkjs writes it" % what)
    if two:
        if not all(isinstance(c, list) and len(c) == 2 for c in v):
            raise _err("UOL-ZK-001", "%s is a G2 point, pairs of coordinates" % what)
        if len(v) == 3 and [_int(c, what) for c in v[2]] != [1, 0]:
            raise _err("UOL-ZK-001", "%s is given in affine form, with z = [1, 0]" % what)
        return g2_point(_int(v[0][0], what), _int(v[0][1], what), _int(v[1][0], what), _int(v[1][1], what))
    if len(v) == 3 and _int(v[2], what) != 1:
        raise _err("UOL-ZK-001", "%s is given in affine form, with z = 1" % what)
    return g1_point(_int(v[0], what), _int(v[1], what))


def parse_groth16(vk: dict, proof: dict, public: list) -> dict:
    if not isinstance(vk, dict) or not isinstance(proof, dict) or not isinstance(public, list):
        raise _err("UOL-ZK-001", "a verification key and a proof are maps, the public inputs a list")
    for what, doc in (("the verification key", vk), ("the proof", proof)):
        if doc.get("protocol", "groth16") != "groth16":
            raise _err("UOL-ZK-003", "%s is for %s; only Groth16 is verified" % (what, doc.get("protocol")))
        if doc.get("curve", "bn128") not in ("bn128", "bn254", "alt_bn128"):
            raise _err("UOL-ZK-003", "%s is on %s; this verifier is BN254's (BLS12-381 is uol-core's)"
                       % (what, doc.get("curve")))
    ic = vk.get("IC")
    if not isinstance(ic, list) or not 1 <= len(ic) <= MAX_PUBLIC + 1:
        raise _err("UOL-ZK-001", "the verification key's IC has one point and one per public input, at most %d"
                   % MAX_PUBLIC)
    if "nPublic" in vk and _int(vk["nPublic"], "nPublic") != len(ic) - 1:
        raise _err("UOL-ZK-001", "nPublic does not match the number of IC points")
    if len(public) != len(ic) - 1:
        raise _err("UOL-ZK-004", "the key takes %d public inputs; %d were given" % (len(ic) - 1, len(public)))
    inputs = [_int(x, "a public input") for x in public]
    if any(not 0 <= x < N for x in inputs):
        raise _err("UOL-ZK-004", "a public input is not below the group order")
    return {
        "alpha": _projective(vk.get("vk_alpha_1"), "vk_alpha_1", False),
        "beta": _projective(vk.get("vk_beta_2"), "vk_beta_2", True),
        "gamma": _projective(vk.get("vk_gamma_2"), "vk_gamma_2", True),
        "delta": _projective(vk.get("vk_delta_2"), "vk_delta_2", True),
        "ic": [_projective(p, "IC[%d]" % i, False) for i, p in enumerate(ic)],
        "a": _projective(proof.get("pi_a"), "pi_a", False),
        "b": _projective(proof.get("pi_b"), "pi_b", True),
        "c": _projective(proof.get("pi_c"), "pi_c", False),
        "inputs": inputs,
    }


def groth16_pairs(g: dict) -> list:
    vk_x = g["ic"][0]
    for x, point in zip(g["inputs"], g["ic"][1:]):
        vk_x = add(vk_x, multiply(point, x))
    return [(neg(g["a"]), g["b"]), (g["alpha"], g["beta"]), (vk_x, g["gamma"]), (g["c"], g["delta"])]


def precompile_input(pairs: list) -> bytes:
    """The bytes EIP-197's pairing precompile (address 0x08) takes for these pairs."""
    return b"".join(encode_g1(p) + encode_g2(q) for p, q in pairs)


def groth16_verify(vk: dict, proof: dict, public: list) -> dict:
    g = parse_groth16(vk, proof, public)
    pairs = groth16_pairs(g)
    return {"valid": pairing_check(pairs), "protocol": "groth16", "curve": "bn254",
            "public_inputs": len(g["inputs"]), "pairing_input": precompile_input(pairs).hex()}
