"""The cost model, and the two structural shortcuts it must catch."""

from __future__ import annotations

from curvecheck import ecdlp
from curvecheck.curves import CURVE25519, P256, P384, P521, SECP256K1, resolve


def test_rho_cost_matches_the_published_numbers() -> None:
    assert ecdlp.rho_bits(P256.n) == 127.8
    assert ecdlp.rho_bits(P384.n) == 191.8
    assert ecdlp.rho_bits(SECP256K1.n) == 127.8
    assert ecdlp.rho_bits(CURVE25519.n) == 125.8
    assert ecdlp.rho_bits(P521.n) == 260.3


def test_rho_operations_are_about_sqrt_pi_over_two_times_n() -> None:
    n = 2**64
    expected = int((3.14159265358979 / 2 * n) ** 0.5)
    assert abs(ecdlp.rho_ops(n) - expected) / expected < 1e-5


def test_embedding_degree_finds_a_small_k_when_one_exists() -> None:
    # A supersingular curve has embedding degree at most 6; 2^2 = 4 and 7 | 4^3 - 1.
    assert ecdlp.embedding_degree(4, 7)[0] == 3
    assert ecdlp.embedding_degree(101, 2)[0] == 1


def test_embedding_degree_caps_out_on_a_real_curve() -> None:
    k, capped = ecdlp.embedding_degree(P256.p, P256.n, limit=200)
    assert k is None and capped


def test_cited_embedding_degrees_are_confirmed() -> None:
    for curve, divisor in ((P256, 3), (P384, 14), (SECP256K1, 6), (CURVE25519, 6), (P521, 4)):
        assert ecdlp.divides_p_pow_k_minus_1(curve.p, curve.n, (curve.n - 1) // divisor)


def test_cost_flags_an_anomalous_curve() -> None:
    from curvecheck.curves import Curve

    # y^2 = x^3 + 3x + 5 over F_97 happens to be a legitimate tiny curve; the
    # anomalous case is constructed by declaring #E = p, which the check reads.
    toy = Curve(
        name="toy",
        shape="short-weierstrass",
        p=97,
        a=2,
        b=3,
        n=97,
        h=1,
        base=(3, 6),
        standard="toy",
        sources=("safecurves",),
    )
    result = ecdlp.cost(toy)
    assert result.anomalous is True


def test_cost_flags_a_supersingular_curve() -> None:
    from curvecheck.curves import Curve

    toy = Curve(
        name="toy",
        shape="short-weierstrass",
        p=97,
        a=2,
        b=3,
        n=98,
        h=1,
        base=(3, 6),
        standard="toy",
        sources=("safecurves",),
    )
    result = ecdlp.cost(toy)
    assert result.supersingular is True  # trace 0: #E = p + 1


def test_cost_reports_cofactor_notes() -> None:
    result = ecdlp.cost(resolve("Curve25519"))
    assert result.cofactor == 8
    assert any("cofactor" in note for note in result.notes)
    assert "best known attack" in result.format()
