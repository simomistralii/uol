"""Arithmetic in a prime field, written out rather than imported.

Everything in this lab is decided by integers: whether a number is prime, what
square roots it has, and what the discrete logarithm in a group of that size
costs. The standard library has none of that, so this module supplies it, small
enough to read and checked against published answers in the test suite.

Two rules the rest of the package relies on:

* ``is_prime`` never guesses. Below 3.3e24 it is deterministic. Above that it
  is Miller-Rabin with the first thirteen primes plus forty bases derived from the
  number itself, so the answer is the same on every machine, every run. A
  number that passes is reported as a probable prime, and callers say so.
* ``sqrt_mod`` returns both roots or neither. It never returns a value that is
  not a square root.
"""

from __future__ import annotations

import random

# Below this bound Miller-Rabin with the first thirteen primes (2 to 41) is a
# proof: it is psi_13, the smallest strong pseudoprime to all thirteen bases
# (Sorenson & Webster 2015; OEIS A014233). The first twelve primes alone only
# reach psi_12 = 318665857834031151167461, which is itself composite and passes
# every one of the twelve, so the thirteenth base is not optional.
DETERMINISTIC_LIMIT = 3_317_044_064_679_887_385_961_981

#: psi_12: composite, and a strong pseudoprime to every prime base up to 37.
PSI_12 = 318_665_857_834_031_151_167_461

_FIRST_PRIMES = (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41)


def isqrt(n: int) -> int:
    """Integer square root, floor, without floating point."""
    if n < 0:
        raise ValueError("isqrt of a negative number")
    if n < 2:
        return n
    x = 1 << ((n.bit_length() + 1) // 2)
    while True:
        y = (x + n // x) // 2
        if y >= x:
            return x
        x = y


def legendre(a: int, p: int) -> int:
    """1 if a is a nonzero square mod p, -1 if not, 0 if a is 0 mod p."""
    a %= p
    if a == 0:
        return 0
    r = pow(a, (p - 1) // 2, p)
    return 1 if r == 1 else -1


def sqrt_mod(a: int, p: int) -> tuple[int, int] | None:
    """Both square roots of a mod p, or None when there are none.

    Tonelli-Shanks. p must be an odd prime; the callers check primality, and an
    even p is refused here because the search for a non-residue below would
    never end.
    """
    if p < 3 or p % 2 == 0:
        raise ValueError("sqrt_mod needs an odd prime modulus")
    a %= p
    if a == 0:
        return (0, 0)
    if legendre(a, p) != 1:
        return None
    if p % 4 == 3:
        r = pow(a, (p + 1) // 4, p)
        return (r, p - r)
    # Write p - 1 = q * 2^s with q odd.
    q, s = p - 1, 0
    while q % 2 == 0:
        q //= 2
        s += 1
    z = 2
    while legendre(z, p) != -1:
        z += 1
    m, c, t, r = s, pow(z, q, p), pow(a, q, p), pow(a, (q + 1) // 2, p)
    while t != 1:
        i, t2 = 0, t
        while t2 != 1:
            t2 = t2 * t2 % p
            i += 1
            if i == m:
                return None
        b = pow(c, 1 << (m - i - 1), p)
        m, c = i, b * b % p
        t, r = t * c % p, r * b % p
    return (r, p - r)


def _miller_rabin_rounds(n: int) -> list[int]:
    """Bases for Miller-Rabin: fixed below the deterministic bound, derived above.

    Deriving the extra bases from n itself keeps the answer reproducible: the
    same number gives the same verdict on every machine.
    """
    if n < DETERMINISTIC_LIMIT:
        return list(_FIRST_PRIMES)
    rng = random.Random(n)
    return list(_FIRST_PRIMES) + [rng.randrange(2, n - 1) for _ in range(40)]


def is_prime(n: int) -> bool:
    """True when n is prime, or a probable prime above the deterministic bound."""
    if n < 2:
        return False
    for prime in _FIRST_PRIMES:
        if n == prime:
            return True
        if n % prime == 0:
            return False
    d, s = n - 1, 0
    while d % 2 == 0:
        d //= 2
        s += 1
    for base in _miller_rabin_rounds(n):
        a = base % n
        if a in (0, 1):
            continue
        x = pow(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(s - 1):
            x = x * x % n
            if x == n - 1:
                break
        else:
            return False
    return True


def is_prime_deterministic(n: int) -> bool:
    """True when n is proven prime, False when it is not or cannot be proven here."""
    if n >= DETERMINISTIC_LIMIT:
        raise ValueError("above the deterministic bound: use is_prime and say probable")
    return is_prime(n)


def factor_trial(n: int, limit: int = 1_000_000) -> tuple[dict[int, int], int]:
    """Trial division up to `limit`: the factors found, and what is left.

    The remainder is 1 when the factorization is complete. A prime remainder is
    folded in; a composite remainder is returned untouched, because calling it a
    factor would claim more than was computed.
    """
    if n < 1:
        raise ValueError("factor_trial needs a positive integer")
    factors: dict[int, int] = {}
    for prime in (2, 3):
        while n % prime == 0:
            factors[prime] = factors.get(prime, 0) + 1
            n //= prime
    divisor, step = 5, 2
    while divisor <= limit and divisor * divisor <= n:
        while n % divisor == 0:
            factors[divisor] = factors.get(divisor, 0) + 1
            n //= divisor
        divisor += step
        step = 6 - step
    if n > 1 and is_prime(n):
        factors[n] = factors.get(n, 0) + 1
        n = 1
    return factors, n


def largest_prime_factor(n: int, limit: int = 1_000_000) -> tuple[int | None, bool]:
    """The largest prime factor found, and whether the factorization finished."""
    factors, remainder = factor_trial(n, limit)
    if remainder != 1:
        return (max(factors) if factors else None), False
    return max(factors), True


def inv(a: int, m: int) -> int:
    """Modular inverse; raises when the inverse does not exist."""
    a %= m
    if a == 0:
        raise ZeroDivisionError("0 has no inverse")
    old_r, r = a, m
    old_s, s = 1, 0
    while r:
        q = old_r // r
        old_r, r = r, old_r - q * r
        old_s, s = s, old_s - q * s
    if old_r != 1:
        raise ZeroDivisionError(f"{a} is not invertible modulo {m}")
    return old_s % m
