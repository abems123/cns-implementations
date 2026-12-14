"""Local arithmetic exercises. Use small practice values only, never real keys."""

from __future__ import annotations

from dataclasses import dataclass, fields
from math import gcd, isqrt

LIMIT = 999_999


class MissingData(ValueError):
    """The supplied worksheet is incomplete. An integer zero is never missing."""

    def __init__(self, names: tuple[str, ...]):
        self.fields = names
        super().__init__("Still needed: " + ", ".join(names))


def _num(value, name, low=0, high=LIMIT):
    if type(value) is not int or not low <= value <= high:
        raise ValueError(f"{name} must be an integer from {low} to {high}.")
    return value


def _prime(n, name):
    _num(n, name, 2)
    if any(n % i == 0 for i in range(2, isqrt(n) + 1)):
        raise ValueError(f"{name} must be prime.")
    return n


class _Sheet:
    def _need(self, *names):
        return tuple(name for name in names if getattr(self, name) is None)

    def missing(self):
        return self._need(*(field.name for field in fields(self)))

    def _check(self, names=None):
        needed = self.missing() if names is None else names
        if needed:
            raise MissingData(needed)


@dataclass(kw_only=True)
class ModPower(_Sheet):
    """Calculate base raised to exponent, modulo modulus."""

    base: int | None = None
    exponent: int | None = None
    modulus: int | None = None

    def solve(self):
        self._check()
        return pow(_num(self.base, "base"), _num(self.exponent, "exponent"),
                   _num(self.modulus, "modulus", 2))


@dataclass(kw_only=True, repr=False)
class RSAKeypair(_Sheet):
    """Build the course's toy key pair from two chosen primes and an exponent."""

    p: int | None = None
    q: int | None = None
    e: int | None = None

    def solve(self):
        self._check()
        p, q = _prime(self.p, "p"), _prime(self.q, "q")
        if p == q or min(p, q) < 3:
            raise ValueError("Choose two different odd primes.")
        n = _num(p * q, "p × q", 3)
        phi = (p - 1) * (q - 1)
        e = _num(self.e, "e", 2, phi - 1)
        if gcd(e, phi) != 1:
            raise ValueError("e and (p − 1)(q − 1) must be coprime.")
        return {"n": n, "phi": phi, "e": e, "d": pow(e, -1, phi)}


@dataclass(kw_only=True, repr=False)
class RSA(_Sheet):
    """Apply a supplied practice exponent to one integer. No padding or text conversion."""

    n: int | None = None
    d: int | None = None
    ciphertext: int | None = None
    e: int | None = None

    def missing(self):
        return self._need("n", "d", "ciphertext")

    def solve(self, ciphertext=None):
        if ciphertext is None:
            ciphertext = self.ciphertext
        self._check(self.missing() if ciphertext is None else self._need("n", "d"))
        n = _num(self.n, "n", 3)
        return pow(_num(ciphertext, "ciphertext", 0, n - 1), _num(self.d, "d", 1), n)

    def encrypt(self, message):
        self._check(self._need("n", "e"))
        n = _num(self.n, "n", 3)
        return pow(_num(message, "message", 0, n - 1), _num(self.e, "e", 1), n)


@dataclass(kw_only=True, repr=False)
class ElGamal(_Sheet):
    """q is the prime modulus. x is the receiver's supplied private exponent."""

    q: int | None = None
    x: int | None = None
    ciphertext: tuple[int, int] | None = None
    alpha: int | None = None

    def missing(self):
        return self._need("q", "x", "ciphertext")

    def _params(self):
        q = _prime(self.q, "q")
        if q < 5:
            raise ValueError("Use a prime q of at least 5.")
        return q, _num(self.x, "x", 1, q - 2)

    def solve(self, ciphertext=None):
        if ciphertext is None:
            ciphertext = self.ciphertext
        self._check(self.missing() if ciphertext is None else self._need("q", "x"))
        if not isinstance(ciphertext, (list, tuple)) or len(ciphertext) != 2:
            raise ValueError("Give one pair (c1, c2).")
        q, x = self._params()
        c1 = _num(ciphertext[0], "c1", 1, q - 1)
        c2 = _num(ciphertext[1], "c2", 1, q - 1)
        key = pow(c1, x, q)
        return c2 * pow(key, -1, q) % q

    def encrypt(self, message, *, k):
        """For reproducing a numerical exercise with the specified ephemeral exponent k."""
        self._check(self._need("q", "x", "alpha"))
        q, x = self._params()
        g = _num(self.alpha, "alpha", 2, q - 1)
        m = _num(message, "message", 1, q - 1)
        k = _num(k, "k", 1, q - 2)
        y = pow(g, x, q)
        return pow(g, k, q), m * pow(y, k, q) % q


@dataclass(kw_only=True, repr=False)
class DiffieHellman(_Sheet):
    """Simulate both classroom participants using their two chosen exponents."""

    q: int | None = None
    alpha: int | None = None
    a: int | None = None
    b: int | None = None

    def solve(self):
        self._check()
        q = _prime(self.q, "q")
        if q < 5:
            raise ValueError("Use a prime q of at least 5.")
        g = _num(self.alpha, "alpha", 2, q - 1)
        a = _num(self.a, "a", 1, q - 2)
        b = _num(self.b, "b", 1, q - 2)
        ya, yb = pow(g, a, q), pow(g, b, q)
        return {"YA": ya, "YB": yb, "Alice": pow(yb, a, q), "Bob": pow(ya, b, q)}


@dataclass(kw_only=True)
class DSA(_Sheet):
    """Check a toy signature using public inputs. z is the exercise's digest integer."""

    p: int | None = None
    q: int | None = None
    g: int | None = None
    y: int | None = None
    z: int | None = None
    r: int | None = None
    s: int | None = None

    def solve(self):
        self._check()
        p, q = _prime(self.p, "p"), _prime(self.q, "q")
        if (p - 1) % q:
            raise ValueError("q must divide p − 1.")
        g = _num(self.g, "g", 2, p - 1)
        y = _num(self.y, "y", 2, p - 1)
        if pow(g, q, p) != 1 or pow(y, q, p) != 1:
            raise ValueError("g and y must belong to the subgroup of order q.")
        z = _num(self.z, "z")
        if type(self.r) is not int or type(self.s) is not int:
            raise ValueError("r and s must be integers.")
        if not (0 < self.r < q and 0 < self.s < q):
            return False
        w = pow(self.s, -1, q)
        u1, u2 = z * w % q, self.r * w % q
        v = (pow(g, u1, p) * pow(y, u2, p) % p) % q
        return v == self.r


@dataclass(kw_only=True)
class KDC(_Sheet):
    """Count long-term symmetric keys in a fully connected class of users."""

    users: int | None = None

    def solve(self):
        self._check()
        n = _num(self.users, "users", 2)
        return {"pairwise": n * (n - 1) // 2, "with_kdc": n}
