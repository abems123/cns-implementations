"""Textbook cryptography calculations with explicitly supplied keys.

For classroom arithmetic only: raw RSA, ElGamal and finite-field DH below
are not production-safe protocols. No key recovery or attack dispatch.
"""
from dataclasses import dataclass
import hashlib
import hmac


def _bytes(value):
    if isinstance(value, str):
        return value.encode("utf-8")
    if isinstance(value, bytes):
        return value
    raise TypeError("Expected bytes or UTF-8 text")


def _required(**values):
    missing = [name for name, value in values.items() if value is None]
    if missing:
        raise ValueError("Missing required input: " + ", ".join(missing))


def _range(value, modulus, name):
    if not isinstance(value, int) or not 0 <= value < modulus:
        raise ValueError(f"{name} must be an integer in [0, {modulus})")


@dataclass
class RSA:
    n: int
    e: int
    d: int | None = None
    message: int | None = None
    ciphertext: int | None = None

    def __post_init__(self):
        if self.n <= 1 or self.e <= 0 or (self.d is not None and self.d <= 0):
            raise ValueError("Invalid RSA parameters")

    def encrypt(self, message):
        _range(message, self.n, "message")
        return pow(message, self.e, self.n)

    def decrypt(self, ciphertext):
        _required(d=self.d)
        _range(ciphertext, self.n, "ciphertext")
        return pow(ciphertext, self.d, self.n)

    def solve(self):
        if self.message is not None and self.ciphertext is None:
            return self.encrypt(self.message)
        if self.ciphertext is not None and self.message is None:
            return self.decrypt(self.ciphertext)
        raise ValueError("Supply exactly one of message or ciphertext")


@dataclass
class ElGamal:
    p: int
    g: int
    y: int | None = None
    x: int | None = None
    k: int | None = None
    message: int | None = None
    ciphertext: tuple[int, int] | None = None

    def __post_init__(self):
        if self.p <= 2 or not 1 < self.g < self.p:
            raise ValueError("Invalid ElGamal group parameters")
        if self.x is not None and not 0 < self.x < self.p - 1:
            raise ValueError("Invalid private exponent")
        if self.k is not None and not 0 < self.k < self.p - 1:
            raise ValueError("Invalid ephemeral exponent")

    def encrypt(self, message):
        _required(k=self.k)
        y = self.y
        if y is None and self.x is not None:
            y = pow(self.g, self.x, self.p)
        _required(y=y)
        if not 0 < y < self.p:
            raise ValueError("Invalid public key")
        _range(message, self.p, "message")
        return (pow(self.g, self.k, self.p),
                message * pow(y, self.k, self.p) % self.p)

    def decrypt(self, ciphertext):
        _required(x=self.x)
        c1, c2 = ciphertext
        if not 0 < c1 < self.p:
            raise ValueError("Invalid first ciphertext component")
        _range(c2, self.p, "c2")
        shared = pow(c1, self.x, self.p)
        return c2 * pow(shared, -1, self.p) % self.p

    def solve(self):
        if self.message is not None and self.ciphertext is None:
            return self.encrypt(self.message)
        if self.ciphertext is not None and self.message is None:
            return self.decrypt(self.ciphertext)
        raise ValueError("Supply exactly one of message or ciphertext")


@dataclass
class DSA:
    p: int
    q: int
    g: int
    y: int
    digest: int
    r: int
    s: int

    def solve(self):
        """Verify a signature using the already converted digest integer."""
        if not (self.p > self.q > 1 and (self.p - 1) % self.q == 0
                and 1 < self.g < self.p and 1 < self.y < self.p
                and pow(self.g, self.q, self.p) == 1
                and pow(self.y, self.q, self.p) == 1):
            raise ValueError("Invalid DSA group or public key")
        if not (0 < self.r < self.q and 0 < self.s < self.q):
            return False
        if self.digest < 0:
            raise ValueError("Digest must be nonnegative")
        w = pow(self.s, -1, self.q)
        u1 = self.digest * w % self.q
        u2 = self.r * w % self.q
        v = (pow(self.g, u1, self.p) * pow(self.y, u2, self.p)
             % self.p) % self.q
        return v == self.r


@dataclass
class DiffieHellman:
    p: int
    g: int
    private: int
    peer_public: int | None = None

    def __post_init__(self):
        if not (self.p > 3 and 1 < self.g < self.p - 1
                and 0 < self.private < self.p - 1):
            raise ValueError("Invalid DH parameters")

    def public_key(self):
        return pow(self.g, self.private, self.p)

    def solve(self):
        _required(peer_public=self.peer_public)
        if not 1 < self.peer_public < self.p - 1:
            raise ValueError("Invalid peer public key")
        return pow(self.peer_public, self.private, self.p)


@dataclass
class Hash:
    message: bytes | str
    algorithm: str = "sha256"
    expected: str | None = None

    def solve(self):
        digest = hashlib.new(self.algorithm, _bytes(self.message)).digest()
        if self.expected is None:
            return digest.hex()
        return hmac.compare_digest(digest, bytes.fromhex(self.expected))


@dataclass
class HMAC:
    key: bytes | str
    message: bytes | str
    algorithm: str = "sha256"
    expected: str | None = None

    def solve(self):
        tag = hmac.digest(_bytes(self.key), _bytes(self.message), self.algorithm)
        if self.expected is None:
            return tag.hex()
        return hmac.compare_digest(tag, bytes.fromhex(self.expected))
