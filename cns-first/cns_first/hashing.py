"""Forward hash calculations and digest checks for the CNS hashing exercises."""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass
import hashlib
from hmac import compare_digest
import json
from string import hexdigits

from ._core import MissingData, require_bytes


def canonical_json(value: object) -> bytes:
    """Encode a JSON value using the compact, sorted format used in the exercise."""
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False
    ).encode("utf-8")


@dataclass(kw_only=True, repr=False)
class _Hash(ABC):
    message: str | bytes | None = None

    def missing(self) -> tuple[str, ...]:
        return ("message",) if self.message is None else ()

    def solve(self, message: str | bytes | None = None) -> str:
        """Calculate a lowercase hexadecimal digest. Strings are encoded as UTF-8."""
        data = self.message if message is None else message
        if data is None:
            raise MissingData(self, self.missing())
        if isinstance(data, str):
            data = data.encode("utf-8")
        return self._digest(require_bytes(data, "message")).hex()

    def verify(self, expected_hex: str, message: str | bytes | None = None) -> bool:
        """Check a hex digest against the stored or supplied message."""
        if not isinstance(expected_hex, str):
            raise TypeError("expected_hex must be a hexadecimal string")
        expected_hex = expected_hex.strip()
        if len(expected_hex) % 2 or any(c not in hexdigits for c in expected_hex):
            raise ValueError("expected_hex needs two hexadecimal digits per byte")
        return compare_digest(self.solve(message), expected_hex.lower())

    @staticmethod
    @abstractmethod
    def _digest(data: bytes) -> bytes:
        """Compute the raw digest."""


class SHA256(_Hash):
    """Standard SHA-256 from the Python standard library."""

    @staticmethod
    def _digest(data: bytes) -> bytes:
        return hashlib.sha256(data).digest()


class BetterHash(_Hash):
    """Forward calculation of the course's eight-round toy hash."""

    @staticmethod
    def _digest(data: bytes) -> bytes:
        buf = bytearray(data)
        for step in range(8):
            for i, byte in enumerate(buf):
                x = byte ^ ((41 * step + 17 * i) % 256)
                shift = (step + i) % 8
                buf[i] = ((x << shift) | (x >> (8 - shift))) % 256
            for i in range(1, len(buf)):
                buf[i] ^= buf[i - 1]
            buf = buf[1:] + buf[:1]
        return bytes(buf)
