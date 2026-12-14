"""Shared input handling for the first CNS exercises."""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import ClassVar, Generic, TypeVar

T = TypeVar("T", str, bytes)


class MissingData(ValueError):
    """The named fields still need values. Zero and empty messages count as values."""

    def __init__(self, model: object, fields: tuple[str, ...]):
        self.fields = fields
        super().__init__(f"{type(model).__name__} needs {', '.join(fields)}")


def require_bytes(value: object, name: str, *sizes: int) -> bytes:
    if not isinstance(value, bytes):
        raise TypeError(f"{name} must be bytes. For hexadecimal text use bytes.fromhex(text).")
    if sizes and len(value) not in sizes:
        options = " or ".join(map(str, sizes))
        raise ValueError(f"{name} must be {options} bytes, got {len(value)}")
    return value


def unsigned(value: object, name: str, bits: int) -> int:
    if type(value) is not int or not 0 <= value < 2**bits:
        raise ValueError(f"{name} must be an unsigned {bits}-bit integer")
    return value


@dataclass(kw_only=True, repr=False)
class Cipher(ABC, Generic[T]):
    """Solve one stored input or a batch of independent messages with supplied settings."""

    ciphertext: T | list[T] | tuple[T, ...] | None = None
    _required: ClassVar[tuple[str, ...]] = ("key",)

    def _input_names(self) -> tuple[str, ...]:
        return self._required

    def _missing_settings(self) -> tuple[str, ...]:
        return tuple(name for name in self._input_names() if getattr(self, name) is None)

    def missing(self) -> tuple[str, ...]:
        """Return the fields still needed for a zero-argument solve()."""
        return self._missing_settings() + (("ciphertext",) if self.ciphertext is None else ())

    def solve(self, ciphertext: T | list[T] | tuple[T, ...] | None = None) -> T | list[T]:
        """Decrypt stored or supplied ciphertext. An argument never replaces the stored data."""
        data = self.ciphertext if ciphertext is None else ciphertext
        if data is None:
            raise MissingData(self, self.missing())
        if missing := self._missing_settings():
            raise MissingData(self, missing)
        if isinstance(data, (tuple, list)):
            result = []
            for index, item in enumerate(data):
                try:
                    result.append(self._transform(item, decrypt=True))
                except (TypeError, ValueError) as exc:
                    raise type(exc)(f"ciphertext[{index}] — {exc}") from exc
            return result
        return self._transform(data, decrypt=True)

    def encrypt(self, plaintext: T) -> T:
        """Encrypt one practice message, starting at the configured position."""
        if missing := self._missing_settings():
            raise MissingData(self, missing)
        return self._transform(plaintext, decrypt=False)

    @abstractmethod
    def _transform(self, data: T, *, decrypt: bool) -> T:
        """Apply the configured cipher to a single message."""
