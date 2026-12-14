"""Classical ciphers, repeating XOR and the three-rotor machine."""

from __future__ import annotations

from dataclasses import dataclass
from itertools import cycle
from string import ascii_uppercase

from ._core import Cipher, T


@dataclass(kw_only=True, repr=False)
class XOR(Cipher[T]):
    """XOR using a supplied repeating key. Use either bit strings or bytes."""

    key: T | None = None

    def _transform(self, data: T, *, decrypt: bool) -> T:
        key = self.key
        if not key:
            raise ValueError("key cannot be empty")
        if isinstance(key, bytes) and isinstance(data, bytes):
            return bytes(a ^ b for a, b in zip(data, cycle(key)))
        if isinstance(key, str) and isinstance(data, str):
            key = "".join(key.split())
            data = "".join(data.split())
            if not key:
                raise ValueError("key cannot be empty")
            if (set(key) | set(data)) - {"0", "1"}:
                raise ValueError("bit strings may only contain 0 and 1. For text use .encode().")
            return "".join("0" if a == b else "1" for a, b in zip(data, cycle(key)))
        raise TypeError("use two bit strings or two bytes values for XOR")


@dataclass(kw_only=True, repr=False)
class EnigmaMachine(Cipher[str]):
    """Three supplied rotor alphabets. The prompt uses 123 and the Python file uses 321."""

    rotors: tuple[str, str, str] | None = None
    position: int = 0
    order: str = "123"
    _required = ("rotors",)

    def _transform(self, data: str, *, decrypt: bool) -> str:
        if not isinstance(data, str):
            raise TypeError("EnigmaMachine takes text")
        if type(self.position) is not int or self.position < 0:
            raise ValueError("position must be the number of previous letters, starting at 0")
        if self.order not in ("321", "123"):
            raise ValueError("order must be '321' or '123'")
        if not isinstance(self.rotors, (tuple, list)) or len(self.rotors) != 3:
            raise ValueError("supply three rotor alphabets in the order (R1, R2, R3)")

        wiring = []
        for number, rotor in enumerate(self.rotors, 1):
            if not isinstance(rotor, str) or sorted(rotor) != list(ascii_uppercase):
                raise ValueError(f"rotor {number} must contain each uppercase letter A–Z once")
            wiring.append([ord(letter) - 65 for letter in rotor])

        path = [int(n) - 1 for n in self.order]
        if decrypt:
            path.reverse()
        count = self.position
        output = []
        for char in data:
            if not (char.isascii() and char.isalpha()):
                output.append(char)
                continue
            count += 1  # Step before the letter. Carries happen at 26 and 676.
            offsets = (count % 26, count // 26 % 26, count // 676 % 26)
            index = ord(char.upper()) - 65
            for number in path:
                wheel = wiring[number]
                if decrypt:
                    index = (wheel.index(index) - offsets[number]) % 26
                else:
                    index = wheel[(index + offsets[number]) % 26]
            output.append(ascii_uppercase[index])
        return "".join(output)


def bits_to_bytes(bits: str) -> bytes:
    """Read groups of eight bits, preserving leading zeros. Whitespace is ignored."""
    if not isinstance(bits, str):
        raise TypeError("bits must be a string")
    bits = "".join(bits.split())
    if set(bits) - {"0", "1"} or len(bits) % 8:
        raise ValueError("supply complete groups of 8 bits containing only 0 and 1")
    return bytes(int(bits[i:i + 8], 2) for i in range(0, len(bits), 8))


def _text(data: str) -> str:
    if not isinstance(data, str):
        raise TypeError("supply the message as a string")
    return data


@dataclass(kw_only=True, repr=False)
class Substitution(Cipher[str]):
    """A supplied ciphertext alphabet aligned with plaintext A–Z."""

    alphabet: str | None = None
    _required = ("alphabet",)

    def _transform(self, data: str, *, decrypt: bool) -> str:
        value = self.alphabet
        if not isinstance(value, str) or not value.isascii() or sorted(value.upper()) != list(ascii_uppercase):
            raise ValueError("alphabet must contain each of the 26 letters A–Z once")
        plain, cipher = ascii_uppercase, value.upper()
        if decrypt:
            plain, cipher = cipher, plain
        return _text(data).translate(str.maketrans(plain + plain.lower(), cipher + cipher.lower()))


@dataclass(kw_only=True, repr=False)
class Vigenere(Cipher[str]):
    """A–Z Vigenère. By default only ASCII letters consume a key character."""

    key: str | None = None
    advance_on_symbols: bool = False

    def _transform(self, data: str, *, decrypt: bool) -> str:
        key = self.key
        if not isinstance(key, str) or not key.isascii() or not key.isalpha():
            raise ValueError("key must consist of one or more letters A–Z")
        if type(self.advance_on_symbols) is not bool:
            raise TypeError("advance_on_symbols must be True or False")
        shifts = cycle(ord(char) - 65 for char in key.upper())
        result = []
        for char in _text(data):
            if char.isascii() and char.isalpha():
                base = ord("A") if char.isupper() else ord("a")
                shift = next(shifts)
                result.append(chr(base + (ord(char) - base + (-shift if decrypt else shift)) % 26))
            else:
                result.append(char)
                if self.advance_on_symbols:
                    next(shifts)
        return "".join(result)
