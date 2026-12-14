"""Known-parameter stream ciphers for first_challenges."""

from __future__ import annotations

from dataclasses import dataclass
from struct import pack, unpack

from ._core import Cipher, MissingData, require_bytes, unsigned


@dataclass(kw_only=True, repr=False)
class Replanting(Cipher[bytes]):
    """The classroom generator with an explicitly supplied 31-bit seed."""

    seed: int | None = None
    _required = ("seed",)

    def _transform(self, data: bytes, *, decrypt: bool) -> bytes:
        state = unsigned(self.seed, "seed", 31)
        output = bytearray(require_bytes(data, "message"))
        for i, byte in enumerate(output):
            state = (1103515245 * state + 12345) % (1 << 31)
            output[i] = byte ^ ((state >> 16) & 255)
        return bytes(output)


_MASK = 0xFFFFFFFF
_COLUMNS = ((0, 4, 8, 12), (5, 9, 13, 1), (10, 14, 2, 6), (15, 3, 7, 11))
_ROWS = ((0, 1, 2, 3), (5, 6, 7, 4), (10, 11, 8, 9), (15, 12, 13, 14))


def _rotl(word: int, n: int) -> int:
    word &= _MASK
    return ((word << n) & _MASK) | (word >> (32 - n))


def _block(state: tuple[int, ...]) -> bytes:
    words = list(state)
    for _ in range(10):
        for a, b, c, d in _COLUMNS + _ROWS:
            words[b] ^= _rotl(words[a] + words[d], 7)
            words[c] ^= _rotl(words[b] + words[a], 9)
            words[d] ^= _rotl(words[c] + words[b], 13)
            words[a] ^= _rotl(words[d] + words[c], 18)
    return pack("<16I", *((x + y) & _MASK for x, y in zip(words, state)))


@dataclass(kw_only=True, repr=False)
class Salsa20(Cipher[bytes]):
    """Salsa20/20 for class examples. Position counts 64-byte blocks from zero."""

    key: bytes | None = None
    nonce: bytes | None = None
    position: int = 0
    _required = ("key", "nonce")

    def initial_state(self) -> tuple[int, ...]:
        """Build the 16 words from the supplied inputs, in row order as on slide 54."""
        if missing := self._missing_settings():
            raise MissingData(self, missing)
        key = require_bytes(self.key, "key", 16, 32)
        nonce = require_bytes(self.nonce, "nonce", 8)
        pos = unsigned(self.position, "position", 64)
        constants = b"expand 16-byte k" if len(key) == 16 else b"expand 32-byte k"
        a, b, c, d = unpack("<4I", constants)
        k = unpack("<8I", key * 2 if len(key) == 16 else key)
        return (a, *k[:4], b, *unpack("<2I", nonce), pos & _MASK, pos >> 32, c, *k[4:], d)

    def _transform(self, data: bytes, *, decrypt: bool) -> bytes:
        data = require_bytes(data, "message")
        state = self.initial_state()
        n_blocks = (len(data) + 63) // 64
        if self.position + n_blocks > 1 << 64:
            raise ValueError("Salsa20 block counter would wrap")
        output = bytearray()
        for i in range(n_blocks):
            counter = self.position + i
            current = state[:8] + (counter & _MASK, counter >> 32) + state[10:]
            chunk = data[64 * i:64 * (i + 1)]
            output.extend(a ^ b for a, b in zip(chunk, _block(current)))
        return bytes(output)
