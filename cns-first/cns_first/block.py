"""Known-key AES and DES exercises. Load the external dependency only on use."""

from __future__ import annotations

from dataclasses import dataclass

from ._core import Cipher, require_bytes, unsigned


def _process(
    data: bytes, keys: tuple[bytes, ...], *, decrypt: bool, mode: str,
    initial_block: bytes | None = None, pkcs7: bool = False, des: bool = False,
) -> bytes:
    """Apply the specified layers, with optional padding only at the plaintext boundary."""
    data = require_bytes(data, "message")
    if type(pkcs7) is not bool:
        raise TypeError("pkcs7 must be True or False")
    size = 8 if des else 16
    if mode == "CTR":
        if pkcs7:
            raise ValueError("use pkcs7=False for CTR")
    elif (decrypt or not pkcs7) and len(data) % size:
        raise ValueError(f"{mode} needs a multiple of {size} bytes for this operation")
    if decrypt and pkcs7 and not data:
        raise ValueError("PKCS#7 ciphertext must contain at least one block")

    try:
        from cryptography.hazmat.primitives.ciphers import Cipher as BackendCipher
        from cryptography.hazmat.primitives.ciphers import algorithms, modes
        from cryptography.hazmat.primitives.padding import PKCS7
        if des:
            from cryptography.hazmat.decrepit.ciphers.algorithms import TripleDES
    except ImportError as exc:
        raise ImportError("Install the block cipher dependency with python -m pip install -r requirements.txt") from exc

    if pkcs7 and not decrypt:
        padder = PKCS7(8 * size).padder()
        data = padder.update(data) + padder.finalize()

    if mode == "ECB":
        operation = modes.ECB()
    elif mode == "CBC":
        operation = modes.CBC(initial_block)
    elif mode == "CTR":
        operation = modes.CTR(initial_block)
    else:
        raise ValueError("unsupported mode")

    for key in reversed(keys) if decrypt else keys:
        # DES with a single supplied key is EDE with all three keys equal.
        algorithm = TripleDES(key * 3) if des else algorithms.AES(key)
        cipher = BackendCipher(algorithm, operation)
        context = cipher.decryptor() if decrypt else cipher.encryptor()
        data = context.update(data) + context.finalize()

    if pkcs7 and decrypt:
        unpadder = PKCS7(8 * size).unpadder()
        data = unpadder.update(data) + unpadder.finalize()
    return data


@dataclass(kw_only=True, repr=False)
class AES(Cipher[bytes]):
    """CTR uses an 8-byte nonce and a big-endian counter starting at 1. ECB is explicit."""

    key: bytes | None = None
    mode: str = "CTR"
    nonce: bytes | None = None
    initial_value: int | None = None
    pkcs7: bool = False

    def _input_names(self) -> tuple[str, ...]:
        if self.mode == "CTR":
            return ("key", "nonce")
        if self.mode == "ECB":
            return ("key",)
        raise ValueError("AES mode must be 'CTR' or 'ECB'")

    def _transform(self, data: bytes, *, decrypt: bool) -> bytes:
        key = require_bytes(self.key, "key", 16, 24, 32)
        initial = None
        if self.mode == "CTR":
            nonce = require_bytes(self.nonce, "nonce", 8)
            start = 1 if self.initial_value is None else unsigned(self.initial_value, "initial_value", 64)
            blocks = (len(require_bytes(data, "message")) + 15) // 16
            if start + blocks > 1 << 64:
                raise ValueError("AES-CTR block counter would wrap")
            initial = nonce + start.to_bytes(8, "big")
        elif self.nonce is not None or self.initial_value is not None:
            raise ValueError("ECB takes neither nonce nor initial_value")
        return _process(
            data, (key,), decrypt=decrypt, mode=self.mode,
            initial_block=initial, pkcs7=self.pkcs7,
        )


@dataclass(kw_only=True, repr=False)
class DoubleAES(Cipher[bytes]):
    """Two ECB layers. Supply both full keys in encryption order."""

    key1: bytes | None = None
    key2: bytes | None = None
    pkcs7: bool = False
    _required = ("key1", "key2")

    def _transform(self, data: bytes, *, decrypt: bool) -> bytes:
        keys = (
            require_bytes(self.key1, "key1", 16, 24, 32),
            require_bytes(self.key2, "key2", 16, 24, 32),
        )
        return _process(data, keys, decrypt=decrypt, mode="ECB", pkcs7=self.pkcs7)


@dataclass(kw_only=True, repr=False)
class DES(Cipher[bytes]):
    """Single DES. ECB by default, or CBC with an explicit 8-byte IV."""

    key: bytes | None = None
    mode: str = "ECB"
    iv: bytes | None = None
    pkcs7: bool = False

    def _input_names(self) -> tuple[str, ...]:
        if self.mode == "ECB":
            return ("key",)
        if self.mode == "CBC":
            return ("key", "iv")
        raise ValueError("DES mode must be 'ECB' or 'CBC'")

    def _transform(self, data: bytes, *, decrypt: bool) -> bytes:
        key = require_bytes(self.key, "key", 8)
        if self.mode == "ECB" and self.iv is not None:
            raise ValueError("ECB takes no iv. Set mode='CBC' for a message with an IV.")
        if self.mode == "CBC":
            require_bytes(self.iv, "iv", 8)
        return _process(
            data, (key,), decrypt=decrypt, mode=self.mode,
            initial_block=self.iv, pkcs7=self.pkcs7, des=True,
        )
