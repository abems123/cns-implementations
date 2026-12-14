"""Verification-only exercise for RSA-PSS. Uses a fixed public test vector."""

import json
from base64 import b64decode
from dataclasses import dataclass
from pathlib import Path

from .practice import MissingData


@dataclass(kw_only=True)
class PSSExample:
    """Verify a message against the included practice signature and public key."""

    message: str | None = None

    def missing(self):
        return ("message",) if self.message is None else ()

    def solve(self):
        if self.missing():
            raise MissingData(self.missing())
        if not isinstance(self.message, str):
            raise TypeError("message must be text.")
        try:
            from cryptography.exceptions import InvalidSignature
            from cryptography.hazmat.primitives import hashes, serialization
            from cryptography.hazmat.primitives.asymmetric import padding
        except ImportError as exc:
            raise ImportError("For RSA-PSS use Practice.html or run python -m pip install -r ../requirements.txt.") from exc

        data = json.loads(Path(__file__).with_name("pss_example.json").read_text(encoding="utf-8"))
        public_key = serialization.load_der_public_key(b64decode(data["public_key"]))
        try:
            public_key.verify(
                b64decode(data["signature"]),
                self.message.encode("utf-8"),
                padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32),
                hashes.SHA256(),
            )
        except InvalidSignature:
            return False
        return True
