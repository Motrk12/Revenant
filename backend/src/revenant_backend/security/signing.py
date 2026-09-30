"""Ed25519 command signing.

The backend (the sole authority) signs every command it issues; the agent verifies the signature
before acting. The private key lives only on the laptop (infra/certs/signing/command-signing.key,
gitignored); the agent ships with the matching public key.

The signed message is the canonical JSON of the command with sorted keys and no insignificant
whitespace, UTF-8 encoded, so backend and agent serialise identically. A per-command ``nonce`` and
``issued_at`` are part of the signed body so a captured command cannot be replayed or altered.
"""

import base64
import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)


def canonical_bytes(command: dict[str, Any]) -> bytes:
    """Deterministic serialization of a command dict — the exact bytes that get signed/verified."""
    return json.dumps(command, sort_keys=True, separators=(",", ":")).encode("utf-8")


def load_private_key(path: str | Path) -> Ed25519PrivateKey:
    key = serialization.load_pem_private_key(Path(path).read_bytes(), password=None)
    if not isinstance(key, Ed25519PrivateKey):
        raise TypeError(f"{path} is not an Ed25519 private key")
    return key


def load_public_key(path: str | Path) -> Ed25519PublicKey:
    key = serialization.load_pem_public_key(Path(path).read_bytes())
    if not isinstance(key, Ed25519PublicKey):
        raise TypeError(f"{path} is not an Ed25519 public key")
    return key


def public_key_from_private(private_key: Ed25519PrivateKey) -> Ed25519PublicKey:
    return private_key.public_key()


class CommandSigner:
    def __init__(self, private_key: Ed25519PrivateKey):
        self._private_key = private_key

    @classmethod
    def from_file(cls, path: str | Path) -> "CommandSigner":
        return cls(load_private_key(path))

    @classmethod
    def generate(cls) -> "CommandSigner":
        """A signer backed by a fresh in-memory key (tests and local dev only)."""
        return cls(Ed25519PrivateKey.generate())

    @property
    def public_key(self) -> Ed25519PublicKey:
        return self._private_key.public_key()

    def public_key_pem(self) -> bytes:
        return self._private_key.public_key().public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )

    def sign(self, command: dict[str, Any]) -> tuple[str, str]:
        """Return (signed_payload_b64, signature_b64) for a command dict."""
        payload = canonical_bytes(command)
        signature = self._private_key.sign(payload)
        return base64.b64encode(payload).decode(), base64.b64encode(signature).decode()


def verify(public_key: Ed25519PublicKey, signed_payload_b64: str, signature_b64: str) -> dict:
    """Verify a signed command; return the decoded command dict or raise InvalidSignature."""
    payload = base64.b64decode(signed_payload_b64)
    signature = base64.b64decode(signature_b64)
    public_key.verify(signature, payload)  # raises InvalidSignature on mismatch
    return json.loads(payload)


def build_command_body(
    *, endpoint_id: int, kind: str, target: str, args: dict[str, Any], nonce: str
) -> dict[str, Any]:
    """Assemble the canonical command body that gets signed. issued_at is UTC ISO-8601."""
    return {
        "args": args,
        "endpoint_id": endpoint_id,
        "issued_at": datetime.now(UTC).isoformat(timespec="seconds"),
        "kind": kind,
        "nonce": nonce,
        "target": target,
    }


__all__ = [
    "CommandSigner",
    "InvalidSignature",
    "build_command_body",
    "canonical_bytes",
    "load_private_key",
    "load_public_key",
    "public_key_from_private",
    "verify",
]
