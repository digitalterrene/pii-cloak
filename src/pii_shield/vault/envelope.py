"""Stateless AES-256-GCM encrypted vault envelope with HKDF key derivation and tenant AAD."""

from __future__ import annotations

import base64
import json
import os
import time
from typing import Any

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

_ENVELOPE_VERSION = 1
_NONCE_BYTES = 12


class VaultEnvelopeError(ValueError):
    """Raised when an encrypted vault envelope is malformed, tampered, or expired."""


class EncryptedEnvelopeVault:
    """Stateless zero-storage vault using AES-256-GCM authenticated encryption.

    The FastAPI service stores zero PII on disk or in RAM: callers receive an opaque,
    tamper-evident `vault_envelope` string bound to their `tenant_id` and expiry timestamp.
    """

    def __init__(self, secret_key: str) -> None:
        if not secret_key or len(secret_key) < 16:
            raise ValueError("vault_secret_key must be at least 16 characters long")
        self._master_key = secret_key.encode("utf-8")

    def _derive_key(self, salt: bytes) -> bytes:
        hkdf = HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=salt,
            info=b"pii-shield-vault-envelope-v1",
        )
        return hkdf.derive(self._master_key)

    def seal(
        self,
        mapping: dict[str, str],
        *,
        tenant_id: str = "default",
        ttl_seconds: int = 300,
    ) -> str:
        """Encrypts `mapping` into a URL-safe base64 envelope bound to `tenant_id`."""
        salt = os.urandom(16)
        nonce = os.urandom(_NONCE_BYTES)
        key = self._derive_key(salt)
        aad = f"v{_ENVELOPE_VERSION}:{tenant_id}".encode()

        payload = json.dumps(
            {"exp": int(time.time()) + ttl_seconds, "m": mapping},
            separators=(",", ":"),
        ).encode("utf-8")
        ciphertext = AESGCM(key).encrypt(nonce, payload, aad)

        packed = bytes([_ENVELOPE_VERSION]) + salt + nonce + ciphertext
        return base64.urlsafe_b64encode(packed).decode("ascii")

    def open(
        self,
        envelope: str,
        *,
        tenant_id: str = "default",
    ) -> dict[str, str]:
        """Decrypts and validates a `vault_envelope`, enforcing tenant binding and TTL."""
        try:
            raw = base64.urlsafe_b64decode(envelope.encode("ascii"))
        except Exception as exc:
            raise VaultEnvelopeError("Malformed vault envelope encoding") from exc

        if len(raw) < 1 + 16 + _NONCE_BYTES + 16:
            raise VaultEnvelopeError("Vault envelope is truncated")

        version = raw[0]
        if version != _ENVELOPE_VERSION:
            raise VaultEnvelopeError(f"Unsupported vault envelope version: {version}")

        salt = raw[1:17]
        nonce = raw[17 : 17 + _NONCE_BYTES]
        ciphertext = raw[17 + _NONCE_BYTES :]
        key = self._derive_key(salt)
        aad = f"v{version}:{tenant_id}".encode()

        try:
            plaintext = AESGCM(key).decrypt(nonce, ciphertext, aad)
        except InvalidTag as exc:
            raise VaultEnvelopeError("Vault envelope authentication failed") from exc

        data: dict[str, Any] = json.loads(plaintext.decode("utf-8"))
        exp = int(data.get("exp", 0))
        if exp < int(time.time()):
            raise VaultEnvelopeError("Vault envelope has expired")

        mapping = data.get("m")
        if not isinstance(mapping, dict):
            raise VaultEnvelopeError("Vault envelope payload is invalid")
        return {str(k): str(v) for k, v in mapping.items()}
