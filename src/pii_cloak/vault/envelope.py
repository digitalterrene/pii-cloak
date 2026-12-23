"""Stateless AES-256-GCM encrypted vault envelope with HKDF key derivation and tenant AAD."""

from __future__ import annotations

import base64
import json
import os
import time
from collections.abc import Sequence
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

    def __init__(
        self,
        secret_key: str,
        *,
        previous_keys: Sequence[str] | None = None,
    ) -> None:
        if not secret_key or len(secret_key) < 16:
            raise ValueError("vault_secret_key must be at least 16 characters long")
        self._master_key = secret_key.encode("utf-8")
        self._previous_keys: tuple[bytes, ...] = tuple(
            k.encode("utf-8") for k in (previous_keys or ()) if k and len(k) >= 16
        )

    def _derive_key(self, salt: bytes, master_key: bytes | None = None) -> bytes:
        hkdf = HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=salt,
            info=b"pii-cloak-vault-envelope-v1",
        )
        return hkdf.derive(master_key if master_key is not None else self._master_key)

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
        aad = f"v{version}:{tenant_id}".encode()

        plaintext: bytes | None = None
        for candidate_key in (self._master_key, *self._previous_keys):
            key = self._derive_key(salt, master_key=candidate_key)
            try:
                plaintext = AESGCM(key).decrypt(nonce, ciphertext, aad)
                break
            except InvalidTag:
                continue

        if plaintext is None:
            raise VaultEnvelopeError("Vault envelope authentication failed")

        try:
            data: Any = json.loads(plaintext.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError, ValueError, TypeError) as exc:
            raise VaultEnvelopeError("Vault envelope payload is corrupted") from exc

        if not isinstance(data, dict):
            raise VaultEnvelopeError("Vault envelope payload is invalid")

        try:
            exp = int(data.get("exp", 0))
        except (ValueError, TypeError) as exc:
            raise VaultEnvelopeError("Vault envelope expiry is invalid") from exc

        if exp < int(time.time()):
            raise VaultEnvelopeError("Vault envelope has expired")

        mapping = data.get("m")
        if not isinstance(mapping, dict):
            raise VaultEnvelopeError("Vault envelope payload is invalid")
        return {str(k): str(v) for k, v in mapping.items()}
