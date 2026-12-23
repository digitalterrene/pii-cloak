"""Distributed Redis TTL vault store with AES-256-GCM encryption-at-rest."""

from __future__ import annotations

import secrets
from collections.abc import Sequence
from typing import Any

from pii_cloak.vault.envelope import EncryptedEnvelopeVault, VaultEnvelopeError


class RedisVaultStore:
    """Horizontally scalable Redis vault store.

    All token mappings are encrypted with AES-256-GCM *before* writing to Redis so
    a compromised Redis instance or memory dump cannot recover raw PII.
    Requires the optional `pii-cloak[redis]` extra.
    """

    def __init__(
        self,
        redis_url: str,
        *,
        secret_key: str,
        previous_keys: Sequence[str] | None = None,
        key_prefix: str = "pii_cloak:vault",
        redis_client: Any | None = None,
    ) -> None:
        self._crypto = EncryptedEnvelopeVault(secret_key, previous_keys=previous_keys)
        self._key_prefix = key_prefix
        if redis_client is not None:
            self._client = redis_client
        else:
            try:
                import redis
            except ImportError as exc:
                raise ImportError(
                    "RedisVaultStore requires the optional 'redis' extra: "
                    "pip install pii-cloak[redis]"
                ) from exc
            self._client = redis.Redis.from_url(redis_url, decode_responses=True)

    def _redis_key(self, tenant_id: str, vault_id: str) -> str:
        return f"{self._key_prefix}:{tenant_id}:{vault_id}"

    def ping(self) -> bool:
        return bool(self._client.ping())

    def save(
        self,
        mapping: dict[str, str],
        *,
        tenant_id: str = "default",
        ttl_seconds: int = 300,
    ) -> str:
        vault_id = f"vlt_{secrets.token_urlsafe(18)}"
        sealed = self._crypto.seal(mapping, tenant_id=tenant_id, ttl_seconds=ttl_seconds)
        self._client.setex(self._redis_key(tenant_id, vault_id), ttl_seconds, sealed)
        return vault_id

    def load(
        self,
        vault_id: str,
        *,
        tenant_id: str = "default",
        burn_after_read: bool = False,
    ) -> dict[str, str] | None:
        key = self._redis_key(tenant_id, vault_id)
        if burn_after_read and hasattr(self._client, "getdel"):
            sealed = self._client.getdel(key)
        else:
            sealed = self._client.get(key)
            if sealed is not None and burn_after_read:
                self._client.delete(key)

        if not sealed:
            return None
        try:
            return self._crypto.open(str(sealed), tenant_id=tenant_id)
        except VaultEnvelopeError:
            return None

    def delete(self, vault_id: str, *, tenant_id: str = "default") -> bool:
        return bool(self._client.delete(self._redis_key(tenant_id, vault_id)))
