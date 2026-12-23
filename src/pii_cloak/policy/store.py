"""Pluggable tenant-scoped persistence store for custom PII Cloak policies."""

from __future__ import annotations

import threading
from typing import Any, Protocol, runtime_checkable

from pii_cloak.policy.models import PiiCloakPolicy


@runtime_checkable
class PolicyStore(Protocol):
    """Persistence contract for tenant-scoped custom policies."""

    def get(self, tenant_id: str, name: str) -> PiiCloakPolicy | None:
        """Returns a custom policy by normalized name, or None if not found."""
        ...

    def list(self, tenant_id: str) -> list[PiiCloakPolicy]:
        """Lists all custom policies for a tenant."""
        ...

    def set(self, tenant_id: str, name: str, policy: PiiCloakPolicy) -> None:
        """Creates or replaces a custom policy for a tenant."""
        ...

    def delete(self, tenant_id: str, name: str) -> bool:
        """Deletes a custom policy for a tenant, returning True if it existed."""
        ...


class InMemoryPolicyStore:
    """Thread-safe ephemeral in-memory policy store (single-process / dev / test)."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._store: dict[str, dict[str, PiiCloakPolicy]] = {}

    def get(self, tenant_id: str, name: str) -> PiiCloakPolicy | None:
        with self._lock:
            return self._store.get(tenant_id, {}).get(name)

    def list(self, tenant_id: str) -> list[PiiCloakPolicy]:
        with self._lock:
            return list(self._store.get(tenant_id, {}).values())

    def set(self, tenant_id: str, name: str, policy: PiiCloakPolicy) -> None:
        with self._lock:
            self._store.setdefault(tenant_id, {})[name] = policy

    def delete(self, tenant_id: str, name: str) -> bool:
        with self._lock:
            tenant_map = self._store.get(tenant_id)
            if not tenant_map:
                return False
            return tenant_map.pop(name, None) is not None


class RedisPolicyStore:
    """Horizontally scalable Redis-backed custom policy store."""

    def __init__(
        self,
        redis_url: str,
        *,
        key_prefix: str = "pii_cloak:policy",
        redis_client: Any | None = None,
    ) -> None:
        self._key_prefix = key_prefix
        if redis_client is not None:
            self._client = redis_client
        else:
            try:
                import redis
            except ImportError as exc:
                raise ImportError(
                    "RedisPolicyStore requires the optional 'redis' extra: "
                    "pip install pii-cloak[redis]"
                ) from exc
            self._client = redis.Redis.from_url(redis_url, decode_responses=True)

    def _hash_key(self, tenant_id: str) -> str:
        return f"{self._key_prefix}:{tenant_id}"

    def get(self, tenant_id: str, name: str) -> PiiCloakPolicy | None:
        raw = self._client.hget(self._hash_key(tenant_id), name)
        if not raw:
            return None
        return PiiCloakPolicy.model_validate_json(str(raw))

    def list(self, tenant_id: str) -> list[PiiCloakPolicy]:
        all_raw = self._client.hgetall(self._hash_key(tenant_id)) or {}
        return [PiiCloakPolicy.model_validate_json(str(raw)) for raw in all_raw.values()]

    def set(self, tenant_id: str, name: str, policy: PiiCloakPolicy) -> None:
        self._client.hset(self._hash_key(tenant_id), name, policy.model_dump_json())

    def delete(self, tenant_id: str, name: str) -> bool:
        return bool(self._client.hdel(self._hash_key(tenant_id), name))
