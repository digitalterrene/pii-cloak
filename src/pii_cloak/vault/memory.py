"""Thread-safe ephemeral in-memory TTL vault store (ideal for local dev & single-node)."""

from __future__ import annotations

import secrets
import threading
import time
from dataclasses import dataclass


@dataclass(slots=True)
class _VaultEntry:
    mapping: dict[str, str]
    expires_at: float


class InMemoryVaultStore:
    """Thread-safe, tenant-scoped, TTL-evicted in-memory vault."""

    def __init__(self, *, max_entries: int = 10_000) -> None:
        self._lock = threading.Lock()
        self._entries: dict[str, _VaultEntry] = {}
        self._max_entries = max_entries

    @staticmethod
    def _scoped_key(tenant_id: str, vault_id: str) -> str:
        return f"{tenant_id}:{vault_id}"

    def _evict_expired(self, now: float) -> None:
        expired = [k for k, v in self._entries.items() if v.expires_at <= now]
        for key in expired:
            del self._entries[key]

    def save(
        self,
        mapping: dict[str, str],
        *,
        tenant_id: str = "default",
        ttl_seconds: int = 300,
    ) -> str:
        vault_id = f"vlt_{secrets.token_urlsafe(18)}"
        now = time.monotonic()
        with self._lock:
            if len(self._entries) >= self._max_entries:
                self._evict_expired(now)
            self._entries[self._scoped_key(tenant_id, vault_id)] = _VaultEntry(
                mapping=dict(mapping),
                expires_at=now + ttl_seconds,
            )
        return vault_id

    def load(
        self,
        vault_id: str,
        *,
        tenant_id: str = "default",
        burn_after_read: bool = False,
    ) -> dict[str, str] | None:
        key = self._scoped_key(tenant_id, vault_id)
        now = time.monotonic()
        with self._lock:
            entry = self._entries.get(key)
            if entry is None:
                return None
            if entry.expires_at <= now:
                del self._entries[key]
                return None
            result = dict(entry.mapping)
            if burn_after_read:
                del self._entries[key]
            return result

    def delete(self, vault_id: str, *, tenant_id: str = "default") -> bool:
        key = self._scoped_key(tenant_id, vault_id)
        with self._lock:
            return self._entries.pop(key, None) is not None
