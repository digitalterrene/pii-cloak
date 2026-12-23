"""Ephemeral token session, chunk-safe stream detokenizer, and vault store interface."""

from __future__ import annotations

import hashlib
import hmac
import re
from typing import Protocol, runtime_checkable

TOKEN_PREFIX = "[[PII_"  # noqa: S105
TOKEN_SUFFIX = "]]"  # noqa: S105
TOKEN_REGEX = re.compile(r"\[\[PII_([A-Z0-9_]+)_(\d+)\]\]")
SINGLE_TOKEN_RE = re.compile(r"^\[\[PII_[A-Z0-9_]+_\d+\]\]$")
MAX_PARTIAL_TOKEN_LEN = 48


def hmac_pseudonym(value: str, secret_key: str, *, entity_label: str) -> str:
    """Deterministic, non-reversible HMAC-SHA256 pseudonym for analytics/joins."""
    digest = hmac.new(
        secret_key.encode("utf-8"),
        f"{entity_label}:{value.strip().lower()}".encode(),
        hashlib.sha256,
    ).hexdigest()[:16]
    return f"[[HASH_{entity_label}_{digest}]]"


class StreamDetokenizer:
    """Chunk-boundary-safe streaming detokenizer for live LLM / SSE responses.

    Holds back any trailing partial `[[PII_...` prefix until the closing `]]`
    arrives in a subsequent chunk, guaranteeing zero mangled tokens in streams.
    """

    def __init__(self, token_to_value: dict[str, str]) -> None:
        self._token_to_value = token_to_value
        self._buffer = ""
        longest_token = max((len(k) for k in token_to_value), default=0)
        self._max_partial_len = max(MAX_PARTIAL_TOKEN_LEN, longest_token + len(TOKEN_PREFIX))

    def push(self, chunk: str) -> str:
        """Processes an incoming chunk and emits the safe detokenized prefix."""
        if not self._token_to_value or not chunk:
            return chunk

        self._buffer += chunk
        self._buffer = detokenize_text(self._buffer, self._token_to_value)

        search_start = max(0, len(self._buffer) - self._max_partial_len)
        for idx in range(search_start, len(self._buffer)):
            if self._buffer[idx] != "[":
                continue
            tail = self._buffer[idx:]
            could_be_prefix = TOKEN_PREFIX.startswith(tail) or (
                tail.startswith(TOKEN_PREFIX) and TOKEN_SUFFIX not in tail
            )
            if could_be_prefix:
                safe_out = self._buffer[:idx]
                self._buffer = tail
                return safe_out

        out = self._buffer
        self._buffer = ""
        return out

    def flush(self) -> str:
        """Flushes and detokenizes any remaining buffered characters at stream end."""
        remaining = detokenize_text(self._buffer, self._token_to_value)
        self._buffer = ""
        return remaining


def detokenize_text(text: str, token_to_value: dict[str, str]) -> str:
    """Replaces all complete `[[PII_<TYPE>_<N>]]` tokens in `text`."""
    if not text or not token_to_value or TOKEN_PREFIX not in text:
        return text
    return TOKEN_REGEX.sub(lambda m: token_to_value.get(m.group(0), m.group(0)), text)


class TokenSession:
    """Request-scoped bidirectional mapping between raw PII values and opaque tokens."""

    def __init__(self, initial_mapping: dict[str, str] | None = None) -> None:
        self._value_to_token: dict[str, str] = {}
        self._token_to_value: dict[str, str] = {}
        self._counters: dict[str, int] = {}

        if initial_mapping:
            for token, raw in initial_mapping.items():
                self._token_to_value[token] = raw
                match = TOKEN_REGEX.fullmatch(token)
                if match:
                    label, num_str = match.group(1), match.group(2)
                    num = int(num_str)
                    self._counters[label] = max(self._counters.get(label, 0), num)
                    self._value_to_token[f"{label}:{raw.strip().lower()}"] = token

    def register(self, entity_label: str, raw_value: str) -> str:
        """Registers a raw value and returns its deterministic per-session opaque token."""
        trimmed = raw_value.strip()
        if not trimmed:
            return raw_value

        label = entity_label.strip().upper().replace(" ", "_")
        lookup_key = f"{label}:{trimmed.lower()}"
        existing = self._value_to_token.get(lookup_key)
        if existing is not None:
            return existing

        next_count = self._counters.get(label, 0) + 1
        self._counters[label] = next_count
        token = f"{TOKEN_PREFIX}{label}_{next_count}{TOKEN_SUFFIX}"
        self._value_to_token[lookup_key] = token
        self._token_to_value[token] = trimmed
        return token

    def resolve(self, token: str) -> str | None:
        return self._token_to_value.get(token)

    @property
    def size(self) -> int:
        return len(self._token_to_value)

    @property
    def counters(self) -> dict[str, int]:
        return dict(self._counters)

    def export_mapping(self) -> dict[str, str]:
        """Returns a shallow copy of `{token: raw_value}` for encrypted persistence."""
        return dict(self._token_to_value)

    def detokenize_text(self, text: str) -> str:
        return detokenize_text(text, self._token_to_value)

    def create_stream_detokenizer(self) -> StreamDetokenizer:
        return StreamDetokenizer(self._token_to_value)


@runtime_checkable
class VaultStore(Protocol):
    """Persistence contract for TTL-scoped reversible token vaults."""

    def save(
        self,
        mapping: dict[str, str],
        *,
        tenant_id: str = "default",
        ttl_seconds: int = 300,
    ) -> str:
        """Stores `mapping` and returns a `vault_id`."""
        ...

    def load(
        self,
        vault_id: str,
        *,
        tenant_id: str = "default",
        burn_after_read: bool = False,
    ) -> dict[str, str] | None:
        """Loads `mapping` for `vault_id`, returning `None` if missing or expired."""
        ...

    def delete(self, vault_id: str, *, tenant_id: str = "default") -> bool:
        """Explicitly deletes a vault before its TTL expires."""
        ...
