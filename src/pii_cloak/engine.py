"""High-level MaskingEngine orchestrating detection, policy enforcement, and vaulting."""

from __future__ import annotations

import re
import secrets
from typing import Any

from pii_cloak.policy.engine import (
    load_preset_policy,
    merge_policy,
    resolve_entity_policy,
    resolve_field_policy,
)
from pii_cloak.policy.models import (
    REDACTED_MARKER,
    PiiCloakPolicy,
    PiiCloakPolicyOverride,
)
from pii_cloak.recognizers.builtin import SENSITIVE_JSON_KEY_MAP
from pii_cloak.recognizers.registry import RecognizerRegistry
from pii_cloak.types import (
    DetectedEntity,
    EntityPolicyAction,
    FieldPolicyAction,
    MaskResult,
    RedactionStats,
)
from pii_cloak.vault.base import (
    SINGLE_TOKEN_RE,
    StreamDetokenizer,
    TokenSession,
    VaultStore,
    detokenize_text,
    hmac_pseudonym,
)
from pii_cloak.vault.envelope import EncryptedEnvelopeVault

_NON_ALPHA_RE = re.compile(r"[^a-z]")


class MaskingEngine:
    """Production orchestrator for PII/NER detection, policy-driven masking, and rehydration."""

    def __init__(
        self,
        *,
        registry: RecognizerRegistry | None = None,
        policy: PiiCloakPolicy | None = None,
        vault_store: VaultStore | None = None,
        envelope_vault: EncryptedEnvelopeVault | None = None,
        hash_secret_key: str | None = None,
        max_json_depth: int = 32,
    ) -> None:
        self.registry = registry or RecognizerRegistry()
        self.default_policy = policy or load_preset_policy("default")
        self.vault_store = vault_store
        self.envelope_vault = envelope_vault
        self._hash_secret_key = hash_secret_key or secrets.token_urlsafe(32)
        self.max_json_depth = max_json_depth

    def detect(
        self,
        text: str,
        *,
        min_confidence: float = 0.0,
        entities: set[str] | None = None,
    ) -> list[DetectedEntity]:
        """Detects PII and NER entities without mutating the input."""
        return self.registry.detect(
            text,
            min_confidence=min_confidence,
            entities_filter=entities,
        )

    def _effective_policy(
        self,
        *,
        policy: PiiCloakPolicy | None = None,
        preset: str | None = None,
        override: PiiCloakPolicyOverride | None = None,
    ) -> PiiCloakPolicy:
        base = policy or (load_preset_policy(preset) if preset else self.default_policy)
        return merge_policy(base, override)

    @staticmethod
    def _is_allowlisted(value: str, label: str, policy: PiiCloakPolicy) -> bool:
        if not policy.allowlist_values and not policy.allowlist_email_domains:
            return False
        normalized = value.strip().lower()
        if not normalized:
            return False
        if policy.allowlist_values and any(
            v.strip().lower() == normalized for v in policy.allowlist_values if v.strip()
        ):
            return True
        if (
            label == "EMAIL"
            and "@" in normalized
            and policy.allowlist_email_domains
        ):
            domain = normalized.rsplit("@", 1)[1]
            for allowed in policy.allowlist_email_domains:
                clean = allowed.strip().lower().lstrip("@")
                if clean and domain == clean:
                    return True
        return False

    def _mask_string(
        self,
        text: str,
        *,
        session: TokenSession,
        policy: PiiCloakPolicy,
        role: str | None,
        stats: RedactionStats,
        min_confidence: float,
    ) -> str:
        if not text or len(text) < 2:
            return text
        if SINGLE_TOKEN_RE.match(text.strip()):
            return text

        entities = self.registry.detect(text, min_confidence=min_confidence)
        if not entities:
            return text

        parts: list[str] = []
        cursor = 0
        for entity in entities:
            parts.append(text[cursor : entity.start])
            label = entity.entity_label
            if self._is_allowlisted(entity.value, label, policy):
                parts.append(entity.value)
                cursor = entity.end
                continue
            action = resolve_entity_policy(policy, label, role)

            if action == EntityPolicyAction.ALLOW:
                parts.append(entity.value)
            elif action == EntityPolicyAction.DENY:
                parts.append(REDACTED_MARKER)
                stats.denied_fields += 1
                stats.total_entities += 1
                stats.by_type[label] = stats.by_type.get(label, 0) + 1
            elif action == EntityPolicyAction.MASK:
                parts.append(REDACTED_MARKER)
                stats.masked_fields += 1
                stats.total_entities += 1
                stats.by_type[label] = stats.by_type.get(label, 0) + 1
            elif action == EntityPolicyAction.HASH:
                parts.append(
                    hmac_pseudonym(entity.value, self._hash_secret_key, entity_label=label)
                )
                stats.hashed_fields += 1
                stats.total_entities += 1
                stats.by_type[label] = stats.by_type.get(label, 0) + 1
            else:
                parts.append(session.register(label, entity.value))
                stats.tokenized_fields += 1
                stats.total_entities += 1
                stats.by_type[label] = stats.by_type.get(label, 0) + 1
            cursor = entity.end

        parts.append(text[cursor:])
        return "".join(parts)

    def _mask_recursive(
        self,
        value: Any,
        *,
        session: TokenSession,
        policy: PiiCloakPolicy,
        role: str | None,
        stats: RedactionStats,
        min_confidence: float,
        current_path: str = "",
        depth: int = 0,
    ) -> Any:
        if depth > self.max_json_depth:
            raise ValueError(f"JSON payload exceeds maximum nesting depth ({self.max_json_depth})")

        if isinstance(value, str):
            return self._mask_string(
                value,
                session=session,
                policy=policy,
                role=role,
                stats=stats,
                min_confidence=min_confidence,
            )

        if isinstance(value, list):
            arr_path = f"{current_path}[]" if current_path else "[]"
            return [
                self._mask_recursive(
                    item,
                    session=session,
                    policy=policy,
                    role=role,
                    stats=stats,
                    min_confidence=min_confidence,
                    current_path=arr_path,
                    depth=depth + 1,
                )
                for item in value
            ]

        if isinstance(value, dict):
            result: dict[str, Any] = {}
            for key, val in value.items():
                key_str = str(key)
                dot_path = f"{current_path}.{key_str}" if current_path else key_str
                rule = resolve_field_policy(policy, key_str, dot_path, role)

                if rule.action == FieldPolicyAction.DENY:
                    stats.denied_fields += 1
                    continue

                if rule.action == FieldPolicyAction.MASK:
                    stats.masked_fields += 1
                    result[key_str] = REDACTED_MARKER
                    continue

                if rule.action == FieldPolicyAction.HASH:
                    if isinstance(val, str) and val.strip():
                        label = self._infer_field_entity(key_str, rule.entity_type)
                        stats.hashed_fields += 1
                        stats.total_entities += 1
                        stats.by_type[label] = stats.by_type.get(label, 0) + 1
                        result[key_str] = hmac_pseudonym(
                            val, self._hash_secret_key, entity_label=label
                        )
                    else:
                        result[key_str] = REDACTED_MARKER
                        stats.masked_fields += 1
                    continue

                if rule.action == FieldPolicyAction.ALLOW:
                    if isinstance(val, dict):
                        result[key_str] = self._mask_recursive(
                            val,
                            session=session,
                            policy=policy,
                            role=role,
                            stats=stats,
                            min_confidence=min_confidence,
                            current_path=dot_path,
                            depth=depth + 1,
                        )
                    else:
                        result[key_str] = val
                    continue

                if rule.action == FieldPolicyAction.TOKENIZE:
                    if isinstance(val, str) and val.strip():
                        label = self._infer_field_entity(key_str, rule.entity_type)
                        if self._is_allowlisted(val, label, policy):
                            result[key_str] = val
                        else:
                            result[key_str] = session.register(label, val)
                            stats.tokenized_fields += 1
                            stats.total_entities += 1
                            stats.by_type[label] = stats.by_type.get(label, 0) + 1
                    else:
                        result[key_str] = self._mask_recursive(
                            val,
                            session=session,
                            policy=policy,
                            role=role,
                            stats=stats,
                            min_confidence=min_confidence,
                            current_path=dot_path,
                            depth=depth + 1,
                        )
                    continue

                # Default ("scan")
                result[key_str] = self._mask_recursive(
                    val,
                    session=session,
                    policy=policy,
                    role=role,
                    stats=stats,
                    min_confidence=min_confidence,
                    current_path=dot_path,
                    depth=depth + 1,
                )
            return result

        return value

    @staticmethod
    def _infer_field_entity(key: str, explicit: str | None) -> str:
        if explicit:
            return explicit.strip().upper()
        normalized = _NON_ALPHA_RE.sub("", key.lower())
        mapped = SENSITIVE_JSON_KEY_MAP.get(normalized)
        return mapped.value if mapped else "PERSON"

    def mask(
        self,
        payload: Any,
        *,
        policy: PiiCloakPolicy | None = None,
        preset: str | None = None,
        override: PiiCloakPolicyOverride | None = None,
        role: str | None = None,
        min_confidence: float = 0.0,
        tenant_id: str = "default",
        ttl_seconds: int = 300,
        return_vault: bool = True,
        session: TokenSession | None = None,
        vault_id: str | None = None,
        vault_envelope: str | None = None,
    ) -> MaskResult:
        """Masks free text or structured JSON and optionally persists/seals the token vault.

        Pass `session`, `vault_id`, or `vault_envelope` to continue an existing token session
        across multi-turn or multi-tool calls without token collisions.
        """
        active_policy = self._effective_policy(policy=policy, preset=preset, override=override)
        if session is not None:
            active_session = session
        elif vault_id is not None or vault_envelope is not None:
            existing_mapping = self._resolve_mapping(
                vault_id=vault_id,
                vault_envelope=vault_envelope,
                session=None,
                tenant_id=tenant_id,
                burn_after_read=False,
            )
            active_session = TokenSession(initial_mapping=existing_mapping)
        else:
            active_session = TokenSession()
        stats = RedactionStats()

        masked = self._mask_recursive(
            payload,
            session=active_session,
            policy=active_policy,
            role=role,
            stats=stats,
            min_confidence=min_confidence,
        )

        out_vault_id: str | None = None
        out_vault_envelope: str | None = None
        if return_vault and active_session.size > 0:
            mapping = active_session.export_mapping()
            if self.vault_store is not None:
                out_vault_id = self.vault_store.save(
                    mapping, tenant_id=tenant_id, ttl_seconds=ttl_seconds
                )
            elif self.envelope_vault is not None:
                out_vault_envelope = self.envelope_vault.seal(
                    mapping, tenant_id=tenant_id, ttl_seconds=ttl_seconds
                )

        return MaskResult(
            masked=masked,
            stats=stats,
            vault_id=out_vault_id,
            vault_envelope=out_vault_envelope,
            entities_detected=stats.total_entities,
        )

    def unmask(
        self,
        payload: Any,
        *,
        vault_id: str | None = None,
        vault_envelope: str | None = None,
        session: TokenSession | None = None,
        tenant_id: str = "default",
        burn_after_read: bool = False,
    ) -> Any:
        """Rehydrates `[[PII_<TYPE>_<N>]]` tokens in text or structured JSON."""
        mapping = self._resolve_mapping(
            vault_id=vault_id,
            vault_envelope=vault_envelope,
            session=session,
            tenant_id=tenant_id,
            burn_after_read=burn_after_read,
        )
        if not mapping:
            return payload
        return self._unmask_recursive(payload, mapping)

    def create_stream_detokenizer(
        self,
        *,
        vault_id: str | None = None,
        vault_envelope: str | None = None,
        session: TokenSession | None = None,
        tenant_id: str = "default",
        burn_after_read: bool = False,
    ) -> StreamDetokenizer:
        """Creates a chunk-boundary-safe StreamDetokenizer from a vault or session."""
        mapping = self._resolve_mapping(
            vault_id=vault_id,
            vault_envelope=vault_envelope,
            session=session,
            tenant_id=tenant_id,
            burn_after_read=burn_after_read,
        )
        return StreamDetokenizer(mapping)

    def _resolve_mapping(
        self,
        *,
        vault_id: str | None,
        vault_envelope: str | None,
        session: TokenSession | None,
        tenant_id: str,
        burn_after_read: bool,
    ) -> dict[str, str]:
        if session is not None:
            return session.export_mapping()
        if vault_envelope is not None:
            if self.envelope_vault is None:
                raise ValueError("Engine is not configured with an EncryptedEnvelopeVault")
            return self.envelope_vault.open(vault_envelope, tenant_id=tenant_id)
        if vault_id is not None:
            if self.vault_store is None:
                raise ValueError("Engine is not configured with a stateful VaultStore")
            loaded = self.vault_store.load(
                vault_id, tenant_id=tenant_id, burn_after_read=burn_after_read
            )
            if loaded is None:
                raise KeyError("Vault not found or expired")
            return loaded
        return {}

    def _unmask_recursive(self, value: Any, mapping: dict[str, str], depth: int = 0) -> Any:
        if depth > self.max_json_depth:
            raise ValueError(f"JSON payload exceeds maximum nesting depth ({self.max_json_depth})")
        if isinstance(value, str):
            return detokenize_text(value, mapping)
        if isinstance(value, list):
            return [self._unmask_recursive(item, mapping, depth + 1) for item in value]
        if isinstance(value, dict):
            return {
                str(k): self._unmask_recursive(v, mapping, depth + 1)
                for k, v in value.items()
            }
        return value
