"""Strict Pydantic v2 request and response schemas with OpenAPI interactive examples."""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from pii_cloak.policy.models import PiiCloakPolicy, PiiCloakPolicyOverride
from pii_cloak.types import DetectedEntity, RedactionStats


class DetectRequest(BaseModel):
    model_config = ConfigDict(
        json_schema_extra={
            "examples": [
                {
                    "text": (
                        "Hi, my name is Sarah Mokoena. Email sarah@example.co.za "
                        "or call +27 82 555 0199."
                    ),
                    "min_confidence": 0.75,
                }
            ]
        }
    )

    text: str = Field(
        ...,
        min_length=1,
        description="Free text to inspect for PII and NER entities.",
    )
    min_confidence: float = Field(default=0.0, ge=0.0, le=1.0)
    entities: list[str] | None = Field(
        default=None,
        description="Optional allowlist of entity labels to detect (e.g. ['EMAIL', 'PHONE']).",
    )


class DetectResponse(BaseModel):
    entities: list[DetectedEntity]
    count: int


class MaskRequest(BaseModel):
    model_config = ConfigDict(
        json_schema_extra={
            "examples": [
                {
                    "payload": {
                        "password": "secret-password-stripped",
                        "email": "sarah@example.co.za",
                        "notes": "Call Dr. Sarah Mokoena on +27 82 555 0199.",
                    },
                    "preset": "popia",
                    "return_vault": True,
                }
            ]
        }
    )

    payload: Any = Field(
        ...,
        description="Plain text string OR arbitrary JSON object/array to protect.",
    )
    preset: str | None = Field(
        default=None,
        description="Built-in preset ('default', 'strict_llm', 'popia', 'gdpr').",
    )
    policy_name: str | None = Field(
        default=None,
        description="Name of a custom policy created via POST /v1/policies.",
    )
    policy: PiiCloakPolicy | None = Field(
        default=None,
        description=(
            "Optional inline full policy object (takes precedence over preset/policy_name)."
        ),
    )
    role: str | None = Field(
        default=None,
        description="Optional policy role override (e.g. 'default', 'strict', 'analytics').",
    )
    policy_override: PiiCloakPolicyOverride | None = Field(
        default=None,
        description="Optional per-request policy override merged onto the active policy.",
    )
    vault_id: str | None = Field(
        default=None,
        description=(
            "Optional existing stateful vault_id to continue tokens across multi-turn calls."
        ),
    )
    vault_envelope: str | None = Field(
        default=None,
        description=(
            "Optional existing encrypted vault_envelope to continue tokens across multi-turn calls."
        ),
    )
    min_confidence: float = Field(default=0.0, ge=0.0, le=1.0)
    ttl_seconds: int | None = Field(
        default=None,
        ge=10,
        le=86400,
        description="Vault TTL in seconds (defaults to server PII_CLOAK_VAULT_TTL_SECONDS).",
    )
    return_vault: bool = Field(
        default=True,
        description="When true, returns a vault_id or encrypted vault_envelope for unmasking.",
    )


class MaskResponse(BaseModel):
    masked: Any
    stats: RedactionStats
    entities_detected: int
    vault_id: str | None = None
    vault_envelope: str | None = None


class BatchMaskRequest(BaseModel):
    items: list[Any] = Field(..., min_length=1, description="List of texts or JSON objects.")
    preset: str | None = None
    policy_name: str | None = None
    policy: PiiCloakPolicy | None = None
    role: str | None = None
    policy_override: PiiCloakPolicyOverride | None = None
    vault_id: str | None = None
    vault_envelope: str | None = None
    min_confidence: float = Field(default=0.0, ge=0.0, le=1.0)
    ttl_seconds: int | None = Field(default=None, ge=10, le=86400)
    return_vault: bool = True


class BatchMaskResponse(BaseModel):
    results: list[MaskResponse]
    total_items: int
    total_entities_detected: int
    vault_id: str | None = None
    vault_envelope: str | None = None


class UnmaskRequest(BaseModel):
    model_config = ConfigDict(
        json_schema_extra={
            "examples": [
                {
                    "payload": "We emailed [[PII_EMAIL_1]] about your appointment.",
                    "vault_envelope": "<paste-vault_envelope-from-/v1/mask>",
                    "burn_after_read": False,
                }
            ]
        }
    )

    payload: Any = Field(
        ...,
        description="Masked text or JSON containing [[PII_<TYPE>_<N>]] tokens.",
    )
    vault_id: str | None = Field(default=None, description="Vault ID returned by /v1/mask.")
    vault_envelope: str | None = Field(
        default=None,
        description="Stateless AES-256-GCM vault envelope returned by /v1/mask.",
    )
    burn_after_read: bool = Field(
        default=False,
        description="When true with a stateful vault, immediately deletes the vault upon read.",
    )


class UnmaskResponse(BaseModel):
    unmasked: Any


class StreamUnmaskRequest(BaseModel):
    model_config = ConfigDict(
        json_schema_extra={
            "examples": [
                {
                    "chunks": ["Hello [[PII_PER", "SON_1]], sent to [[PII_EMAIL_", "1]]."],
                    "vault_envelope": "<paste-vault_envelope-from-/v1/mask>",
                }
            ]
        }
    )

    chunks: list[str] = Field(
        ...,
        min_length=1,
        description=(
            "Ordered stream chunks (e.g. LLM token deltas) to detokenize safely across boundaries."
        ),
    )
    vault_id: str | None = None
    vault_envelope: str | None = None
    burn_after_read: bool = False


class VaultStatusResponse(BaseModel):
    vault_id: str
    exists: bool
    token_count: int = 0


class PolicyValidateRequest(BaseModel):
    policy: dict[str, Any] = Field(..., description="Custom policy JSON/YAML object to validate.")


class PolicyValidateResponse(BaseModel):
    valid: bool
    policy: PiiCloakPolicy | None = None
    error: str | None = None


class PolicyListResponse(BaseModel):
    presets: list[str]
    custom_policies: list[PiiCloakPolicy]


class PresetsResponse(BaseModel):
    presets: list[str]
    recognizers: list[str]
