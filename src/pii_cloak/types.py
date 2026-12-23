"""Core domain models and enums for PII Cloak."""

from __future__ import annotations

from enum import StrEnum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field


class EntityType(StrEnum):
    """Canonical PII and NER entity categories supported by PII Cloak."""

    API_SECRET = "API_SECRET"  # noqa: S105
    EMAIL = "EMAIL"
    SA_ID = "SA_ID"
    TAX_ID = "TAX_ID"
    BANK_ACCOUNT = "BANK_ACCOUNT"
    CREDIT_CARD = "CREDIT_CARD"
    IBAN = "IBAN"
    SSN = "SSN"
    PASSPORT = "PASSPORT"
    DOB = "DOB"
    PHONE = "PHONE"
    IP_ADDRESS = "IP_ADDRESS"
    ADDRESS = "ADDRESS"
    PERSON = "PERSON"
    ORGANIZATION = "ORGANIZATION"
    LOCATION = "LOCATION"
    CUSTOM = "CUSTOM"


class FieldPolicyAction(StrEnum):
    """Actions applied to structured JSON fields by the Policy Engine."""

    ALLOW = "allow"
    SCAN = "scan"
    TOKENIZE = "tokenize"
    MASK = "mask"
    HASH = "hash"
    DENY = "deny"


class EntityPolicyAction(StrEnum):
    """Actions applied to free-text detected entities by the Policy Engine."""

    ALLOW = "allow"
    TOKENIZE = "tokenize"
    MASK = "mask"
    HASH = "hash"
    DENY = "deny"


class PolicyMode(StrEnum):
    """Controls how fields not explicitly listed in a policy are handled."""

    DENYLIST = "denylist"
    ALLOWLIST = "allowlist"


class DetectedEntity(BaseModel):
    """A single detected PII/NER span within a text string."""

    model_config = ConfigDict(frozen=True)

    entity_type: EntityType | str
    value: str
    start: int = Field(ge=0)
    end: int = Field(ge=0)
    confidence: float = Field(ge=0.0, le=1.0)
    recognizer: str = "builtin"
    metadata: dict[str, Any] = Field(default_factory=dict)

    @property
    def entity_label(self) -> str:
        """Normalized uppercase string label for token generation & stats."""
        if isinstance(self.entity_type, EntityType):
            return self.entity_type.value
        return str(self.entity_type).strip().upper().replace(" ", "_")


class RedactionStats(BaseModel):
    """Non-PII telemetry summary safe to log and export to Prometheus."""

    total_entities: int = 0
    by_type: dict[str, int] = Field(default_factory=dict)
    denied_fields: int = 0
    masked_fields: int = 0
    hashed_fields: int = 0
    tokenized_fields: int = 0


class MaskResult(BaseModel):
    """Result of masking free text or structured JSON."""

    masked: Any
    stats: RedactionStats
    vault_id: str | None = None
    vault_envelope: str | None = None
    entities_detected: int = 0
