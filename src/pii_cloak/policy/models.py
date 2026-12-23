"""Pydantic v2 models for declarative schema-aware and role-aware PII governance policies."""

from __future__ import annotations

from pydantic import BaseModel, Field

from pii_cloak.types import EntityPolicyAction, FieldPolicyAction, PolicyMode

REDACTED_MARKER = "[REDACTED]"


class FieldPolicyRule(BaseModel):
    """Rule governing a structured JSON field or dot-path."""

    action: FieldPolicyAction
    entity_type: str | None = Field(
        default=None,
        description="Entity tag used when action == 'tokenize' (defaults to key map or PERSON).",
    )


FieldRuleInput = FieldPolicyAction | FieldPolicyRule | str


def normalize_field_rule(rule: FieldRuleInput) -> FieldPolicyRule:
    """Coerces string or enum shorthands into a full FieldPolicyRule."""
    if isinstance(rule, FieldPolicyRule):
        return rule
    if isinstance(rule, FieldPolicyAction):
        return FieldPolicyRule(action=rule)
    return FieldPolicyRule(action=FieldPolicyAction(rule))


class RolePolicyOverride(BaseModel):
    """Role-specific overrides layered on top of a base policy."""

    mode: PolicyMode | None = None
    default_unknown_field_action: FieldPolicyAction | None = None
    fields: dict[str, FieldRuleInput] = Field(default_factory=dict)
    entities: dict[str, EntityPolicyAction] = Field(default_factory=dict)


class PiiCloakPolicy(BaseModel):
    """Declarative AI Data Governance & PII Masking Policy (YAML or JSON)."""

    version: str = "1.0.0"
    name: str = "default"
    description: str = ""
    mode: PolicyMode = PolicyMode.DENYLIST
    default_unknown_field_action: FieldPolicyAction = FieldPolicyAction.SCAN
    fields: dict[str, FieldRuleInput] = Field(default_factory=dict)
    entities: dict[str, EntityPolicyAction] = Field(default_factory=dict)
    roles: dict[str, RolePolicyOverride] = Field(default_factory=dict)
    allowlist_values: list[str] = Field(
        default_factory=list,
        description="Exact values (case-insensitive) to skip when masking/tokenizing.",
    )
    allowlist_email_domains: list[str] = Field(
        default_factory=list,
        description="Email domains (e.g. 'ourcompany.com') to leave unmasked.",
    )


class PiiCloakPolicyOverride(BaseModel):
    """Partial runtime override merged onto an active base policy."""

    mode: PolicyMode | None = None
    default_unknown_field_action: FieldPolicyAction | None = None
    fields: dict[str, FieldRuleInput] | None = None
    entities: dict[str, EntityPolicyAction] | None = None
    roles: dict[str, RolePolicyOverride] | None = None
    allowlist_values: list[str] | None = None
    allowlist_email_domains: list[str] | None = None
