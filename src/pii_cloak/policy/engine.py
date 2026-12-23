"""Policy loader, preset resolver, and dot-path/role precedence engine."""

from __future__ import annotations

import json
from importlib import resources
from pathlib import Path
from typing import Any

import yaml

from pii_cloak.policy.models import (
    FieldPolicyRule,
    FieldRuleInput,
    PiiCloakPolicy,
    PiiCloakPolicyOverride,
    normalize_field_rule,
)
from pii_cloak.types import EntityPolicyAction, FieldPolicyAction, PolicyMode

AVAILABLE_PRESETS: tuple[str, ...] = ("default", "strict_llm", "popia", "gdpr")


def load_preset_policy(name: str = "default") -> PiiCloakPolicy:
    """Loads one of the bundled compliance policy presets."""
    clean = name.strip().lower()
    if clean not in AVAILABLE_PRESETS:
        raise ValueError(
            f"Unknown policy preset '{name}'. Available: {', '.join(AVAILABLE_PRESETS)}"
        )
    preset_file = resources.files("pii_cloak.policy.presets").joinpath(f"{clean}.json")
    raw = json.loads(preset_file.read_text(encoding="utf-8"))
    return PiiCloakPolicy.model_validate(raw)


def load_policy_from_file(path: str | Path) -> PiiCloakPolicy:
    """Loads and validates a YAML or JSON policy file from disk."""
    file_path = Path(path)
    text = file_path.read_text(encoding="utf-8")
    data: Any = (
        yaml.safe_load(text)
        if file_path.suffix.lower() in (".yml", ".yaml")
        else json.loads(text)
    )
    return PiiCloakPolicy.model_validate(data)


def merge_policy(
    base: PiiCloakPolicy,
    override: PiiCloakPolicyOverride | None,
) -> PiiCloakPolicy:
    """Returns a new policy with partial runtime overrides applied."""
    if override is None:
        return base
    return PiiCloakPolicy(
        version=base.version,
        name=base.name,
        description=base.description,
        mode=override.mode or base.mode,
        default_unknown_field_action=(
            override.default_unknown_field_action or base.default_unknown_field_action
        ),
        fields={**base.fields, **(override.fields or {})},
        entities={**base.entities, **(override.entities or {})},
        roles={**base.roles, **(override.roles or {})},
        allowlist_values=list(
            dict.fromkeys([*base.allowlist_values, *(override.allowlist_values or [])])
        ),
        allowlist_email_domains=list(
            dict.fromkeys(
                [*base.allowlist_email_domains, *(override.allowlist_email_domains or [])]
            )
        ),
    )


def _lookup_field(
    field_map: dict[str, FieldRuleInput] | None,
    dot_path: str,
    key: str,
) -> FieldPolicyRule | None:
    if not field_map:
        return None

    # 1. Exact dot-path match (case-sensitive, then case-insensitive)
    if dot_path in field_map:
        return normalize_field_rule(field_map[dot_path])
    lower_path = dot_path.strip().lower()
    for k, v in field_map.items():
        if k.strip().lower() == lower_path:
            return normalize_field_rule(v)

    # 2. Global key name match (case-sensitive, then case-insensitive)
    if key in field_map:
        return normalize_field_rule(field_map[key])
    lower_key = key.strip().lower()
    for k, v in field_map.items():
        if k.strip().lower() == lower_key:
            return normalize_field_rule(v)

    return None


def _has_non_deny_descendant(
    field_map: dict[str, FieldRuleInput] | None,
    dot_path: str,
) -> bool:
    if not field_map:
        return False
    prefix_dot = f"{dot_path.strip().lower()}."
    prefix_arr = f"{dot_path.strip().lower()}[]."
    for k, v in field_map.items():
        lk = k.strip().lower()
        if (lk.startswith(prefix_dot) or lk.startswith(prefix_arr)) and (
            normalize_field_rule(v).action != FieldPolicyAction.DENY
        ):
            return True
    return False


def resolve_field_policy(
    policy: PiiCloakPolicy,
    key: str,
    dot_path: str,
    role: str | None = None,
) -> FieldPolicyRule:
    """Resolves the effective rule for a JSON field at `dot_path` under `role`.

    Precedence:
      1. Active role's exact dot-path / global key rule
      2. Base policy's exact dot-path / global key rule
      3. In `allowlist` mode: traverse container if a non-deny descendant exists, else `deny`
      4. In `denylist` mode: `default_unknown_field_action` (defaults to `scan`)
    """
    role_override = policy.roles.get(role) if role else None

    if role_override is not None:
        role_match = _lookup_field(role_override.fields, dot_path, key)
        if role_match is not None:
            return role_match

    base_match = _lookup_field(policy.fields, dot_path, key)
    if base_match is not None:
        return base_match

    effective_mode = (
        role_override.mode if role_override and role_override.mode else policy.mode
    )
    if effective_mode == PolicyMode.ALLOWLIST:
        if _has_non_deny_descendant(
            role_override.fields if role_override else None, dot_path
        ) or _has_non_deny_descendant(policy.fields, dot_path):
            return FieldPolicyRule(action=FieldPolicyAction.SCAN)
        return FieldPolicyRule(action=FieldPolicyAction.DENY)

    default_action = (
        role_override.default_unknown_field_action
        if role_override and role_override.default_unknown_field_action
        else policy.default_unknown_field_action
    )
    return FieldPolicyRule(action=default_action)


def resolve_entity_policy(
    policy: PiiCloakPolicy,
    entity_label: str,
    role: str | None = None,
) -> EntityPolicyAction:
    """Resolves the effective free-text action for a detected entity type."""
    normalized = entity_label.strip().upper()
    role_override = policy.roles.get(role) if role else None
    if role_override and normalized in role_override.entities:
        return role_override.entities[normalized]
    return policy.entities.get(normalized, EntityPolicyAction.TOKENIZE)
