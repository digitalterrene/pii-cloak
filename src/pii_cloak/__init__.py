"""PII Cloak — Zero-egress hybrid PII & NER masking SDK and FastAPI microservice."""

from pii_cloak.config import Settings, get_settings
from pii_cloak.engine import MaskingEngine
from pii_cloak.policy import (
    AVAILABLE_PRESETS,
    REDACTED_MARKER,
    FieldPolicyRule,
    PiiCloakPolicy,
    PiiCloakPolicyOverride,
    RolePolicyOverride,
    load_policy_from_file,
    load_preset_policy,
)
from pii_cloak.recognizers import (
    EntityRecognizer,
    RecognizerRegistry,
    RegexRecognizer,
)
from pii_cloak.types import (
    DetectedEntity,
    EntityPolicyAction,
    EntityType,
    FieldPolicyAction,
    MaskResult,
    PolicyMode,
    RedactionStats,
)
from pii_cloak.vault import (
    EncryptedEnvelopeVault,
    InMemoryVaultStore,
    RedisVaultStore,
    StreamDetokenizer,
    TokenSession,
    VaultEnvelopeError,
    VaultStore,
)

__version__ = "0.2.0"

__all__ = [
    "AVAILABLE_PRESETS",
    "REDACTED_MARKER",
    "DetectedEntity",
    "EncryptedEnvelopeVault",
    "EntityPolicyAction",
    "EntityRecognizer",
    "EntityType",
    "FieldPolicyAction",
    "FieldPolicyRule",
    "InMemoryVaultStore",
    "MaskResult",
    "MaskingEngine",
    "PiiCloakPolicy",
    "PiiCloakPolicyOverride",
    "PolicyMode",
    "RecognizerRegistry",
    "RedactionStats",
    "RedisVaultStore",
    "RegexRecognizer",
    "RolePolicyOverride",
    "Settings",
    "StreamDetokenizer",
    "TokenSession",
    "VaultEnvelopeError",
    "VaultStore",
    "__version__",
    "get_settings",
    "load_policy_from_file",
    "load_preset_policy",
]
