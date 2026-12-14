"""PII Shield — Zero-egress hybrid PII & NER masking SDK and FastAPI microservice."""

from pii_shield.config import Settings, get_settings
from pii_shield.engine import MaskingEngine
from pii_shield.policy import (
    AVAILABLE_PRESETS,
    REDACTED_MARKER,
    FieldPolicyRule,
    PiiShieldPolicy,
    PiiShieldPolicyOverride,
    RolePolicyOverride,
    load_policy_from_file,
    load_preset_policy,
)
from pii_shield.recognizers import (
    EntityRecognizer,
    RecognizerRegistry,
    RegexRecognizer,
)
from pii_shield.types import (
    DetectedEntity,
    EntityPolicyAction,
    EntityType,
    FieldPolicyAction,
    MaskResult,
    PolicyMode,
    RedactionStats,
)
from pii_shield.vault import (
    EncryptedEnvelopeVault,
    InMemoryVaultStore,
    RedisVaultStore,
    StreamDetokenizer,
    TokenSession,
    VaultEnvelopeError,
    VaultStore,
)

__version__ = "0.1.0"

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
    "PiiShieldPolicy",
    "PiiShieldPolicyOverride",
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
