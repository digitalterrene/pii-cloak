"""Unit tests for declarative policies, vaults, encryption, and chunk-safe streaming."""

from __future__ import annotations

import time
from typing import Any

import pytest

from pii_shield.engine import MaskingEngine
from pii_shield.policy import AVAILABLE_PRESETS, REDACTED_MARKER, load_preset_policy
from pii_shield.vault import (
    EncryptedEnvelopeVault,
    InMemoryVaultStore,
    RedisVaultStore,
    StreamDetokenizer,
    TokenSession,
    VaultEnvelopeError,
)


def test_all_bundled_presets_load_cleanly() -> None:
    for preset in AVAILABLE_PRESETS:
        policy = load_preset_policy(preset)
        assert policy.name == preset


def test_structured_json_policy_actions_and_roundtrip() -> None:
    envelope = EncryptedEnvelopeVault("super-secret-master-key-for-testing-123456")
    engine = MaskingEngine(envelope_vault=envelope, hash_secret_key="hash-secret-key-testing")

    payload = {
        "password": "my-raw-password",
        "firstName": "Lerato",
        "email": "lerato@example.co.za",
        "bio": "Contact Dr. Lerato Nkosi at +27 82 555 0199.",
        "roleTitle": "Staff Engineer",
    }

    res = engine.mask(payload, preset="default", tenant_id="tenant_a")
    assert "password" not in res.masked  # denied
    assert res.masked["firstName"] == "[[PII_PERSON_1]]"
    assert res.masked["email"] == "[[PII_EMAIL_1]]"
    assert "lerato@example.co.za" not in str(res.masked)
    assert res.masked["roleTitle"] == "Staff Engineer"
    assert res.vault_envelope is not None
    assert res.stats.denied_fields == 1

    # Round-trip unmask restores tokenized fields
    restored = engine.unmask(res.masked, vault_envelope=res.vault_envelope, tenant_id="tenant_a")
    assert restored["firstName"] == "Lerato"
    assert restored["email"] == "lerato@example.co.za"
    assert "+27 82 555 0199" in restored["bio"]


def test_analytics_role_uses_deterministic_hmac_hash() -> None:
    engine = MaskingEngine(hash_secret_key="stable-hmac-secret-key")
    r1 = engine.mask("Email a@b.co.za", role="analytics", return_vault=False)
    r2 = engine.mask("Email a@b.co.za", role="analytics", return_vault=False)
    assert r1.masked == r2.masked
    assert "[[HASH_EMAIL_" in r1.masked
    assert "a@b.co.za" not in r1.masked


def test_strict_llm_allowlist_strips_unknown_fields() -> None:
    engine = MaskingEngine()
    res = engine.mask(
        {"title": "Engineer", "secretNote": "should be stripped", "prompt": "Hi a@b.co.za"},
        preset="strict_llm",
        return_vault=False,
    )
    assert "secretNote" not in res.masked
    assert res.masked["title"] == "Engineer"
    assert "[[PII_EMAIL_1]]" in res.masked["prompt"]


def test_popia_preset_masks_sa_id_irreversibly() -> None:
    engine = MaskingEngine()
    res = engine.mask("Applicant SA ID 8001015009087", preset="popia", return_vault=False)
    assert REDACTED_MARKER in res.masked
    assert "8001015009087" not in res.masked


def test_encrypted_envelope_enforces_tenant_aad_and_tamper_detection() -> None:
    vault = EncryptedEnvelopeVault("another-32-byte-secret-key-for-aes-gcm")
    sealed = vault.seal({"[[PII_EMAIL_1]]": "alice@example.com"}, tenant_id="tenant_1")

    assert vault.open(sealed, tenant_id="tenant_1") == {"[[PII_EMAIL_1]]": "alice@example.com"}

    # Wrong tenant must fail GCM tag verification
    with pytest.raises(VaultEnvelopeError):
        vault.open(sealed, tenant_id="tenant_2")

    # Tampered ciphertext must fail
    tampered = sealed[:-4] + ("AAAA" if not sealed.endswith("AAAA") else "BBBB")
    with pytest.raises(VaultEnvelopeError):
        vault.open(tampered, tenant_id="tenant_1")

    # Expired envelope must fail
    expired = vault.seal({"[[PII_EMAIL_1]]": "a@b.com"}, tenant_id="t", ttl_seconds=-1)
    with pytest.raises(VaultEnvelopeError):
        vault.open(expired, tenant_id="t")


def test_in_memory_vault_burn_after_read_and_expiry() -> None:
    store = InMemoryVaultStore()
    vid = store.save({"[[PII_EMAIL_1]]": "a@b.com"}, tenant_id="t1", ttl_seconds=60)
    assert store.load(vid, tenant_id="t2") is None
    assert store.load(vid, tenant_id="t1", burn_after_read=True) == {"[[PII_EMAIL_1]]": "a@b.com"}
    assert store.load(vid, tenant_id="t1") is None

    short_id = store.save({"[[PII_EMAIL_1]]": "x@y.com"}, tenant_id="t1", ttl_seconds=0)
    time.sleep(0.01)
    assert store.load(short_id, tenant_id="t1") is None


def test_redis_vault_encrypts_values_at_rest() -> None:
    class _FakeRedis:
        def __init__(self) -> None:
            self.data: dict[str, str] = {}

        def ping(self) -> bool:
            return True

        def setex(self, key: str, _ttl: int, value: str) -> None:
            self.data[key] = value

        def get(self, key: str) -> str | None:
            return self.data.get(key)

        def getdel(self, key: str) -> str | None:
            return self.data.pop(key, None)

        def delete(self, key: str) -> int:
            return 1 if self.data.pop(key, None) is not None else 0

    fake: Any = _FakeRedis()
    store = RedisVaultStore(
        "redis://fake:6379/0",
        secret_key="redis-encryption-master-key-123456",
        redis_client=fake,
    )
    vid = store.save({"[[PII_EMAIL_1]]": "secret@corp.co.za"}, tenant_id="acme")

    # Raw PII must NEVER appear in Redis storage
    stored_raw = next(iter(fake.data.values()))
    assert "secret@corp.co.za" not in stored_raw

    # Tenant-scoped decryption succeeds and burn_after_read removes key
    assert store.load(vid, tenant_id="acme", burn_after_read=True) == {
        "[[PII_EMAIL_1]]": "secret@corp.co.za"
    }
    assert store.load(vid, tenant_id="acme") is None


def test_stream_detokenizer_handles_arbitrary_chunk_splits() -> None:
    session = TokenSession()
    tok_email = session.register("EMAIL", "alice@example.com")
    tok_name = session.register("PERSON", "Alice Zulu")
    full = f"Hello {tok_name}, we sent a copy to {tok_email}!"

    # Split into worst-case 2-character chunks so every token is torn across boundaries
    detok = StreamDetokenizer(session.export_mapping())
    emitted = [detok.push(full[i : i + 2]) for i in range(0, len(full), 2)]
    emitted.append(detok.flush())
    assert "".join(emitted) == "Hello Alice Zulu, we sent a copy to alice@example.com!"
