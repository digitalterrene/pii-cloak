"""Security, key-rotation, config validation, allowlist, and concurrency edge-case tests."""

from __future__ import annotations

import base64
import os
import threading
from concurrent.futures import ThreadPoolExecutor
from typing import Any

import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from pii_cloak.config import Settings
from pii_cloak.engine import MaskingEngine
from pii_cloak.policy.models import PiiCloakPolicy, PiiCloakPolicyOverride
from pii_cloak.policy.store import RedisPolicyStore
from pii_cloak.recognizers import RecognizerRegistry, is_valid_south_african_id
from pii_cloak.types import EntityType
from pii_cloak.vault import (
    EncryptedEnvelopeVault,
    InMemoryVaultStore,
    RedisVaultStore,
    StreamDetokenizer,
    TokenSession,
    VaultEnvelopeError,
)


def test_production_config_requires_explicit_secrets() -> None:
    with pytest.raises(ValueError, match="PII_CLOAK_VAULT_SECRET_KEY"):
        Settings(env="production", hash_secret_key="h" * 32)

    with pytest.raises(ValueError, match="PII_CLOAK_HASH_SECRET_KEY"):
        Settings(env="production", vault_secret_key="v" * 32)

    with pytest.raises(ValueError, match="at least 32 characters"):
        Settings(env="production", vault_secret_key="short", hash_secret_key="h" * 32)

    ok = Settings(
        env="production",
        vault_secret_key="v" * 32,
        hash_secret_key="h" * 32,
        vault_previous_keys="old_key_one_32_bytes_minimum_xx,old_key_two_32_bytes_minimum_xx",
    )
    assert len(ok.parsed_vault_previous_keys) == 2


def test_envelope_key_rotation_opens_old_and_seals_with_new() -> None:
    old_key = "old-master-secret-key-rotation-test-01"
    new_key = "new-master-secret-key-rotation-test-02"

    old_vault = EncryptedEnvelopeVault(old_key)
    old_envelope = old_vault.seal({"[[PII_EMAIL_1]]": "alice@example.com"}, tenant_id="t1")

    rotated_vault = EncryptedEnvelopeVault(new_key, previous_keys=[old_key])
    # Opens envelope sealed with previous key
    assert rotated_vault.open(old_envelope, tenant_id="t1") == {
        "[[PII_EMAIL_1]]": "alice@example.com"
    }

    # New envelopes are sealed with the primary (new) key and cannot be opened by old key alone
    new_envelope = rotated_vault.seal({"[[PII_EMAIL_1]]": "bob@example.com"}, tenant_id="t1")
    with pytest.raises(VaultEnvelopeError):
        old_vault.open(new_envelope, tenant_id="t1")
    assert rotated_vault.open(new_envelope, tenant_id="t1") == {
        "[[PII_EMAIL_1]]": "bob@example.com"
    }


def test_envelope_corrupt_json_plaintext_raises_envelope_error() -> None:
    secret = "corrupt-json-test-secret-key-32bytes"
    vault = EncryptedEnvelopeVault(secret)

    # Seal valid AES-GCM ciphertext containing invalid JSON
    salt = os.urandom(16)
    nonce = os.urandom(12)
    key = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        info=b"pii-cloak-vault-envelope-v1",
    ).derive(secret.encode("utf-8"))
    ct = AESGCM(key).encrypt(nonce, b"{not-valid-json", b"v1:tenant_x")
    bad_env = base64.urlsafe_b64encode(bytes([1]) + salt + nonce + ct).decode("ascii")

    with pytest.raises(VaultEnvelopeError, match="corrupted"):
        vault.open(bad_env, tenant_id="tenant_x")


def test_sa_id_rejects_impossible_calendar_dates() -> None:
    # Construct a Luhn-valid 13-digit string with Feb 30 (990230500908X)
    prefix = "990230500908"
    for check in range(10):
        candidate = f"{prefix}{check}"
        assert not is_valid_south_african_id(candidate)

    # Valid real SA ID still passes
    assert is_valid_south_african_id("8001015009087")


def test_sa_tax_vat_and_bank_account_recognizers() -> None:
    registry = RecognizerRegistry()
    text = (
        "Tax Ref: 9123456789. VAT Number: 4123456789. "
        "PAYE Ref: 7120123456. Bank account number: 62123456789."
    )
    detected = registry.detect(text)
    labels = {e.entity_label for e in detected}
    assert EntityType.TAX_ID.value in labels
    assert EntityType.BANK_ACCOUNT.value in labels


def test_allowlist_email_domains_and_values() -> None:
    engine = MaskingEngine()
    override = PiiCloakPolicyOverride(
        allowlist_email_domains=["@ourcompany.com"],
        allowlist_values=["support@partner.co.za"],
    )
    text = (
        "From ops@ourcompany.com and support@partner.co.za "
        "about customer alice@external.example."
    )
    res = engine.mask(text, override=override, return_vault=False)
    assert "ops@ourcompany.com" in res.masked
    assert "support@partner.co.za" in res.masked
    assert "alice@external.example" not in res.masked
    assert "[[PII_EMAIL_1]]" in res.masked


def test_allowlist_applies_to_structured_tokenize_fields() -> None:
    engine = MaskingEngine()
    policy = PiiCloakPolicy(
        name="domain-allow",
        fields={"email": "tokenize"},
        allowlist_email_domains=["ourcompany.com"],
    )
    res = engine.mask({"email": "admin@ourcompany.com"}, policy=policy, return_vault=False)
    assert res.masked["email"] == "admin@ourcompany.com"
    assert res.stats.tokenized_fields == 0


def test_stream_detokenizer_handles_long_custom_entity_label() -> None:
    long_label = "VERY_LONG_CUSTOM_FINANCIAL_INSTRUMENT_IDENTIFIER_LABEL"
    session = TokenSession()
    tok = session.register(long_label, "ACCT-99887766")
    assert len(tok) > 48

    detok = StreamDetokenizer(session.export_mapping())
    text = f"Ref: {tok} settled."
    emitted = [detok.push(text[i : i + 3]) for i in range(0, len(text), 3)]
    emitted.append(detok.flush())
    assert "".join(emitted) == "Ref: ACCT-99887766 settled."


def test_in_memory_vault_burn_after_read_concurrency_safety() -> None:
    store = InMemoryVaultStore()
    vid = store.save({"[[PII_EMAIL_1]]": "one-shot@example.com"}, tenant_id="t1")

    def _read(_: int) -> dict[str, str] | None:
        return store.load(vid, tenant_id="t1", burn_after_read=True)

    with ThreadPoolExecutor(max_workers=16) as pool:
        results = list(pool.map(_read, range(32)))

    successes = [r for r in results if r is not None]
    assert len(successes) == 1
    assert successes[0] == {"[[PII_EMAIL_1]]": "one-shot@example.com"}


def test_redis_vault_burn_after_read_concurrency_safety() -> None:
    class _AtomicFakeRedis:
        def __init__(self) -> None:
            self._lock = threading.Lock()
            self.data: dict[str, str] = {}

        def setex(self, key: str, _ttl: int, value: str) -> None:
            with self._lock:
                self.data[key] = value

        def getdel(self, key: str) -> str | None:
            with self._lock:
                return self.data.pop(key, None)

        def delete(self, key: str) -> int:
            with self._lock:
                return 1 if self.data.pop(key, None) is not None else 0

    fake: Any = _AtomicFakeRedis()
    store = RedisVaultStore(
        "redis://fake:6379/0",
        secret_key="redis-concurrency-secret-key-32bytes",
        redis_client=fake,
    )
    vid = store.save({"[[PII_EMAIL_1]]": "one-shot-redis@example.com"}, tenant_id="t1")

    def _read(_: int) -> dict[str, str] | None:
        return store.load(vid, tenant_id="t1", burn_after_read=True)

    with ThreadPoolExecutor(max_workers=16) as pool:
        results = list(pool.map(_read, range(32)))

    successes = [r for r in results if r is not None]
    assert len(successes) == 1
    assert successes[0] == {"[[PII_EMAIL_1]]": "one-shot-redis@example.com"}


def test_redis_policy_store_crud() -> None:
    class _FakeHashRedis:
        def __init__(self) -> None:
            self.hashes: dict[str, dict[str, str]] = {}

        def hget(self, key: str, field: str) -> str | None:
            return self.hashes.get(key, {}).get(field)

        def hgetall(self, key: str) -> dict[str, str]:
            return dict(self.hashes.get(key, {}))

        def hset(self, key: str, field: str, value: str) -> int:
            self.hashes.setdefault(key, {})[field] = value
            return 1

        def hdel(self, key: str, field: str) -> int:
            return 1 if self.hashes.get(key, {}).pop(field, None) is not None else 0

    store = RedisPolicyStore("redis://fake:6379/0", redis_client=_FakeHashRedis())
    pol = PiiCloakPolicy(name="finance", fields={"taxNumber": "deny"})
    store.set("tenant_a", "finance", pol)
    assert store.get("tenant_a", "finance") == pol
    assert store.get("tenant_b", "finance") is None
    assert len(store.list("tenant_a")) == 1
    assert store.delete("tenant_a", "finance") is True
    assert store.get("tenant_a", "finance") is None
