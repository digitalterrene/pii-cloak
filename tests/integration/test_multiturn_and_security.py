"""Integration tests for multi-turn continuation, size guards, request IDs, and docs toggle."""

from __future__ import annotations

import logging

import pytest
from fastapi.testclient import TestClient

from pii_cloak.api.app import create_app
from pii_cloak.config import Settings


def _client(
    *,
    vault_backend: str = "envelope",
    max_text_length: int = 200_000,
    enable_api_docs: bool = True,
) -> TestClient:
    settings = Settings(
        env="test",
        api_keys="alpha-key-for-tests,beta-key-for-tests",
        vault_secret_key="integration-test-vault-secret-key-32bytes",
        hash_secret_key="integration-test-hash-secret-key-32bytes",
        vault_backend=vault_backend,  # type: ignore[arg-type]
        max_text_length=max_text_length,
        enable_api_docs=enable_api_docs,
    )
    return TestClient(create_app(settings=settings))


def test_multiturn_mask_continuation_prevents_token_collisions() -> None:
    client = _client(vault_backend="envelope")
    headers = {"Authorization": "Bearer alpha-key-for-tests"}

    r1 = client.post("/v1/mask", json={"payload": "Call jon@example.com"}, headers=headers)
    assert r1.status_code == 200
    b1 = r1.json()
    assert b1["masked"] == "Call [[PII_EMAIL_1]]"
    env1 = b1["vault_envelope"]

    # Turn 2 passes env1: new email gets _2, repeated email reuses _1
    r2 = client.post(
        "/v1/mask",
        json={
            "payload": "CC sarah@example.com and jon@example.com",
            "vault_envelope": env1,
        },
        headers=headers,
    )
    assert r2.status_code == 200
    b2 = r2.json()
    assert "[[PII_EMAIL_2]]" in b2["masked"]
    assert "[[PII_EMAIL_1]]" in b2["masked"]
    env2 = b2["vault_envelope"]

    # Merged envelope unmasks both Turn 1 and Turn 2 tokens cleanly
    u = client.post(
        "/v1/unmask",
        json={
            "payload": f"{b1['masked']} | {b2['masked']}",
            "vault_envelope": env2,
        },
        headers=headers,
    )
    assert u.status_code == 200
    assert (
        u.json()["unmasked"]
        == "Call jon@example.com | CC sarah@example.com and jon@example.com"
    )


def test_multiturn_batch_mask_continuation_merges_vault() -> None:
    client = _client(vault_backend="memory")
    headers = {"Authorization": "Bearer alpha-key-for-tests"}

    first = client.post("/v1/mask", json={"payload": "one@example.com"}, headers=headers).json()
    batch = client.post(
        "/v1/batch/mask",
        json={
            "items": ["two@example.com", {"email": "one@example.com"}],
            "vault_id": first["vault_id"],
        },
        headers=headers,
    )
    assert batch.status_code == 200
    data = batch.json()
    assert data["results"][0]["masked"] == "[[PII_EMAIL_2]]"
    assert data["results"][1]["masked"]["email"] == "[[PII_EMAIL_1]]"
    assert data["vault_id"]

    u = client.post(
        "/v1/unmask",
        json={"payload": "[[PII_EMAIL_1]] and [[PII_EMAIL_2]]", "vault_id": data["vault_id"]},
        headers=headers,
    )
    assert u.status_code == 200
    assert u.json()["unmasked"] == "one@example.com and two@example.com"


def test_inline_policy_on_mask_request() -> None:
    client = _client()
    headers = {"Authorization": "Bearer alpha-key-for-tests"}

    res = client.post(
        "/v1/mask",
        json={
            "payload": {"email": "ops@ourcompany.com", "secret": "drop-me"},
            "policy": {
                "name": "inline-test",
                "fields": {"secret": "deny"},
                "allowlist_email_domains": ["ourcompany.com"],
            },
        },
        headers=headers,
    )
    assert res.status_code == 200
    assert "secret" not in res.json()["masked"]
    assert res.json()["masked"]["email"] == "ops@ourcompany.com"


def test_batch_mask_and_stream_unmask_enforce_413_size_limit() -> None:
    client = _client(max_text_length=1024)
    headers = {"Authorization": "Bearer alpha-key-for-tests"}

    # Each item is < 1024 chars, but combined batch exceeds 1024 bytes
    big_batch = client.post(
        "/v1/batch/mask",
        json={"items": ["a" * 600, "b" * 600]},
        headers=headers,
    )
    assert big_batch.status_code == 413

    # Stream unmask chunks exceeding max_text_length return 413
    masked = client.post("/v1/mask", json={"payload": "x@y.com"}, headers=headers).json()
    big_stream = client.post(
        "/v1/unmask/stream",
        json={
            "chunks": ["a" * 600, "b" * 600],
            "vault_envelope": masked["vault_envelope"],
        },
        headers=headers,
    )
    assert big_stream.status_code == 413


def test_request_id_propagation_in_header_and_audit_log(
    caplog: pytest.LogCaptureFixture,
) -> None:
    client = _client()
    headers = {
        "Authorization": "Bearer alpha-key-for-tests",
        "X-Request-ID": "req-trace-98765",
    }

    with caplog.at_level(logging.INFO):
        res = client.post("/v1/mask", json={"payload": "Reach a@b.com"}, headers=headers)

    assert res.status_code == 200
    assert res.headers["X-Request-ID"] == "req-trace-98765"
    assert any("req-trace-98765" in record.getMessage() for record in caplog.records)


def test_disable_api_docs_option() -> None:
    client = _client(enable_api_docs=False)
    assert client.get("/docs").status_code == 404
    assert client.get("/redoc").status_code == 404
    assert client.get("/openapi.json").status_code == 404
    assert client.get("/reference").status_code == 404
