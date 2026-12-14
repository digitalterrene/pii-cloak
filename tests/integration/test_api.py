"""End-to-end FastAPI tests for auth, masking, unmasking, streaming, and zero-PII logs."""

from __future__ import annotations

import json
import logging

import pytest
from fastapi.testclient import TestClient

from pii_shield.api.app import create_app
from pii_shield.config import Settings


def _make_client(*, vault_backend: str = "envelope") -> TestClient:
    settings = Settings(
        env="test",
        api_keys="test-secret-key-alpha,test-secret-key-beta",
        allow_unauthenticated=False,
        vault_secret_key="integration-test-vault-secret-key-32bytes",
        hash_secret_key="integration-test-hash-secret-key-32bytes",
        vault_backend=vault_backend,  # type: ignore[arg-type]
    )
    return TestClient(create_app(settings=settings))


def test_health_and_metrics_endpoints() -> None:
    client = _make_client()
    assert client.get("/health/live").json() == {"status": "ok"}
    ready = client.get("/health/ready")
    assert ready.status_code == 200
    assert ready.json()["status"] == "ready"

    metrics = client.get("/metrics")
    assert metrics.status_code == 200
    assert "pii_shield_requests_total" in metrics.text


def test_auth_rejects_missing_or_wrong_bearer_token() -> None:
    client = _make_client()
    assert client.post("/v1/detect", json={"text": "a@b.com"}).status_code == 401
    assert (
        client.post(
            "/v1/detect",
            json={"text": "a@b.com"},
            headers={"Authorization": "Bearer wrong-token"},
        ).status_code
        == 401
    )


def test_detect_mask_unmask_and_zero_pii_logging(caplog: pytest.LogCaptureFixture) -> None:
    client = _make_client(vault_backend="envelope")
    headers = {"Authorization": "Bearer test-secret-key-alpha"}
    raw_email = "topsecret.person@example.co.za"
    raw_text = f"Please email {raw_email} regarding invoice #42."

    with caplog.at_level(logging.INFO):
        detect_res = client.post("/v1/detect", json={"text": raw_text}, headers=headers)
        assert detect_res.status_code == 200
        assert detect_res.json()["count"] == 1

        mask_res = client.post("/v1/mask", json={"payload": raw_text}, headers=headers)
        assert mask_res.status_code == 200
        body = mask_res.json()
        assert raw_email not in body["masked"]
        assert "[[PII_EMAIL_1]]" in body["masked"]
        assert body["vault_envelope"]

        # Zero-PII log invariant: raw email must NEVER appear in any log record
        for record in caplog.records:
            assert raw_email not in record.getMessage()

    # Cross-tenant envelope decryption must fail
    other_headers = {"Authorization": "Bearer test-secret-key-beta"}
    bad_unmask = client.post(
        "/v1/unmask",
        json={"payload": body["masked"], "vault_envelope": body["vault_envelope"]},
        headers=other_headers,
    )
    assert bad_unmask.status_code == 400

    # Authorized tenant unmask succeeds
    good_unmask = client.post(
        "/v1/unmask",
        json={"payload": body["masked"], "vault_envelope": body["vault_envelope"]},
        headers=headers,
    )
    assert good_unmask.status_code == 200
    assert good_unmask.json()["unmasked"] == raw_text


def test_stream_unmask_and_stateful_vault_burn_after_read() -> None:
    client = _make_client(vault_backend="memory")
    headers = {"Authorization": "Bearer test-secret-key-alpha"}

    mask_res = client.post(
        "/v1/mask",
        json={"payload": "Reach alice@example.com now"},
        headers=headers,
    )
    assert mask_res.status_code == 200
    vault_id = mask_res.json()["vault_id"]
    assert vault_id

    stream_res = client.post(
        "/v1/unmask/stream",
        json={
            "chunks": ["Re", "ach [[PII_", "EMAIL_", "1]] now!"],
            "vault_id": vault_id,
            "burn_after_read": True,
        },
        headers=headers,
    )
    assert stream_res.status_code == 200
    deltas = [json.loads(line)["delta"] for line in stream_res.text.strip().splitlines()]
    assert "".join(deltas) == "Reach alice@example.com now!"

    # Second read fails because burn_after_read deleted the vault
    second = client.post(
        "/v1/unmask",
        json={"payload": "[[PII_EMAIL_1]]", "vault_id": vault_id},
        headers=headers,
    )
    assert second.status_code == 404


def test_interactive_scalar_reference_and_openapi_bearer_auth() -> None:
    client = _make_client()
    ref = client.get("/reference")
    assert ref.status_code == 200
    assert "text/html" in ref.headers["content-type"]
    assert "/openapi.json" in ref.text

    schema = client.get("/openapi.json").json()
    schemes = schema["components"]["securitySchemes"]
    assert "BearerAuth" in schemes
    assert schemes["BearerAuth"]["scheme"] == "bearer"


def test_policy_crud_and_vault_lifecycle() -> None:
    client = _make_client(vault_backend="memory")
    headers_a = {"Authorization": "Bearer test-secret-key-alpha"}
    headers_b = {"Authorization": "Bearer test-secret-key-beta"}

    # Create custom policy
    create = client.post(
        "/v1/policies",
        json={
            "name": "support-bot",
            "mode": "denylist",
            "fields": {"secretNote": "deny"},
            "entities": {"EMAIL": "mask", "PHONE": "tokenize"},
        },
        headers=headers_a,
    )
    assert create.status_code == 201
    assert create.json()["name"] == "support-bot"

    # Duplicate create returns 409
    dup = client.post(
        "/v1/policies",
        json={"name": "support-bot", "mode": "denylist"},
        headers=headers_a,
    )
    assert dup.status_code == 409

    # Tenant isolation: tenant B cannot see tenant A's custom policy
    assert client.get("/v1/policies/support-bot", headers=headers_b).status_code == 404

    # Read & list
    listed = client.get("/v1/policies", headers=headers_a).json()
    assert any(p["name"] == "support-bot" for p in listed["custom_policies"])
    assert client.get("/v1/policies/support-bot", headers=headers_a).status_code == 200

    # Update policy so EMAIL is tokenized
    updated = client.put(
        "/v1/policies/support-bot",
        json={
            "name": "support-bot",
            "mode": "denylist",
            "fields": {"secretNote": "deny"},
            "entities": {"EMAIL": "tokenize"},
        },
        headers=headers_a,
    )
    assert updated.status_code == 200

    # Mask using custom policy_name & inspect/delete vault
    masked = client.post(
        "/v1/mask",
        json={
            "payload": {"secretNote": "drop-me", "body": "Email alice@example.com"},
            "policy_name": "support-bot",
        },
        headers=headers_a,
    )
    assert masked.status_code == 200
    body = masked.json()
    assert "secretNote" not in body["masked"]
    assert "[[PII_EMAIL_1]]" in body["masked"]["body"]
    vid = body["vault_id"]
    assert vid

    status_res = client.get(f"/v1/vaults/{vid}", headers=headers_a).json()
    assert status_res == {"vault_id": vid, "exists": True, "token_count": 1}

    del_vault = client.delete(f"/v1/vaults/{vid}", headers=headers_a).json()
    assert del_vault == {"deleted": True}

    # Delete custom policy
    del_pol = client.delete("/v1/policies/support-bot", headers=headers_a)
    assert del_pol.status_code == 200
    assert client.get("/v1/policies/support-bot", headers=headers_a).status_code == 404


def test_batch_mask_and_policy_endpoints() -> None:
    client = _make_client()
    headers = {"Authorization": "Bearer test-secret-key-alpha"}

    batch = client.post(
        "/v1/batch/mask",
        json={"items": ["Email a@b.com", {"email": "c@d.com", "password": "secret"}]},
        headers=headers,
    )
    assert batch.status_code == 200
    data = batch.json()
    assert data["total_items"] == 2
    assert "password" not in data["results"][1]["masked"]

    presets = client.get("/v1/policies/presets", headers=headers)
    assert presets.status_code == 200
    assert "popia" in presets.json()["presets"]

    valid = client.post(
        "/v1/policies/validate",
        json={"policy": {"name": "custom", "mode": "allowlist", "fields": {"msg": "scan"}}},
        headers=headers,
    )
    assert valid.status_code == 200
    assert valid.json()["valid"] is True
