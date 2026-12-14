# Production Go-Live Checklist

Use this checklist before routing real production traffic or customer PII through **PII Shield**. Every **Blocker** item must be verified and signed off before go-live.

---

## 1. Cryptography & Secret Management (Blockers)

- [ ] `PII_SHIELD_VAULT_SECRET_KEY` is generated with a CSPRNG (minimum 32 random bytes, e.g. `python -c "import secrets; print(secrets.token_urlsafe(32))"`) and stored in a secrets manager (Vault, AWS Secrets Manager, Coolify Secrets, or K8s Secret — never committed to Git).
- [ ] `PII_SHIELD_HASH_SECRET_KEY` is a **separate** 32-byte CSPRNG secret (not reused from the vault key) if any policy uses the `hash` pseudonymization action.
- [ ] `PII_SHIELD_API_KEYS` contains unique, high-entropy Bearer tokens per calling service/tenant.
- [ ] `PII_SHIELD_ALLOW_UNAUTHENTICATED=false` is explicitly verified in production.
- [ ] Secret rotation cadence (recommended: every 90 days) and zero-downtime rotation steps in [Operations Runbook](./operations-runbook.md#1-secret-and-api-key-rotation) have been rehearsed in staging.

---

## 2. Network, Auth & Zero-Trust Boundaries (Blockers)

- [ ] Service is deployed behind TLS 1.2+ termination (reverse proxy, Traefik/Coolify, or Ingress) — **never** expose plaintext HTTP to the public internet.
- [ ] `PII_SHIELD_CORS_ORIGINS` is empty (server-to-server default) or restricted to explicit trusted origins (`*` is forbidden in production).
- [ ] Unauthenticated smoke check confirms `POST /v1/detect` returns `401 Unauthorized` without a valid Bearer token.
- [ ] Cross-tenant smoke check confirms a `vault_envelope` or `vault_id` created with API Key A is rejected (`400` / `404`) when unmasked with API Key B.
- [ ] Outbound egress firewall/network policy blocks unnecessary internet egress from the PII Shield container (verifying the zero-egress guarantee).

---

## 3. Vault Backend & Data Retention

- [ ] Chosen vault mode matches topology:
  - **Serverless / Zero-state / Multi-region:** `PII_SHIELD_VAULT_BACKEND=envelope` (recommended default — zero server-side PII storage).
  - **Multi-replica stateful:** `PII_SHIELD_VAULT_BACKEND=redis` with dedicated Redis instance, `requirepass` + TLS (`rediss://`), and persistence disabled (`--save "" --appendonly no`) so raw or encrypted vaults are never written to disk.
  - **Never use `memory` vault across >1 replica** (requests hitting another replica will return `404`).
- [ ] `PII_SHIELD_VAULT_TTL_SECONDS` is minimized to the shortest window required by your LLM/API round-trip (default `300s`).
- [ ] Callers use `burn_after_read: true` on `/v1/unmask` and `/v1/unmask/stream` for one-shot workflows.

---

## 4. Policies, Accuracy & Compliance

- [ ] Active compliance preset (`default`, `strict_llm`, `popia`, `gdpr`) or custom YAML/JSON policy has been validated via `POST /v1/policies/validate`.
- [ ] Domain-specific synthetic test suite (representative customer payloads with fake PII) has been run against `/v1/detect` and `/v1/mask` to verify recall and false-positive rate.
- [ ] If unstructured free-text person/organization recall is critical, `[spacy]` or `[gliner]` extra is enabled and benchmarked for latency/RAM budget.
- [ ] Resource guardrails (`PII_SHIELD_MAX_TEXT_LENGTH`, `PII_SHIELD_MAX_JSON_DEPTH`, `PII_SHIELD_MAX_BATCH_SIZE`) are tuned to match expected payload sizes.

---

## 5. Observability, Probes & Rollback

- [ ] Orchestrator probes wired:
  - Liveness: `GET /health/live` (`200 OK`)
  - Readiness: `GET /health/ready` (`200 OK` — checks Redis connectivity when `vault_backend=redis`)
- [ ] Prometheus scrapes `GET /metrics` and alerts are configured for:
  - 5xx error rate > 1% over 5m
  - p95 latency > 150ms (core mode) or > 800ms (ML NER mode)
  - Readiness probe failures
- [ ] Log aggregator spot-check confirms **zero raw PII** appears in container stdout/stderr logs.
- [ ] Previous container image tag is pinned and rollback procedure has been tested.
