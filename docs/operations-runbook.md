# Operations & Incident Response Runbook

Day-2 operational procedures for SREs and on-call engineers running **PII Shield** in production.

---

## 1. Secret and API Key Rotation

### Rotating Caller API Keys (`PII_SHIELD_API_KEYS`) — Zero Downtime
`PII_SHIELD_API_KEYS` accepts a comma-separated list of active keys.
1. Append the new key alongside the old key: `PII_SHIELD_API_KEYS=old_key,new_key`.
2. Redeploy PII Shield.
3. Update downstream callers to send `Authorization: Bearer new_key`.
4. Wait at least `PII_SHIELD_VAULT_TTL_SECONDS` (so in-flight vaults created under `old_key`'s tenant ID expire naturally).
5. Remove `old_key` from `PII_SHIELD_API_KEYS` and redeploy.

### Rotating `PII_SHIELD_VAULT_SECRET_KEY`
Because `vault_envelope` and Redis vault entries are short-lived (default `300s` TTL):
1. Schedule rotation during a low-traffic window or drain long-running streams.
2. Update `PII_SHIELD_VAULT_SECRET_KEY` and perform a rolling restart.
3. Any envelope sealed with the previous key will return `400 Vault envelope authentication failed`; callers should retry the mask-and-call flow cleanly.

---

## 2. Incident: `/health/ready` Returns `503` (Redis Unreachable)

**Symptoms:** Readiness probes fail with `"Redis vault backend is unreachable."`

**Immediate Triage:**
1. Check Redis container/cluster health and network ACLs from the PII Shield pod/container.
2. Verify `PII_SHIELD_REDIS_URL` credentials and TLS settings (`rediss://`).
3. **Fast Mitigation (if Redis outage is prolonged):** Switch `PII_SHIELD_VAULT_BACKEND=envelope` and redeploy. Callers that support `vault_envelope` immediately resume with zero server-side state while Redis is repaired.

---

## 3. Incident: High Latency (p95 > 150ms Core / > 800ms ML)

**Diagnostics:**
1. Check Prometheus `pii_shield_request_duration_seconds` broken down by `endpoint`.
2. Inspect request sizes — large payloads near `PII_SHIELD_MAX_TEXT_LENGTH` or large `/v1/batch/mask` arrays increase CPU time linearly.
3. If `[spacy]` or `[gliner]` is enabled, confirm CPU throttling is not occurring in container limits and increase replica count or allocate dedicated CPU cores.
4. Temporarily lower `PII_SHIELD_MAX_TEXT_LENGTH` or `PII_SHIELD_MAX_BATCH_SIZE` if a noisy tenant is saturating workers.

---

## 4. Incident: False Positives or Missed Entities (False Negatives)

**Do NOT log raw customer payloads to debug.** Reproduce using synthetic equivalents:
1. Run `POST /v1/detect` with a synthetic text mirroring the pattern structure to inspect which `recognizer` and `confidence` triggered (or missed).
2. **To suppress a noisy entity type for a specific workflow:** Use a `policy_override` or role override (`entities: { "IP_ADDRESS": "allow" }`) or raise `min_confidence` on the request.
3. **To catch a domain-specific identifier (e.g. policy numbers, employee IDs):** Register a custom `RegexRecognizer` plugin or enable `GlinerRecognizer` with custom zero-shot labels (see [Development Guide](./development-guide.md)).

---

## 5. Emergency Security Triage (Suspected PII Leak)

1. Immediately verify `PII_SHIELD_ALLOW_UNAUTHENTICATED=false` and audit active keys in `PII_SHIELD_API_KEYS`.
2. Confirm no custom middleware or reverse proxy is logging raw HTTP request/response bodies.
3. If `PII_SHIELD_VAULT_SECRET_KEY` is suspected compromised, rotate it immediately and flush Redis (`FLUSHDB` on the dedicated vault DB).
4. Record a blameless postmortem and add a regression test in `tests/integration/test_api.py`.
