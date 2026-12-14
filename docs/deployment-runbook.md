# Production Deployment Runbook

This runbook covers deploying **PII Shield** cleanly across Docker, Coolify, and Kubernetes.

---

## 1. Prerequisites & Secret Generation

Generate three independent cryptographic secrets before deploying:

```bash
python -c "import secrets; print('API_KEY=' + secrets.token_urlsafe(32))"
python -c "import secrets; print('VAULT_SECRET=' + secrets.token_urlsafe(32))"
python -c "import secrets; print('HASH_SECRET=' + secrets.token_urlsafe(32))"
```

---

## 2. Option A — Docker / Coolify Deployment (Recommended for Fast Setup)

1. Create a new **Dockerfile** application in Coolify pointing to the `pii-shield` repository (`Dockerfile` at repo root).
2. Configure port `8080` and attach your HTTPS domain (e.g. `https://pii.yourdomain.com`).
3. Set production environment variables in Coolify Secrets:

| Variable | Recommended Production Value |
| :--- | :--- |
| `PII_SHIELD_ENV` | `production` |
| `PII_SHIELD_API_KEYS` | `<comma-separated 32-byte tokens>` |
| `PII_SHIELD_ALLOW_UNAUTHENTICATED` | `false` |
| `PII_SHIELD_VAULT_SECRET_KEY` | `<32-byte secret>` |
| `PII_SHIELD_HASH_SECRET_KEY` | `<32-byte secret>` |
| `PII_SHIELD_VAULT_BACKEND` | `envelope` (zero-state) or `redis` |
| `PII_SHIELD_VAULT_TTL_SECONDS` | `300` |
| `PII_SHIELD_DEFAULT_PRESET` | `popia` / `gdpr` / `strict_llm` / `default` |
| `PII_SHIELD_DEFAULT_PHONE_REGIONS` | `ZA,US,GB` (adjust to your target markets) |

4. Configure Healthcheck in Coolify:
   - Path: `/health/ready`
   - Port: `8080`
   - Interval: `30s`, Timeout: `5s`, Retries: `3`
5. Deploy and run the **Post-Deploy Smoke Test** (Section 5).

---

## 3. Option B — Docker Compose (FastAPI + Ephemeral Redis)

```bash
cp .env.example .env
# Populate real secrets in .env
docker compose up -d --build
docker compose ps
```

Note that `docker-compose.yml` runs Redis with `--save "" --appendonly no` so encrypted vaults live strictly in RAM and never persist to disk.

---

## 4. Option C — Kubernetes Deployment Blueprint

Key production settings for a Kubernetes `Deployment`:
- **Replicas:** `>= 2` behind a `HorizontalPodAutoscaler` targeting 70% CPU.
- **Vault Mode:** Use `envelope` (stateless, zero external dependencies) or `redis` (`rediss://` with TLS + auth).
- **SecurityContext:**
  - `runAsNonRoot: true`
  - `readOnlyRootFilesystem: true`
  - `allowPrivilegeEscalation: false`
  - `capabilities.drop: ["ALL"]`
- **Probes:**
  - `livenessProbe`: `HTTP GET /health/live:8080` (`initialDelaySeconds: 5`, `periodSeconds: 15`)
  - `readinessProbe`: `HTTP GET /health/ready:8080` (`initialDelaySeconds: 5`, `periodSeconds: 10`)
- **Resources (Core zero-ML mode):**
  - Requests: `100m` CPU, `128Mi` RAM
  - Limits: `500m` CPU, `256Mi` RAM
  *(If enabling `[spacy]` or `[gliner]`, raise RAM limits to `1Gi–2Gi` and increase `initialDelaySeconds` to `30` to allow model warmup.)*

---

## 5. Post-Deploy Verification Smoke Tests

```bash
BASE_URL="https://pii.yourdomain.com"
API_KEY="<your-api-key>"

# 1. Readiness probe (must return 200)
curl -sf "$BASE_URL/health/ready"

# 2. Auth enforcement (must return 401)
curl -s -o /dev/null -w "%{http_code}\n" -X POST "$BASE_URL/v1/detect" \
  -H "Content-Type: application/json" \
  -d '{"text":"test@example.com"}'

# 3. Mask & Unmask round-trip
curl -sf -X POST "$BASE_URL/v1/mask" \
  -H "Authorization: Bearer $API_KEY" \
  -H "Content-Type: application/json" \
  -d '{"payload":"Contact sarah@example.co.za at +27 82 555 0199","preset":"default"}'
```

---

## 6. Rollback Procedure

1. Re-deploy the last known-good immutable container digest/tag in Coolify or Kubernetes (`kubectl rollout undo deployment/pii-shield`).
2. Verify `/health/ready` returns `200 OK` and Prometheus 5xx rate returns to `0%`.
3. Do **not** rotate `PII_SHIELD_VAULT_SECRET_KEY` during an emergency rollback unless key compromise is suspected, so active in-flight envelopes remain decryptable during the TTL window.
