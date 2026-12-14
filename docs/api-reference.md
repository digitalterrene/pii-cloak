# API Reference

Complete HTTP & streaming reference for the **PII Shield FastAPI Microservice**.

### Interactive API Playgrounds (Built-in)
- **`GET /reference`** — **Scalar Interactive API Reference** (modern playground with one-click Bearer Token auth, pre-filled examples, and live CRUD testing)
- **`GET /docs`** — Swagger UI
- **`GET /redoc`** — ReDoc
- **`GET /openapi.json`** — OpenAPI 3.1 schema (includes `BearerAuth` security scheme)

---

## Authentication & Headers

All `/v1/*` endpoints require Bearer token authentication (unless `PII_SHIELD_ALLOW_UNAUTHENTICATED=true` in local development):

| Header | Required | Description |
| :--- | :--- | :--- |
| `Authorization` | Yes | `Bearer <PII_SHIELD_API_KEY>` (verified with constant-time `hmac.compare_digest`). |
| `Content-Type` | Yes (`POST`) | `application/json` |
| `X-Tenant-ID` | Optional | Sub-tenant namespace (e.g. customer org ID) bound into AES-GCM AAD and vault keys. |

### Standard Error Codes

| Status | Meaning |
| :--- | :--- |
| `400 Bad Request` | Invalid preset, malformed/tampered/expired `vault_envelope`, wrong tenant, or JSON depth exceeded. |
| `401 Unauthorized` | Missing, empty, or invalid Bearer token. |
| `404 Not Found` | `vault_id` does not exist, expired, or was already consumed via `burn_after_read`. |
| `413 Payload Too Large` | Payload exceeds `PII_SHIELD_MAX_TEXT_LENGTH`. |
| `503 Service Unavailable` | Auth keys not configured or Redis backend unreachable (`/health/ready`). |

---

## Endpoints

### 1. `POST /v1/detect`
Detects PII and NER spans in plain text without mutating the input.

**Request:**
```json
{
  "text": "Hi, my name is Sarah Mokoena. Email sarah@example.co.za or call +27 82 555 0199.",
  "min_confidence": 0.75,
  "entities": ["EMAIL", "PHONE", "PERSON"]
}
```

**Response (`200 OK`):**
```json
{
  "entities": [
    {
      "entity_type": "PERSON",
      "value": "Sarah Mokoena",
      "start": 15,
      "end": 28,
      "confidence": 0.82,
      "recognizer": "builtin.contextual_person",
      "metadata": {}
    },
    {
      "entity_type": "EMAIL",
      "value": "sarah@example.co.za",
      "start": 36,
      "end": 55,
      "confidence": 0.99,
      "recognizer": "builtin.email",
      "metadata": {}
    },
    {
      "entity_type": "PHONE",
      "value": "+27 82 555 0199",
      "start": 64,
      "end": 79,
      "confidence": 0.9,
      "recognizer": "builtin.phone",
      "metadata": { "region": "ZA" }
    }
  ],
  "count": 3
}
```

---

### 2. `POST /v1/mask`
Protects plain text **or** arbitrary nested JSON according to a compliance preset, role, or custom override.

**Request (Structured JSON):**
```json
{
  "payload": {
    "password": "super-secret-password",
    "email": "sarah@example.co.za",
    "notes": "Follow up with Dr. Sarah Mokoena on +27 82 555 0199."
  },
  "preset": "popia",
  "role": "default",
  "ttl_seconds": 300,
  "return_vault": true
}
```

**Response (`200 OK` — Envelope Vault Mode):**
```json
{
  "masked": {
    "email": "[[PII_EMAIL_1]]",
    "notes": "Follow up with Dr. [[PII_PERSON_1]] on [[PII_PHONE_1]]."
  },
  "stats": {
    "total_entities": 3,
    "by_type": { "EMAIL": 1, "PERSON": 1, "PHONE": 1 },
    "denied_fields": 1,
    "masked_fields": 0,
    "hashed_fields": 0,
    "tokenized_fields": 3
  },
  "entities_detected": 3,
  "vault_id": null,
  "vault_envelope": "AQ...<AES-256-GCM-ciphertext>..."
}
```
*(In `memory` or `redis` vault mode, `vault_id` is populated with `vlt_...` and `vault_envelope` is `null`.)*

---

### 3. `POST /v1/batch/mask`
Masks an array of strings and/or JSON objects in one request (bounded by `PII_SHIELD_MAX_BATCH_SIZE`).

**Request:**
```json
{
  "items": [
    "Contact alice@example.com",
    { "email": "bob@example.com", "password": "secret" }
  ],
  "preset": "default",
  "return_vault": true
}
```

**Response (`200 OK`):**
```json
{
  "results": [
    { "masked": "Contact [[PII_EMAIL_1]]", "entities_detected": 1, "...": "..." },
    { "masked": { "email": "[[PII_EMAIL_1]]" }, "entities_detected": 1, "...": "..." }
  ],
  "total_items": 2,
  "total_entities_detected": 2
}
```

---

### 4. `POST /v1/unmask`
Rehydrates `[[PII_<TYPE>_<N>]]` tokens in text or structured JSON back into original values.

**Request:**
```json
{
  "payload": "We emailed [[PII_EMAIL_1]] and called [[PII_PHONE_1]].",
  "vault_envelope": "AQ...<ciphertext>...",
  "burn_after_read": true
}
```

**Response (`200 OK`):**
```json
{
  "unmasked": "We emailed sarah@example.co.za and called +27 82 555 0199."
}
```

---

### 5. `POST /v1/unmask/stream`
Chunk-boundary-safe NDJSON streaming detokenizer for live LLM responses where tokens like `[[PII_EMAIL_1]]` may be split across multiple token deltas.

**Request:**
```json
{
  "chunks": ["We emailed [[PII_", "EMAIL_", "1]] today."],
  "vault_envelope": "AQ...<ciphertext>..."
}
```

**Response (`200 OK`, `application/x-ndjson`):**
```json
{"delta": "We emailed "}
{"delta": "sarah@example.co.za today."}
```

---

### 6. Vault Lifecycle (`GET` / `DELETE /v1/vaults/{vault_id}`)
- `GET /v1/vaults/{vault_id}` → `{ "vault_id": "vlt_...", "exists": true, "token_count": 2 }` (returns zero-PII metadata only).
- `DELETE /v1/vaults/{vault_id}` → `{ "deleted": true }` (explicitly purges a stateful vault before its TTL expires).

---

### 7. Policy CRUD & Validation (`/v1/policies`)

Full tenant-scoped CRUD for custom masking policies (any policy created here can be passed as `"policy_name"` to `/v1/mask` and `/v1/batch/mask`):

- `GET /v1/policies` → Lists built-in presets and the caller's custom policies.
- `POST /v1/policies` (`201 Created`) → Creates a custom policy (`409 Conflict` if name exists).
- `GET /v1/policies/{policy_name}` → Reads a built-in preset or custom policy.
- `PUT /v1/policies/{policy_name}` → Updates an existing custom policy.
- `DELETE /v1/policies/{policy_name}` → Deletes a custom policy.
- `GET /v1/policies/presets` → Lists built-in presets and loaded recognizers.
- `POST /v1/policies/validate` → Dry-run validates a custom policy object.

---

### 8. Health & Observability Endpoints

- `GET /health/live` → `{ "status": "ok" }`
- `GET /health/ready` → `{ "status": "ready", "vault_backend": "envelope", "recognizers": 12 }`
- `GET /metrics` → Prometheus exposition format (`pii_shield_requests_total`, `pii_shield_request_duration_seconds`, `pii_shield_entities_protected_total`).
