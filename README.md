# PII Cloak

**Zero-egress, production-grade hybrid PII & NER masking SDK and FastAPI microservice.**

Protect personal data before it leaves your infrastructure to LLMs, analytics pipelines, or third-party APIs — with declarative YAML/JSON governance policies, AES-256-GCM encrypted token vaults, and chunk-boundary-safe streaming detokenization.

---

## Why PII Cloak?

| Capability | PII Cloak |
| :--- | :--- |
| **Dual Mode** | Embed directly as a lightweight Python SDK **or** deploy as a horizontally scalable FastAPI microservice. |
| **Zero Heavy Deps by Default** | Core ships sub-millisecond checksum-validated recognizers (`EMAIL`, `PHONE`, `CREDIT_CARD` Luhn+IIN, `IBAN` MOD-97, `SA_ID`, `SSN`, `PASSPORT`, `DOB`, `IP_ADDRESS`, `API_SECRET`, `ADDRESS`, contextual `PERSON`). |
| **Pluggable ML NER** | Opt in to `[spacy]` or `[gliner]` (zero-shot custom entity labels) — or publish community plugins via `pii_cloak.recognizers` entry points. |
| **Schema- & Role-Aware Policies** | Declarative YAML/JSON policies with dot-path rules (`personalInfo.email`, `items[].notes`), `allowlist`/`denylist` modes, and compliance presets (`default`, `strict_llm`, `popia`, `gdpr`). |
| **Zero-Trust Encrypted Vaults** | Stateless **AES-256-GCM encrypted envelopes** (zero server storage), in-memory TTL, or encrypted **Redis TTL** vaults with `burn_after_read` and tenant AAD binding. |
| **Streaming Detokenizer** | Buffers trailing partial `[[PII_...` tokens across arbitrary SSE/LLM token chunk boundaries so live UI streams never break. |

---

## 60-Second Quickstart — Choose Your Mode

PII Cloak is **one codebase** that you can run either as a **standalone HTTP backend service** (for React, Next.js, Node, Go, PHP, etc.) or embed directly as a **Python library**.

### Option A: Standalone FastAPI Backend Service (Docker — No Python Setup Required)

Best for **React, Next.js, Node, Go, or multi-service teams**. Everything needed for the API (`FastAPI`, `Uvicorn`, `Scalar` docs, `Redis` client) is already built into the Docker image.

```bash
git clone https://github.com/digitalterrene/pii-cloak.git
cd pii-cloak
cp .env.example .env
# Edit .env with your generated API key & vault secret
docker compose up --build
```

```bash
curl -X POST http://localhost:8080/v1/mask \
  -H "Authorization: Bearer dev-local-key-change-in-production" \
  -H "Content-Type: application/json" \
  -d '{"payload": "Email sarah@example.co.za about invoice #42", "preset": "default"}'
```

Interactive API documentation & live request playgrounds (with built-in **Bearer Token** auth and full **Policy CRUD**):
- **Scalar Interactive Reference:** `http://localhost:8080/reference`
- **Swagger UI:** `http://localhost:8080/docs`
- **ReDoc:** `http://localhost:8080/redoc`

---

### Option B: Python Library / SDK (In-Process)

Best for **Python apps** that want sub-millisecond masking directly in code without an extra network hop.

```bash
# Once published to PyPI:
pip install pii-cloak-sdk

# Or install directly from GitHub / local source:
pip install "git+https://github.com/digitalterrene/pii-cloak.git"
# Or from a cloned repo:
pip install -r requirements.txt
```

#### Optional Add-On Plugins (Install Only What You Need)

The core package stays lightweight (<20 MB) with zero heavy AI dependencies. Add optional plugins only when you need them:

| Install Command | What It Adds | When You Need It |
| :--- | :--- | :--- |
| `pip install "pii-cloak-sdk[api]"` | FastAPI, Uvicorn, Scalar `/reference`, Prometheus | Running the HTTP microservice locally without Docker |
| `pip install "pii-cloak-sdk[redis]"` | Encrypted Redis TTL vault store | Sharing stateful `vault_id` sessions across multiple server replicas *(not needed with default stateless `vault_envelope`)* |
| `pip install "pii-cloak-sdk[spacy]"` | spaCy ML NER adapter | Detecting names/orgs/locations in unstructured prose without trigger words |
| `pip install "pii-cloak-sdk[gliner]"` | GLiNER zero-shot NER adapter | Detecting arbitrary custom entity labels (e.g. `"medical diagnosis"`, `"policy number"`) without retraining |

```python
from pii_cloak import EncryptedEnvelopeVault, MaskingEngine

engine = MaskingEngine(
    envelope_vault=EncryptedEnvelopeVault("replace-with-32-byte-secret-key!")
)

result = engine.mask(
    {
        "password": "never-sent-to-llm",
        "email": "sarah@example.co.za",
        "notes": "Contact Dr. Sarah Mokoena at +27 82 555 0199.",
    },
    preset="popia",
    tenant_id="acme",
)

print(result.masked)
# {'email': '[[PII_EMAIL_1]]', 'notes': 'Contact Dr. [[PII_PERSON_1]] at [[PII_PHONE_1]].'}

restored = engine.unmask(
    result.masked,
    vault_envelope=result.vault_envelope,
    tenant_id="acme",
)
```

---

## API Overview

| Method | Endpoint | Description |
| :--- | :--- | :--- |
| `GET` | `/reference` | **Scalar Interactive API Reference** (Bearer auth + live Try-It playground) |
| `POST` | `/v1/detect` | Detect PII & NER spans without modifying text |
| `POST` | `/v1/mask` | Mask/tokenize text or structured JSON with preset or custom `policy_name` |
| `POST` | `/v1/batch/mask` | Batch mask multiple texts or JSON records |
| `POST` | `/v1/unmask` | Rehydrate tokens using `vault_id` or `vault_envelope` |
| `POST` | `/v1/unmask/stream` | NDJSON chunk-boundary-safe streaming detokenizer |
| `GET`/`DELETE` | `/v1/vaults/{vault_id}` | Inspect zero-PII vault status or purge before TTL |
| `GET`/`POST`/`PUT`/`DELETE` | `/v1/policies` & `/v1/policies/{name}` | Full tenant-scoped CRUD for custom masking policies |
| `POST` | `/v1/policies/validate` | Dry-run validate a custom YAML/JSON policy |
| `GET` | `/health/live` & `/health/ready` | Liveness and readiness probes |
| `GET` | `/metrics` | Zero-PII Prometheus metrics |

## Multi-Language & Frontend Examples

- **React + TypeScript Client & Playground:** [examples/react/piiCloakClient.ts](./examples/react/piiCloakClient.ts) & [examples/react/PiiCloakPlayground.tsx](./examples/react/PiiCloakPlayground.tsx)
- **Go Client:** [examples/go/main.go](./examples/go/main.go)
- **cURL CRUD Walkthrough:** [examples/curl/walkthrough.sh](./examples/curl/walkthrough.sh)
- **Python SDK Quickstart:** [examples/sdk_quickstart.py](./examples/sdk_quickstart.py)

---

## Documentation

- [ARCHITECTURE.md](./ARCHITECTURE.md) — System design, security invariants, and data flow
- [docs/api-reference.md](./docs/api-reference.md) — Complete REST & NDJSON streaming API documentation
- [docs/frontend-integration.md](./docs/frontend-integration.md) — Next.js / React BFF proxy & streaming integration guide
- [docs/go-live-checklist.md](./docs/go-live-checklist.md) — Production go-live & security sign-off checklist
- [docs/deployment-runbook.md](./docs/deployment-runbook.md) — Docker, Coolify, and Kubernetes deployment runbook
- [docs/operations-runbook.md](./docs/operations-runbook.md) — Day-2 SRE runbooks (key rotation, Redis failover, latency & tuning)
- [docs/development-guide.md](./docs/development-guide.md) — Local setup, recognizer plugins, and spaCy/GLiNER guides
- [docs/policies.md](./docs/policies.md) — Declarative YAML/JSON policy reference & presets
- [docs/publishing-to-pypi.md](./docs/publishing-to-pypi.md) — Publishing `pii-cloak` to PyPI (GitHub Trusted Publishing & manual)
- [examples/sdk_quickstart.py](./examples/sdk_quickstart.py) — Runnable Python SDK + streaming quickstart
- [CONTRIBUTING.md](./CONTRIBUTING.md) — Contribution workflow and quality gates
- [SECURITY.md](./SECURITY.md) — Responsible disclosure and threat model
- [docs/adr/0001-hybrid-detection-and-encrypted-vaults.md](./docs/adr/0001-hybrid-detection-and-encrypted-vaults.md) — Core architectural decisions

---

## License

Licensed under the [Apache License 2.0](./LICENSE).
