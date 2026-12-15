# PII Cloak — LinkedIn Launch Post & Technical Blog Article

> **Links included throughout:**
> - **GitHub Repository:** https://github.com/digitalterrene/pii-cloak
> - **PyPI Package:** https://pypi.org/project/pii-cloak-sdk/

---

## Part 1: LinkedIn Thought-Leadership Post

> **LinkedIn Reach Tip:** Post the main text below **without** external links in the body (or keep only one link), and immediately drop the **First Comment** right after publishing. LinkedIn's feed algorithm typically gives 2–3x better reach when external URLs live in the first comment.

### Main Post

Every week, teams are wiring AI agents directly into their databases, CRMs, and customer support queues.

And almost every week, I see the same silent vulnerability: **raw customer PII flowing straight out to third-party LLM APIs.**

Emails. Phone numbers. South African ID numbers. IBANs. Passports. Street addresses. Even internal API keys sitting inside tool outputs and JSON payloads.

Most engineering teams hit a wall when they try to fix this:
- **Naive regex redaction (`[REDACTED]`)** breaks the LLM's reasoning — if you replace two different people's emails with `[REDACTED]`, the agent can't tell them apart or call tools with them.
- **Heavy ML-only privacy suites** bloat containers to 2+ GB and add seconds of cold-start latency.
- **Stateful token vaults** create a brand-new security liability if raw PII sits unencrypted in Redis.

While building AI agent workflows in production, I needed a proper **zero-egress privacy boundary** — something fast, deterministic, POPIA/GDPR-aware, and clean enough to sit in front of any LLM or streaming response.

Today, I'm open-sourcing it: **PII Cloak** (Apache-2.0).

Here is what we engineered into `v0.1.0`:
- **Hybrid detection, zero heavy deps by default:** Sub-millisecond checksum-validated recognizers (Luhn + IIN cards, ISO 7064 MOD-97 IBANs, 13-digit SA IDs, SSNs, multi-region phone numbers, entropy-checked API secrets, contextual NER) — with opt-in `[spacy]` and `[gliner]` zero-shot NER extras when you need them.
- **Declarative schema- & role-aware policies:** Govern exact JSON paths (`customer.email`, `items[].notes`) with `allow`, `scan`, `tokenize`, `mask`, `hash` (HMAC-SHA256), or `deny`, plus ready-to-use `POPIA`, `GDPR`, and `strict_llm` presets.
- **Stateless AES-256-GCM vault envelopes:** Reversible `[[PII_EMAIL_1]]` tokens sealed with HKDF-SHA256 and tenant-bound AAD — zero server-side PII storage required (with optional encrypted Redis TTL vaults).
- **Chunk-boundary-safe streaming detokenization:** Rehydrates tokens cleanly even when an LLM stream splits `[[PII_EMAIL_1]]` across multiple chunks.
- **Dual mode:** Embed it directly as a Python SDK (`pip install pii-cloak-sdk`) or deploy it as a standalone FastAPI microservice (with interactive Scalar docs at `/reference`) for React, Next.js, Node, or Go backends.

AI agents are only as trustworthy as the security boundaries around them.

If you're building with LLMs in regulated markets (FinTech, HealthTech, SaaS, or anywhere POPIA/GDPR applies), I'd love your feedback, stars, or custom regional recognizer PRs.

Links to the GitHub repo, PyPI package, and deep-dive architecture blog are in the comments below. 👇

#AISecurity #AIAgents #OpenSource #Python #FastAPI #PrivacyEngineering #POPIA #GDPR #CyberSecurity #SoftwareArchitecture

---

### First Comment (Paste immediately after posting)

> Here are the links:
> - **GitHub Repo (Apache-2.0):** https://github.com/digitalterrene/pii-cloak
> - **PyPI Package:** `pip install pii-cloak-sdk` — https://pypi.org/project/pii-cloak-sdk/
> - **Full Architecture Deep Dive (Blog):** `<paste-your-blog-url-here>`
>
> Built with FastAPI, Pydantic v2, AES-256-GCM, and interactive Scalar API docs (`/reference`). Would love to hear how your team is handling PII boundaries in AI workflows!

---

## Part 2: Technical Blog Post (Ready for Your Blog, Dev.to, Medium, or Hashnode)

# Why Your AI Agents Need a Zero-Egress Privacy Boundary (And Why I Open-Sourced PII Cloak)

AI agents are no longer toy chatbots. Today, production agents read customer profiles, query SQL and MongoDB databases, inspect support tickets, draft outreach, and invoke external tools — often streaming responses directly to end users.

That shift creates a security problem that traditional firewalls were never built to solve: **data egress via prompts and tool results.**

The moment an agent fetches a user record (`get_profile`) and hands it to an external LLM provider, everything inside that JSON object — emails, phone numbers, national IDs, home addresses, bank details, and occasionally accidental secrets — leaves your infrastructure boundary.

If you operate under **POPIA** (South Africa), **GDPR** (EU), **HIPAA**, or enterprise security reviews, *"we trust our LLM vendor's zero-retention toggle"* is rarely enough. You need **defense-in-depth inside your own trust boundary**, before a single byte leaves your server.

That is why I built and open-sourced **[PII Cloak](https://github.com/digitalterrene/pii-cloak)** — available now on PyPI as **[`pii-cloak-sdk`](https://pypi.org/project/pii-cloak-sdk/)** and as a standalone **FastAPI** microservice.

---

## Why Naive Redaction Breaks Production AI Agents

When teams first attempt PII redaction for LLMs, they usually run into three architectural traps:

1. **Destructive `[REDACTED]` breaks reasoning:**
   If a prompt says *"Forward `[REDACTED]`'s invoice to `[REDACTED]`"*, the LLM loses referential integrity. It cannot distinguish Person A from Person B, nor can it pass structured arguments into downstream tool calls.
2. **Regex-only scripts miss schema context:**
   A field named `passwordHash` or `idNumber` should never be tokenized or passed to a model at all — it should be **stripped (`deny`)** deterministically. Meanwhile, a `workExperience[].description` field needs free-text scanning.
3. **Streaming breaks naive string replacement:**
   When an LLM streams tokens back to your UI, a reversible placeholder like `[[PII_EMAIL_1]]` often arrives split across chunks (`"[[PII_"`, `"EMAIL_"`, `"1]]"`). A naive `.replace()` misses split tokens and leaks ugly placeholders straight into your user interface.

---

## Designing a Zero-Egress Privacy Boundary

PII Cloak solves these problems by combining four decoupled layers that run 100% inside your own infrastructure:

```mermaid
flowchart LR
    App["Your App / Agent"] -->|Raw Text or JSON| Cloak["PII Cloak<br/>(SDK or FastAPI)"]
    Cloak -->|Opaque Tokens Only| LLM["External LLM"]
    LLM -->|Streamed Token Deltas| Cloak
    Cloak -->|Chunk-Safe Rehydration| App
```

### 1. Hybrid Detection Without the 2 GB ML Tax
Out of the box, `pii-cloak-sdk` ships zero heavy ML dependencies and runs in sub-millisecond time using deterministic, checksum-verified recognizers:
- **Financial & Identity:** Credit cards (IIN prefix + Luhn), IBANs (ISO 7064 MOD-97), South African 13-digit IDs (YYMMDD + citizenship + Luhn), US SSNs, context-anchored Passports & DOBs.
- **Contact & Network:** Emails, multi-region phone numbers (`phonenumbers`), IPv4 addresses, street/PO Box addresses.
- **Secrets & Contextual NER:** Cloud/API keys & JWTs verified with Shannon entropy, plus lightweight contextual person-name recognition.

When a workload needs deeper unstructured prose recall or custom domain entities (like `"medical diagnosis"` or `"court case number"`), you simply opt in to **`[spacy]`** or **`[gliner]`** (zero-shot NER), or register your own recognizer plugin via Python `entry_points`.

### 2. Declarative Schema- & Role-Aware Policies
Instead of hardcoding redaction rules across routes, PII Cloak lets engineering and compliance teams govern payloads with YAML or JSON policies supporting exact dot-paths (`customer.email`, `transactions[].memo`), `allowlist` vs `denylist` modes, role overrides, and six actions:
- `allow` — pass through untouched
- `scan` — run hybrid PII + NER detection
- `tokenize` — replace with reversible `[[PII_<TYPE>_<N>]]`
- `mask` — irreversibly replace with `[REDACTED]`
- `hash` — deterministic HMAC-SHA256 pseudonym for safe analytics joins
- `deny` — completely strip the field from JSON payloads

Bundled presets include `default`, `strict_llm` (zero-trust allowlist), `popia`, and `gdpr`.

### 3. Stateless AES-256-GCM Encrypted Vault Envelopes
Stateful token vaults are notoriously tricky to scale across serverless functions or multi-replica Kubernetes clusters.

PII Cloak defaults to **Stateless Encrypted Envelopes**: when masking a payload, the mapping is encrypted with **AES-256-GCM** using a per-envelope HKDF-SHA256 derived key, an embedded TTL, and **tenant-bound AAD** (preventing cross-tenant decryption or tampering). The FastAPI service stores **zero raw PII** on disk or in memory.

Prefer short opaque `vault_id` references instead? Switch to `vault_backend=redis` — PII Cloak encrypts every mapping with AES-256-GCM *before* writing it to Redis and supports `burn_after_read` for one-shot workflows.

### 4. Chunk-Boundary-Safe Streaming Detokenization
PII Cloak includes a stateful `StreamDetokenizer` that buffers any trailing partial `[[PII_...` prefix until the closing `]]` arrives in a subsequent delta — guaranteeing clean, real-time streaming output in your UI.

---

## Try It in 60 Seconds

### Option 1: Embed Directly in Python

```bash
pip install pii-cloak-sdk
```

```python
from pii_cloak import EncryptedEnvelopeVault, MaskingEngine

vault = EncryptedEnvelopeVault("replace-with-32-byte-secret-key!")
engine = MaskingEngine(envelope_vault=vault)

record = {
    "password": "raw-password-stripped",
    "idNumber": "8001015009087",
    "email": "sarah@example.co.za",
    "notes": "Please call Dr. Sarah Mokoena on +27 82 555 0199.",
}

# 1. Mask before sending to an LLM (POPIA preset)
res = engine.mask(record, preset="popia", tenant_id="acme")
print(res.masked)
# {'email': '[[PII_EMAIL_1]]', 'notes': 'Please call Dr. [[PII_PERSON_1]] on [[PII_PHONE_1]].'}

# 2. Rehydrate streamed LLM deltas safely across chunk boundaries
detok = engine.create_stream_detokenizer(
    vault_envelope=res.vault_envelope,
    tenant_id="acme",
)
chunks = ["Sent confirmation to [[PII_", "EMAIL_1]] and Dr. [[PII_PER", "SON_1]]."]
print("".join(detok.push(c) for c in chunks) + detok.flush())
# Sent confirmation to sarah@example.co.za and Dr. Sarah Mokoena.
```

### Option 2: Run as a Standalone FastAPI Microservice (For React, Next.js, Node, Go, etc.)

```bash
git clone https://github.com/digitalterrene/pii-cloak.git
cd pii-cloak
cp .env.example .env
docker compose up --build
```

Open **`http://localhost:8080/reference`** to explore the interactive **Scalar API Reference** with built-in Bearer Token auth, full tenant-scoped Policy CRUD (`/v1/policies`), batch masking, NDJSON streaming unmasking (`/v1/unmask/stream`), and zero-PII Prometheus metrics (`/metrics`).

---

## Get Involved

PII Cloak is open-source under the **Apache 2.0 License**, with full CI (`ruff`, strict `mypy`, `pytest`), Docker/Kubernetes deployment runbooks, and client examples in Python, React/TypeScript, Go, and cURL.

- **Star or contribute on GitHub:** https://github.com/digitalterrene/pii-cloak
- **Install from PyPI:** https://pypi.org/project/pii-cloak-sdk/

If you're building regional ID validators (UK NINO, Nigerian NIN, Indian Aadhaar, Brazilian CPF) or new compliance presets, PRs and discussions are very welcome.
