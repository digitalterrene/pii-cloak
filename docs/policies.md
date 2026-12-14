# Declarative Policy Authoring Guide

PII Shield uses schema-aware and role-aware policies (YAML or JSON) so engineering and compliance teams can govern exact fields, nested JSON paths, and free-text entity types without changing application code.

---

## 1. Supported Actions

| Action | Applies To | Behavior |
| :--- | :--- | :--- |
| `allow` | Fields & Entities | Pass value through untouched. |
| `scan` | Fields | Recurse into string/array/object and run hybrid PII + NER detection. |
| `tokenize` | Fields & Entities | Replace with reversible opaque token `[[PII_<TYPE>_<N>]]` stored in vault. |
| `mask` | Fields & Entities | Replace irreversibly with `[REDACTED]`. |
| `hash` | Fields & Entities | Replace irreversibly with deterministic HMAC-SHA256 `[[HASH_<TYPE>_<16hex>]]` (safe for analytics joins). |
| `deny` | Fields & Entities | Completely strip/omit field from JSON objects (or `[REDACTED]` in free text). |

---

## 2. Policy Modes

- **`denylist` (default):** Unknown fields follow `default_unknown_field_action` (defaults to `scan`).
- **`allowlist` (zero-trust):** **Only** fields explicitly listed (or containers with non-deny descendants) are kept; every unknown field is stripped (`deny`). Recommended for high-sensitivity LLM prompts (`strict_llm` preset).

---

## 3. Resolution Precedence

For any JSON field at `dot_path` (e.g. `personalInfo.email` or `workExperience[].description`) under an active `role`:

1. Active role's exact dot-path rule (`personalInfo.email`)
2. Active role's global key rule (`email`)
3. Base policy's exact dot-path rule
4. Base policy's global key rule
5. Mode fallback (`allowlist` -> `deny` unless a non-deny descendant exists; `denylist` -> `default_unknown_field_action`)

---

## 4. Example Custom YAML Policy

```yaml
version: "1.0.0"
name: "fintech-llm-gateway"
mode: "denylist"
default_unknown_field_action: "scan"

fields:
  password: deny
  accountNumber: deny
  "customer.email":
    action: tokenize
    entity_type: EMAIL
  "transactions[].merchant": allow
  "transactions[].memo": scan

entities:
  API_SECRET: deny
  CREDIT_CARD: deny
  SA_ID: mask
  EMAIL: tokenize
  PHONE: tokenize
  PERSON: tokenize

roles:
  analytics:
    entities:
      EMAIL: hash
      PHONE: hash
      PERSON: mask
```

Load it in Python with `load_policy_from_file("policy.yaml")` or dry-run validate it via `POST /v1/policies/validate`.

---

## 5. Bundled Presets

| Preset | Mode | Highlights |
| :--- | :--- | :--- |
| `default` | `denylist` | Denies credentials/secrets/cards/SSNs; tokenizes emails, phones, addresses, names; includes `strict` and `analytics` roles. |
| `strict_llm` | `allowlist` | Strips unknown JSON keys; scans only explicit prompt/content fields; masks IDs & addresses. |
| `popia` | `denylist` | South Africa POPIA-aligned: irreversibly masks `SA_ID`, denies ID/bank/DOB fields, tokenizes contact details. |
| `gdpr` | `denylist` | EU GDPR data minimization: hashes IP addresses, masks DOB/IBAN/Passport, tokenizes direct identifiers. |
