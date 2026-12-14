# Architecture & System Design

## System Overview

PII Shield is structured around four decoupled layers so teams can adopt the core SDK directly in Python services or deploy the FastAPI microservice as a centralized privacy gateway:

```mermaid
flowchart LR
    Client["App / LLM Gateway"] --> API["FastAPI Layer<br/>(Constant-Time Auth, Guards)"]
    API --> Engine["MaskingEngine"]
    Engine --> Policy["Policy Engine<br/>(YAML/JSON, Dot-Path, Roles)"]
    Engine --> Reg["RecognizerRegistry<br/>(Built-in + Entry-Point Plugins + ML)"]
    Engine --> Vault["Vault Layer<br/>(AES-256-GCM Envelope | Memory | Redis)"]
    Engine --> Stream["StreamDetokenizer"]
```

## Security & Zero-Trust Invariants

1. **Zero-Egress Processing:** All detection, checksum verification, tokenization, and encryption execute strictly inside your trust boundary. PII Shield never makes outbound network calls.
2. **Zero PII in Logs & Metrics:** Audit summaries (`safe_audit_summary`) and Prometheus counters (`pii_shield_entities_protected_total`) record only aggregate counts by entity type — never raw values, input strings, or vault mappings.
3. **Authenticated Encryption with Tenant Binding:** Both `EncryptedEnvelopeVault` and `RedisVaultStore` derive per-envelope 256-bit AES-GCM keys via HKDF-SHA256 with a fresh 128-bit salt and 96-bit nonce, binding `tenant_id` into Additional Authenticated Data (AAD). Cross-tenant decryption or ciphertext tampering fails immediately with `InvalidTag`.
4. **Constant-Time Authentication:** Bearer API keys are verified using `hmac.compare_digest` and converted to hashed tenant identifiers (`tenant_<sha256[:12]>`) so raw API keys never enter logs or cache keys.
5. **Resource Guardrails:** Requests enforce configurable `max_text_length`, `max_json_depth`, and `max_batch_size` bounds to protect against memory exhaustion and deeply nested JSON DoS payloads.

## Writing a Custom Recognizer Plugin

Any Python package can extend PII Shield without modifying core code by implementing `EntityRecognizer` and registering an entry point in `pyproject.toml`:

```toml
[project.entry-points."pii_shield.recognizers"]
uk_nino = "my_pkg.recognizers:UkNinoRecognizer"
```

When `RecognizerRegistry(load_plugins=True)` initializes, it discovers and registers all installed plugins automatically.
