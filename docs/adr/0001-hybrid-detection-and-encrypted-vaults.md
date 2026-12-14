# ADR-0001: Hybrid Zero-ML Core Detection & AES-256-GCM Vault Envelopes

- **Status:** Accepted
- **Date:** 2026-12-14

## Context

Organizations adopting PII masking for LLM gateways and backend APIs often reject existing open-source tools because:
1. Mandatory heavy ML dependencies (PyTorch / spaCy transformers) inflate container images to >2 GB and add multi-second cold starts.
2. Stateful token vaults complicate serverless or horizontally scaled deployments and create a high-value PII target if stored unencrypted in Redis.

## Decision

1. **Zero-Heavy-Dep Core + Optional ML Extras:** Ship deterministic checksum-validated recognizers (Luhn, SA ID, IBAN MOD-97, `phonenumbers`, entropy-verified secrets, contextual NER) in the base package, while exposing `SpacyRecognizer` and `GlinerRecognizer` behind `[spacy]` and `[gliner]` optional extras and an `EntityRecognizer` Protocol + `entry_points` plugin system.
2. **Stateless AES-256-GCM Encrypted Envelopes as Default Vault:** Default the FastAPI microservice to `EncryptedEnvelopeVault` (HKDF-SHA256 per-envelope keys + tenant AAD + embedded TTL) so the service holds zero PII state by default, while also offering `RedisVaultStore` (encrypted-at-rest) and `InMemoryVaultStore` for callers preferring short opaque `vault_id` references.

## Consequences

- **Positive:** Sub-millisecond core latency, <150 MB slim Docker images, zero-storage horizontal scalability, and straightforward community extensibility.
- **Trade-off:** Callers needing higher recall on unstructured free-text person/organization names outside salutation/honorific contexts should enable `[spacy]` or `[gliner]`.
