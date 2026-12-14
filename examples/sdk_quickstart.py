"""Runnable SDK quickstart demonstrating text, JSON, streaming, and POPIA masking."""

from __future__ import annotations

from pii_shield import EncryptedEnvelopeVault, MaskingEngine


def main() -> None:
    vault = EncryptedEnvelopeVault("demo-only-replace-with-32-byte-secret!")
    engine = MaskingEngine(envelope_vault=vault)

    # 1. Structured JSON protection (POPIA preset)
    record = {
        "password": "raw-password-stripped",
        "idNumber": "8001015009087",
        "email": "sarah@example.co.za",
        "notes": "Please call Dr. Sarah Mokoena on +27 82 555 0199.",
    }
    res = engine.mask(record, preset="popia", tenant_id="demo_org")
    print("Masked JSON:", res.masked)
    print("Non-PII Stats:", res.stats.model_dump())

    # 2. Chunk-boundary-safe streaming detokenization (simulating LLM token deltas)
    detok = engine.create_stream_detokenizer(
        vault_envelope=res.vault_envelope,
        tenant_id="demo_org",
    )
    llm_chunks = ["Sent confirmation to [[PII_", "EMAIL_1]] and ", "Dr. [[PII_PER", "SON_1]]."]
    output = "".join(detok.push(c) for c in llm_chunks) + detok.flush()
    print("Streamed Rehydration:", output)


if __name__ == "__main__":
    main()
