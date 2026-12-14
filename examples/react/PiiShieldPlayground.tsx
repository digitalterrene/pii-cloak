import React, { useMemo, useState } from "react";
import { PiiShieldClient, type MaskResponse } from "./piiShieldClient";

interface Props {
  /** Point to your BFF proxy (e.g. "/api/pii-shield") in production, or "http://localhost:8080" locally */
  baseUrl: string;
  apiKey?: string;
}

/**
 * Interactive React playground consuming the PII Shield FastAPI backend:
 * mask text -> inspect non-PII stats -> rehydrate via encrypted vault envelope.
 */
export function PiiShieldPlayground({ baseUrl, apiKey }: Props) {
  const client = useMemo(() => new PiiShieldClient(baseUrl, apiKey), [baseUrl, apiKey]);

  const [input, setInput] = useState(
    "Hi, my name is Sarah Mokoena. Email sarah@example.co.za or call +27 82 555 0199."
  );
  const [preset, setPreset] = useState("popia");
  const [maskResult, setMaskResult] = useState<MaskResponse<string> | null>(null);
  const [unmasked, setUnmasked] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);

  async function handleMask() {
    setLoading(true);
    setError(null);
    setUnmasked(null);
    try {
      const res = await client.mask(input, { preset, returnVault: true });
      setMaskResult(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Masking failed");
    } finally {
      setLoading(false);
    }
  }

  async function handleUnmask() {
    if (!maskResult) return;
    setLoading(true);
    setError(null);
    try {
      const res = await client.unmask(maskResult.masked, {
        vaultId: maskResult.vault_id,
        vaultEnvelope: maskResult.vault_envelope,
      });
      setUnmasked(res.unmasked);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Unmasking failed");
    } finally {
      setLoading(false);
    }
  }

  return (
    <section style={{ maxWidth: 680, fontFamily: "system-ui, sans-serif" }}>
      <h2>PII Shield — React Client Example</h2>

      <label>
        Policy Preset:{" "}
        <select value={preset} onChange={(e) => setPreset(e.target.value)}>
          <option value="default">default</option>
          <option value="popia">popia</option>
          <option value="gdpr">gdpr</option>
          <option value="strict_llm">strict_llm</option>
        </select>
      </label>

      <textarea
        rows={4}
        style={{ width: "100%", marginTop: 12 }}
        value={input}
        onChange={(e) => setInput(e.target.value)}
      />

      <div style={{ display: "flex", gap: 8, marginTop: 8 }}>
        <button onClick={handleMask} disabled={loading}>
          {loading ? "Working..." : "1. Mask PII"}
        </button>
        <button onClick={handleUnmask} disabled={loading || !maskResult}>
          2. Unmask via Vault
        </button>
      </div>

      {error && <p style={{ color: "crimson" }}>{error}</p>}

      {maskResult && (
        <div style={{ marginTop: 16 }}>
          <strong>Masked Output (safe for LLMs):</strong>
          <pre>{maskResult.masked}</pre>
          <small>
            Entities protected: {maskResult.entities_detected} (
            {JSON.stringify(maskResult.stats.by_type)})
          </small>
        </div>
      )}

      {unmasked && (
        <div style={{ marginTop: 16 }}>
          <strong>Rehydrated Output:</strong>
          <pre>{unmasked}</pre>
        </div>
      )}
    </section>
  );
}
