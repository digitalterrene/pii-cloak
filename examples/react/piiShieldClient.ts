/**
 * Typed client for consuming the PII Shield FastAPI backend from React / Vite / Next.js.
 *
 * Security note:
 * - For internal/admin tools or local dev, `baseUrl` can point directly to the FastAPI server.
 * - For public customer-facing apps, point `baseUrl` at your own BFF proxy (e.g. `/api/pii-shield`)
 *   so `apiKey` stays strictly server-side.
 */

export interface DetectedEntity {
  entity_type: string;
  value: string;
  start: number;
  end: number;
  confidence: number;
  recognizer: string;
}

export interface RedactionStats {
  total_entities: number;
  by_type: Record<string, number>;
  denied_fields: number;
  masked_fields: number;
  hashed_fields: number;
  tokenized_fields: number;
}

export interface MaskResponse<T = unknown> {
  masked: T;
  stats: RedactionStats;
  entities_detected: number;
  vault_id: string | null;
  vault_envelope: string | null;
}

export interface PiiShieldPolicy {
  name: string;
  version?: string;
  description?: string;
  mode?: "denylist" | "allowlist";
  fields?: Record<string, string | { action: string; entity_type?: string }>;
  entities?: Record<string, string>;
}

export class PiiShieldClient {
  constructor(
    private readonly baseUrl: string,
    private readonly apiKey?: string,
    private readonly tenantId?: string
  ) {}

  private headers(): HeadersInit {
    const h: Record<string, string> = { "Content-Type": "application/json" };
    if (this.apiKey) h.Authorization = `Bearer ${this.apiKey}`;
    if (this.tenantId) h["X-Tenant-ID"] = this.tenantId;
    return h;
  }

  private async request<T>(path: string, init: RequestInit): Promise<T> {
    const res = await fetch(`${this.baseUrl.replace(/\/$/, "")}${path}`, {
      ...init,
      headers: { ...this.headers(), ...(init.headers ?? {}) },
    });
    if (!res.ok) {
      const detail = await res.text();
      throw new Error(`PII Shield HTTP ${res.status}: ${detail}`);
    }
    return (await res.json()) as T;
  }

  detect(text: string, minConfidence = 0.0) {
    return this.request<{ entities: DetectedEntity[]; count: number }>("/v1/detect", {
      method: "POST",
      body: JSON.stringify({ text, min_confidence: minConfidence }),
    });
  }

  mask<T = unknown>(
    payload: T,
    options?: { preset?: string; policyName?: string; role?: string; returnVault?: boolean }
  ) {
    return this.request<MaskResponse<T>>("/v1/mask", {
      method: "POST",
      body: JSON.stringify({
        payload,
        preset: options?.preset,
        policy_name: options?.policyName,
        role: options?.role,
        return_vault: options?.returnVault ?? true,
      }),
    });
  }

  unmask<T = unknown>(
    payload: T,
    vault: { vaultId?: string | null; vaultEnvelope?: string | null; burnAfterRead?: boolean }
  ) {
    return this.request<{ unmasked: T }>("/v1/unmask", {
      method: "POST",
      body: JSON.stringify({
        payload,
        vault_id: vault.vaultId ?? null,
        vault_envelope: vault.vaultEnvelope ?? null,
        burn_after_read: vault.burnAfterRead ?? false,
      }),
    });
  }

  // ---- Policy CRUD ----

  listPolicies() {
    return this.request<{ presets: string[]; custom_policies: PiiShieldPolicy[] }>("/v1/policies", {
      method: "GET",
    });
  }

  createPolicy(policy: PiiShieldPolicy) {
    return this.request<PiiShieldPolicy>("/v1/policies", {
      method: "POST",
      body: JSON.stringify(policy),
    });
  }

  updatePolicy(name: string, policy: PiiShieldPolicy) {
    return this.request<PiiShieldPolicy>(`/v1/policies/${encodeURIComponent(name)}`, {
      method: "PUT",
      body: JSON.stringify(policy),
    });
  }

  deletePolicy(name: string) {
    return this.request<{ deleted: boolean }>(`/v1/policies/${encodeURIComponent(name)}`, {
      method: "DELETE",
    });
  }
}
