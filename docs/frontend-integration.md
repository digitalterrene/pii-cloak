# Frontend & Full-Stack Integration Guide

## Golden Security Rule: Always Use a Backend-for-Frontend (BFF) Proxy

**Never call PII Shield directly from browser JavaScript with `PII_SHIELD_API_KEYS`.**
API keys in frontend bundles can be extracted via DevTools. Always proxy requests through your server layer (Next.js App Router Route Handler, Express, FastAPI BFF, or Cloudflare Worker) so:
1. `PII_SHIELD_API_KEY` stays strictly server-side.
2. Your backend derives `X-Tenant-ID` from the authenticated user's session (preventing tenant spoofing).
3. Raw PII is masked on your server before any call to OpenAI / Anthropic / Gemini, and unmasked on the way back to the browser.

```mermaid
sequenceDiagram
    participant Browser as React / Next.js UI
    participant BFF as Next.js API Route (Server)
    participant Shield as PII Shield (FastAPI)
    participant LLM as External LLM

    Browser->>BFF: POST /api/ai/chat (prompt with PII)
    BFF->>Shield: POST /v1/mask (Bearer Key + X-Tenant-ID)
    Shield-->>BFF: masked prompt + vault_envelope
    BFF->>LLM: Send ONLY masked prompt
    LLM-->>BFF: Reply with [[PII_EMAIL_1]] tokens
    BFF->>Shield: POST /v1/unmask/stream (chunks + vault_envelope)
    Shield-->>BFF: NDJSON detokenized deltas
    BFF-->>Browser: Stream clean real text to UI
```

---

## 1. Next.js App Router — Server Proxy (`app/api/pii/mask/route.ts`)

```ts
import { NextResponse } from "next/server";

const PII_SHIELD_URL = process.env.PII_SHIELD_URL!; // e.g. https://pii.yourdomain.com
const PII_SHIELD_API_KEY = process.env.PII_SHIELD_API_KEY!;

export async function POST(req: Request) {
  // Replace with your real auth/session check (NextAuth, Clerk, JWT, etc.)
  const tenantId = "user_123";
  const body = await req.json();

  const upstream = await fetch(`${PII_SHIELD_URL}/v1/mask`, {
    method: "POST",
    headers: {
      Authorization: `Bearer ${PII_SHIELD_API_KEY}`,
      "Content-Type": "application/json",
      "X-Tenant-ID": tenantId,
    },
    body: JSON.stringify({
      payload: body.payload,
      preset: body.preset ?? "popia",
      return_vault: true,
    }),
  });

  if (!upstream.ok) {
    return NextResponse.json(
      { error: "PII masking failed" },
      { status: upstream.status }
    );
  }

  const data = await upstream.json();
  // Return masked text + non-PII stats to UI; keep vault_envelope server-side when possible
  return NextResponse.json({
    masked: data.masked,
    stats: data.stats,
    entitiesDetected: data.entities_detected,
  });
}
```

---

## 2. React / TypeScript Client Hook (Live Privacy Preview)

```tsx
"use client";

import { useState } from "react";

interface RedactionStats {
  total_entities: number;
  by_type: Record<string, number>;
  denied_fields: number;
  masked_fields: number;
}

export function usePiiMaskPreview() {
  const [masked, setMasked] = useState<string>("");
  const [stats, setStats] = useState<RedactionStats | null>(null);
  const [loading, setLoading] = useState(false);

  async function maskText(text: string, preset = "default") {
    setLoading(true);
    try {
      const res = await fetch("/api/pii/mask", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ payload: text, preset }),
      });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const data = await res.json();
      setMasked(String(data.masked));
      setStats(data.stats);
    } finally {
      setLoading(false);
    }
  }

  return { masked, stats, loading, maskText };
}
```

---

## 3. Consuming `/v1/unmask/stream` (NDJSON) in TypeScript

```ts
export async function streamUnmask(
  chunks: string[],
  vaultEnvelope: string,
  onDelta: (text: string) => void
) {
  const res = await fetch(`${process.env.PII_SHIELD_URL}/v1/unmask/stream`, {
    method: "POST",
    headers: {
      Authorization: `Bearer ${process.env.PII_SHIELD_API_KEY}`,
      "Content-Type": "application/json",
    },
    body: JSON.stringify({ chunks, vault_envelope: vaultEnvelope }),
  });

  if (!res.ok || !res.body) throw new Error(`Unmask stream failed: ${res.status}`);

  const reader = res.body.getReader();
  const decoder = new TextDecoder();
  let buffer = "";

  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    buffer += decoder.decode(value, { stream: true });
    const lines = buffer.split("\n");
    buffer = lines.pop() ?? "";
    for (const line of lines) {
      if (!line.trim()) continue;
      const { delta } = JSON.parse(line) as { delta: string };
      onDelta(delta);
    }
  }
}
```

See runnable examples in [`examples/`](../examples/).
