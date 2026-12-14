#!/usr/bin/env bash
# End-to-end cURL walkthrough: Policy CRUD -> Mask -> Unmask -> Delete Policy
set -euo pipefail

BASE_URL="${PII_SHIELD_URL:-http://localhost:8080}"
API_KEY="${PII_SHIELD_API_KEY:-dev-local-key-change-in-production}"

echo "=== 1. Create Custom Policy (POST /v1/policies) ==="
curl -sf -X POST "$BASE_URL/v1/policies" \
  -H "Authorization: Bearer $API_KEY" \
  -H "Content-Type: application/json" \
  -d '{
    "name": "acme-support",
    "mode": "denylist",
    "fields": { "password": "deny", "customerEmail": { "action": "tokenize", "entity_type": "EMAIL" } },
    "entities": { "EMAIL": "tokenize", "PHONE": "mask", "API_SECRET": "deny" }
  }' | jq .

echo "=== 2. List Policies (GET /v1/policies) ==="
curl -sf "$BASE_URL/v1/policies" -H "Authorization: Bearer $API_KEY" | jq .

echo "=== 3. Mask Payload using Custom Policy (POST /v1/mask) ==="
MASK_RES=$(curl -sf -X POST "$BASE_URL/v1/mask" \
  -H "Authorization: Bearer $API_KEY" \
  -H "Content-Type: application/json" \
  -d '{
    "payload": { "password": "secret", "customerEmail": "alice@example.com", "note": "Call +27 82 555 0199" },
    "policy_name": "acme-support"
  }')
echo "$MASK_RES" | jq .

echo "=== 4. Delete Custom Policy (DELETE /v1/policies/acme-support) ==="
curl -sf -X DELETE "$BASE_URL/v1/policies/acme-support" \
  -H "Authorization: Bearer $API_KEY" | jq .
