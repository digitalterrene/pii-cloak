"""Constant-time Bearer token authentication with OpenAPI HTTPBearer integration."""

from __future__ import annotations

import hashlib
import hmac
from dataclasses import dataclass

from fastapi import Depends, Header, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from pii_shield.config import Settings

bearer_scheme = HTTPBearer(
    scheme_name="BearerAuth",
    description="API key configured in PII_SHIELD_API_KEYS.",
    auto_error=False,
)


@dataclass(frozen=True, slots=True)
class TenantContext:
    """Authenticated caller identity (never stores the raw API key)."""

    tenant_id: str
    authenticated: bool


def _derive_tenant_id(api_key: str) -> str:
    digest = hashlib.sha256(api_key.encode("utf-8")).hexdigest()[:12]
    return f"tenant_{digest}"


def get_settings_from_app(request: Request) -> Settings:
    settings: Settings = request.app.state.settings
    return settings


def require_tenant(
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),  # noqa: B008
    x_tenant_id: str | None = Header(default=None, alias="X-Tenant-ID"),
    settings: Settings = Depends(get_settings_from_app),  # noqa: B008
) -> TenantContext:
    """Enforces constant-time Bearer authentication unless explicitly disabled for local dev."""
    configured_keys = settings.parsed_api_keys

    if not configured_keys:
        if settings.allow_unauthenticated:
            tenant = (x_tenant_id or "default").strip()[:64] or "default"
            return TenantContext(tenant_id=tenant, authenticated=False)
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Server authentication is not configured (set PII_SHIELD_API_KEYS).",
        )

    if credentials is None or credentials.scheme.lower() != "bearer":
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing or malformed Bearer token.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    provided = credentials.credentials.strip()
    if not provided:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Empty Bearer token.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    matched = False
    for expected in configured_keys:
        if hmac.compare_digest(provided.encode("utf-8"), expected.encode("utf-8")):
            matched = True
            break

    if not matched:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid API key.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    base_tenant = _derive_tenant_id(provided)
    if x_tenant_id and x_tenant_id.strip():
        sub = "".join(ch for ch in x_tenant_id.strip() if ch.isalnum() or ch in ("-", "_"))[:48]
        if sub:
            return TenantContext(tenant_id=f"{base_tenant}:{sub}", authenticated=True)
    return TenantContext(tenant_id=base_tenant, authenticated=True)
