"""FastAPI application factory with Scalar interactive docs, Policy CRUD, and zero-PII logging."""

from __future__ import annotations

import json
import logging
import time
import uuid
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any

from fastapi import Depends, FastAPI, HTTPException, Request, Response, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse, StreamingResponse

from pii_cloak.api.auth import TenantContext, require_tenant
from pii_cloak.api.observability import (
    REQUEST_COUNT,
    REQUEST_LATENCY,
    configure_logging,
    record_redaction_metrics,
    render_prometheus_metrics,
    safe_audit_summary,
)
from pii_cloak.api.schemas import (
    BatchMaskRequest,
    BatchMaskResponse,
    DetectRequest,
    DetectResponse,
    MaskRequest,
    MaskResponse,
    PolicyListResponse,
    PolicyValidateRequest,
    PolicyValidateResponse,
    PresetsResponse,
    StreamUnmaskRequest,
    UnmaskRequest,
    UnmaskResponse,
    VaultStatusResponse,
)
from pii_cloak.config import Settings, get_settings
from pii_cloak.engine import MaskingEngine
from pii_cloak.policy.engine import AVAILABLE_PRESETS, load_preset_policy
from pii_cloak.policy.models import PiiCloakPolicy
from pii_cloak.policy.store import InMemoryPolicyStore, PolicyStore, RedisPolicyStore
from pii_cloak.recognizers.registry import RecognizerRegistry
from pii_cloak.vault.base import TokenSession, VaultStore
from pii_cloak.vault.envelope import EncryptedEnvelopeVault, VaultEnvelopeError
from pii_cloak.vault.memory import InMemoryVaultStore
from pii_cloak.vault.redis_vault import RedisVaultStore

logger = logging.getLogger("pii_cloak.api")


def build_engine_from_settings(settings: Settings) -> MaskingEngine:
    """Constructs a configured MaskingEngine (recognizers, policy, and vault backend)."""
    registry = RecognizerRegistry(
        include_builtins=True,
        load_plugins=True,
        phone_regions=tuple(settings.parsed_phone_regions) or ("ZA", "US", "GB"),
    )

    if settings.enable_spacy:
        from pii_cloak.recognizers.spacy_adapter import SpacyRecognizer

        registry.register(SpacyRecognizer(model_name=settings.spacy_model))

    if settings.enable_gliner:
        from pii_cloak.recognizers.gliner_adapter import GlinerRecognizer

        registry.register(GlinerRecognizer(model_name=settings.gliner_model))

    vault_store: VaultStore | None = None
    envelope_vault: EncryptedEnvelopeVault | None = None

    previous_keys = tuple(settings.parsed_vault_previous_keys)

    if settings.vault_backend == "memory":
        vault_store = InMemoryVaultStore()
    elif settings.vault_backend == "redis":
        vault_store = RedisVaultStore(
            settings.redis_url,
            secret_key=settings.vault_secret_key,
            previous_keys=previous_keys,
        )
    else:
        envelope_vault = EncryptedEnvelopeVault(
            settings.vault_secret_key,
            previous_keys=previous_keys,
        )

    return MaskingEngine(
        registry=registry,
        policy=load_preset_policy(settings.default_preset),
        vault_store=vault_store,
        envelope_vault=envelope_vault,
        hash_secret_key=settings.hash_secret_key,
        max_json_depth=settings.max_json_depth,
    )


def _validate_payload_size(payload: Any, max_chars: int) -> None:
    if isinstance(payload, str):
        if len(payload) > max_chars:
            raise HTTPException(
                status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
                detail=f"Text payload exceeds maximum allowed length ({max_chars} characters).",
            )
    else:
        serialized = json.dumps(payload, default=str)
        if len(serialized) > max_chars:
            raise HTTPException(
                status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
                detail=f"JSON payload exceeds maximum allowed size ({max_chars} bytes).",
            )


def _build_policy_store_from_settings(settings: Settings) -> PolicyStore:
    if settings.vault_backend == "redis":
        return RedisPolicyStore(settings.redis_url)
    return InMemoryPolicyStore()


def create_app(
    *,
    settings: Settings | None = None,
    engine: MaskingEngine | None = None,
    policy_store: PolicyStore | None = None,
) -> FastAPI:
    """Creates a configured FastAPI application instance."""
    active_settings = settings or get_settings()
    configure_logging(active_settings.log_level)
    docs_enabled = active_settings.enable_api_docs

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        app.state.settings = active_settings
        app.state.engine = engine or build_engine_from_settings(active_settings)
        if not hasattr(app.state, "policy_store"):
            app.state.policy_store = policy_store or _build_policy_store_from_settings(
                active_settings
            )
        logger.info(
            "PII Cloak started (env=%s, vault_backend=%s, recognizers=%d)",
            active_settings.env,
            active_settings.vault_backend,
            len(app.state.engine.registry.recognizers),
        )
        yield

    app = FastAPI(
        title="PII Cloak API",
        version="0.2.0",
        description=(
            "Zero-egress hybrid PII & NER masking microservice with declarative YAML/JSON "
            "policies, AES-256-GCM encrypted vaults, and chunk-safe streaming detokenization.\n\n"
            "**Interactive API Docs:** `/reference` (Scalar) · `/docs` (Swagger UI) · `/redoc`"
        ),
        docs_url="/docs" if docs_enabled else None,
        redoc_url="/redoc" if docs_enabled else None,
        openapi_url="/openapi.json" if docs_enabled else None,
        lifespan=lifespan,
    )
    app.state.settings = active_settings
    app.state.engine = engine or build_engine_from_settings(active_settings)
    app.state.policy_store = policy_store or _build_policy_store_from_settings(active_settings)

    if active_settings.parsed_cors_origins:
        app.add_middleware(
            CORSMiddleware,
            allow_origins=active_settings.parsed_cors_origins,
            allow_credentials=False,
            allow_methods=["GET", "POST", "PUT", "DELETE", "OPTIONS"],
            allow_headers=["Authorization", "Content-Type", "X-Tenant-ID", "X-Request-ID"],
            expose_headers=["X-Request-ID"],
        )

    @app.middleware("http")
    async def metrics_middleware(request: Request, call_next: Any) -> Response:
        incoming_req_id = request.headers.get("X-Request-ID", "").strip()
        request_id = incoming_req_id[:128] if incoming_req_id else str(uuid.uuid4())
        request.state.request_id = request_id
        start = time.perf_counter()
        response: Response = await call_next(request)
        elapsed = time.perf_counter() - start
        path = request.url.path
        response.headers["X-Request-ID"] = request_id
        REQUEST_COUNT.labels(endpoint=path, status_code=str(response.status_code)).inc()
        REQUEST_LATENCY.labels(endpoint=path).observe(elapsed)
        return response

    def get_engine(request: Request) -> MaskingEngine:
        eng: MaskingEngine = request.app.state.engine
        return eng

    def get_policy_store(request: Request) -> PolicyStore:
        store: PolicyStore = request.app.state.policy_store
        return store

    def resolve_named_policy(
        request: Request,
        tenant_id: str,
        policy_name: str | None,
    ) -> PiiCloakPolicy | None:
        if not policy_name:
            return None
        clean = policy_name.strip().lower()
        found = get_policy_store(request).get(tenant_id, clean)
        if found is not None:
            return found
        if clean in AVAILABLE_PRESETS:
            return load_preset_policy(clean)
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Policy '{policy_name}' not found.",
        )

    # ---- Interactive API Reference (Scalar) ----

    if docs_enabled:

        @app.get("/reference", include_in_schema=False)
        def scalar_api_reference() -> HTMLResponse:
            from scalar_fastapi import get_scalar_api_reference

            return get_scalar_api_reference(
                openapi_url=app.openapi_url or "/openapi.json",
                title=f"{app.title} — Interactive Reference",
            )

    # ---- Health & Observability ----

    @app.get("/health/live", tags=["Health"])
    def health_live() -> dict[str, str]:
        return {"status": "ok"}

    @app.get("/health/ready", tags=["Health"])
    def health_ready(request: Request) -> dict[str, Any]:
        eng = get_engine(request)
        redis_ok = True
        if isinstance(eng.vault_store, RedisVaultStore):
            try:
                redis_ok = eng.vault_store.ping()
            except Exception:
                redis_ok = False
        if not redis_ok:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="Redis vault backend is unreachable.",
            )
        return {
            "status": "ready",
            "vault_backend": active_settings.vault_backend,
            "recognizers": len(eng.registry.recognizers),
        }

    @app.get("/metrics", tags=["Observability"])
    def metrics() -> Response:
        data, content_type = render_prometheus_metrics()
        return Response(content=data, media_type=content_type)

    # ---- Core PII & NER Endpoints ----

    @app.post("/v1/detect", response_model=DetectResponse, tags=["PII & NER"])
    def detect_entities(
        body: DetectRequest,
        request: Request,
        _tenant: TenantContext = Depends(require_tenant),  # noqa: B008
    ) -> DetectResponse:
        _validate_payload_size(body.text, active_settings.max_text_length)
        eng = get_engine(request)
        entity_filter = (
            {e.strip().upper() for e in body.entities if e.strip()} if body.entities else None
        )
        found = eng.detect(
            body.text,
            min_confidence=body.min_confidence,
            entities=entity_filter,
        )
        return DetectResponse(entities=found, count=len(found))

    @app.post("/v1/mask", response_model=MaskResponse, tags=["PII & NER"])
    def mask_payload(
        body: MaskRequest,
        request: Request,
        tenant: TenantContext = Depends(require_tenant),  # noqa: B008
    ) -> MaskResponse:
        _validate_payload_size(body.payload, active_settings.max_text_length)
        eng = get_engine(request)
        active_policy = body.policy or resolve_named_policy(
            request, tenant.tenant_id, body.policy_name
        )
        start = time.perf_counter()
        try:
            result = eng.mask(
                body.payload,
                policy=active_policy,
                preset=None if active_policy else body.preset,
                override=body.policy_override,
                role=body.role,
                min_confidence=body.min_confidence,
                tenant_id=tenant.tenant_id,
                ttl_seconds=body.ttl_seconds or active_settings.vault_ttl_seconds,
                return_vault=body.return_vault,
                vault_id=body.vault_id,
                vault_envelope=body.vault_envelope,
            )
        except KeyError as exc:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND, detail="Vault not found or expired."
            ) from exc
        except (VaultEnvelopeError, ValueError) as exc:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

        record_redaction_metrics(result.stats)
        logger.info(
            "%s",
            json.dumps(
                safe_audit_summary(
                    endpoint="/v1/mask",
                    tenant_id=tenant.tenant_id,
                    stats=result.stats,
                    duration_ms=(time.perf_counter() - start) * 1000,
                    request_id=getattr(request.state, "request_id", None),
                )
            ),
        )
        return MaskResponse(
            masked=result.masked,
            stats=result.stats,
            entities_detected=result.entities_detected,
            vault_id=result.vault_id,
            vault_envelope=result.vault_envelope,
        )

    @app.post("/v1/batch/mask", response_model=BatchMaskResponse, tags=["PII & NER"])
    def batch_mask(
        body: BatchMaskRequest,
        request: Request,
        tenant: TenantContext = Depends(require_tenant),  # noqa: B008
    ) -> BatchMaskResponse:
        if len(body.items) > active_settings.max_batch_size:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Batch exceeds max_batch_size ({active_settings.max_batch_size}).",
            )
        _validate_payload_size(body.items, active_settings.max_text_length)
        eng = get_engine(request)
        active_policy = body.policy or resolve_named_policy(
            request, tenant.tenant_id, body.policy_name
        )
        ttl_seconds = body.ttl_seconds or active_settings.vault_ttl_seconds
        continuing = body.vault_id is not None or body.vault_envelope is not None
        shared_session: TokenSession | None = None
        if continuing:
            try:
                existing_mapping = eng._resolve_mapping(
                    vault_id=body.vault_id,
                    vault_envelope=body.vault_envelope,
                    session=None,
                    tenant_id=tenant.tenant_id,
                    burn_after_read=False,
                )
                shared_session = TokenSession(initial_mapping=existing_mapping)
            except KeyError as exc:
                raise HTTPException(
                    status_code=status.HTTP_404_NOT_FOUND, detail="Vault not found or expired."
                ) from exc
            except (VaultEnvelopeError, ValueError) as exc:
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)
                ) from exc

        responses: list[MaskResponse] = []
        total_detected = 0
        for item in body.items:
            _validate_payload_size(item, active_settings.max_text_length)
            try:
                res = eng.mask(
                    item,
                    policy=active_policy,
                    preset=None if active_policy else body.preset,
                    override=body.policy_override,
                    role=body.role,
                    min_confidence=body.min_confidence,
                    tenant_id=tenant.tenant_id,
                    ttl_seconds=ttl_seconds,
                    return_vault=body.return_vault if not continuing else False,
                    session=shared_session,
                )
            except ValueError as exc:
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)
                ) from exc
            record_redaction_metrics(res.stats)
            total_detected += res.entities_detected
            responses.append(
                MaskResponse(
                    masked=res.masked,
                    stats=res.stats,
                    entities_detected=res.entities_detected,
                    vault_id=res.vault_id,
                    vault_envelope=res.vault_envelope,
                )
            )

        merged_vault_id: str | None = None
        merged_vault_envelope: str | None = None
        if shared_session is not None and body.return_vault and shared_session.size > 0:
            merged_mapping = shared_session.export_mapping()
            if eng.vault_store is not None:
                merged_vault_id = eng.vault_store.save(
                    merged_mapping, tenant_id=tenant.tenant_id, ttl_seconds=ttl_seconds
                )
            elif eng.envelope_vault is not None:
                merged_vault_envelope = eng.envelope_vault.seal(
                    merged_mapping, tenant_id=tenant.tenant_id, ttl_seconds=ttl_seconds
                )
            for item_res in responses:
                item_res.vault_id = merged_vault_id
                item_res.vault_envelope = merged_vault_envelope

        return BatchMaskResponse(
            results=responses,
            total_items=len(responses),
            total_entities_detected=total_detected,
            vault_id=merged_vault_id,
            vault_envelope=merged_vault_envelope,
        )

    @app.post("/v1/unmask", response_model=UnmaskResponse, tags=["PII & NER"])
    def unmask_payload(
        body: UnmaskRequest,
        request: Request,
        tenant: TenantContext = Depends(require_tenant),  # noqa: B008
    ) -> UnmaskResponse:
        if not body.vault_id and not body.vault_envelope:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Provide either 'vault_id' or 'vault_envelope'.",
            )
        eng = get_engine(request)
        try:
            unmasked = eng.unmask(
                body.payload,
                vault_id=body.vault_id,
                vault_envelope=body.vault_envelope,
                tenant_id=tenant.tenant_id,
                burn_after_read=body.burn_after_read,
            )
        except KeyError as exc:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND, detail="Vault not found or expired."
            ) from exc
        except (VaultEnvelopeError, ValueError) as exc:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

        return UnmaskResponse(unmasked=unmasked)

    @app.post("/v1/unmask/stream", tags=["PII & NER"])
    def unmask_stream(
        body: StreamUnmaskRequest,
        request: Request,
        tenant: TenantContext = Depends(require_tenant),  # noqa: B008
    ) -> StreamingResponse:
        """Detokenizes a batch of ordered stream chunks and streams NDJSON deltas.

        Note: This endpoint accepts `chunks: list[str]` in a single POST body. For live
        token-by-token in-process streaming, use `engine.create_stream_detokenizer()`.
        """
        if not body.vault_id and not body.vault_envelope:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Provide either 'vault_id' or 'vault_envelope'.",
            )
        total_chunk_chars = sum(len(chunk) for chunk in body.chunks)
        if total_chunk_chars > active_settings.max_text_length:
            raise HTTPException(
                status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
                detail=(
                    f"Stream chunks exceed maximum allowed length "
                    f"({active_settings.max_text_length} characters)."
                ),
            )
        eng = get_engine(request)
        try:
            detok = eng.create_stream_detokenizer(
                vault_id=body.vault_id,
                vault_envelope=body.vault_envelope,
                tenant_id=tenant.tenant_id,
                burn_after_read=body.burn_after_read,
            )
        except KeyError as exc:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND, detail="Vault not found or expired."
            ) from exc
        except (VaultEnvelopeError, ValueError) as exc:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

        def _event_gen() -> Any:
            for chunk in body.chunks:
                out = detok.push(chunk)
                if out:
                    yield json.dumps({"delta": out}) + "\n"
            tail = detok.flush()
            if tail:
                yield json.dumps({"delta": tail}) + "\n"

        return StreamingResponse(_event_gen(), media_type="application/x-ndjson")

    # ---- Vault Lifecycle ----

    @app.get("/v1/vaults/{vault_id}", response_model=VaultStatusResponse, tags=["Vaults"])
    def inspect_vault(
        vault_id: str,
        request: Request,
        tenant: TenantContext = Depends(require_tenant),  # noqa: B008
    ) -> VaultStatusResponse:
        """Checks whether a stateful vault exists and how many tokens it holds (zero raw PII)."""
        eng = get_engine(request)
        if eng.vault_store is None:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Stateless envelope vault mode does not store server-side vaults.",
            )
        loaded = eng.vault_store.load(vault_id, tenant_id=tenant.tenant_id, burn_after_read=False)
        if loaded is None:
            return VaultStatusResponse(vault_id=vault_id, exists=False, token_count=0)
        return VaultStatusResponse(vault_id=vault_id, exists=True, token_count=len(loaded))

    @app.delete("/v1/vaults/{vault_id}", tags=["Vaults"])
    def delete_vault(
        vault_id: str,
        request: Request,
        tenant: TenantContext = Depends(require_tenant),  # noqa: B008
    ) -> dict[str, bool]:
        eng = get_engine(request)
        if eng.vault_store is None:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Stateless envelope vault mode does not store server-side vaults.",
            )
        deleted = eng.vault_store.delete(vault_id, tenant_id=tenant.tenant_id)
        return {"deleted": deleted}

    # ---- Policy CRUD & Validation ----

    @app.get("/v1/policies/presets", response_model=PresetsResponse, tags=["Policies"])
    def list_presets(
        request: Request,
        _tenant: TenantContext = Depends(require_tenant),  # noqa: B008
    ) -> PresetsResponse:
        eng = get_engine(request)
        return PresetsResponse(
            presets=list(AVAILABLE_PRESETS),
            recognizers=[r.name for r in eng.registry.recognizers],
        )

    @app.get("/v1/policies", response_model=PolicyListResponse, tags=["Policies"])
    def list_policies(
        request: Request,
        tenant: TenantContext = Depends(require_tenant),  # noqa: B008
    ) -> PolicyListResponse:
        return PolicyListResponse(
            presets=list(AVAILABLE_PRESETS),
            custom_policies=get_policy_store(request).list(tenant.tenant_id),
        )

    @app.post(
        "/v1/policies",
        response_model=PiiCloakPolicy,
        status_code=status.HTTP_201_CREATED,
        tags=["Policies"],
    )
    def create_policy(
        policy: PiiCloakPolicy,
        request: Request,
        tenant: TenantContext = Depends(require_tenant),  # noqa: B008
    ) -> PiiCloakPolicy:
        clean = policy.name.strip().lower()
        if not clean or clean in AVAILABLE_PRESETS:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Policy name must be non-empty and cannot overwrite a built-in preset.",
            )
        store = get_policy_store(request)
        if store.get(tenant.tenant_id, clean) is not None:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=f"Policy '{clean}' already exists. Use PUT /v1/policies/{clean} to update.",
            )
        stored = policy.model_copy(update={"name": clean})
        store.set(tenant.tenant_id, clean, stored)
        return stored

    @app.get("/v1/policies/{policy_name}", response_model=PiiCloakPolicy, tags=["Policies"])
    def get_policy(
        policy_name: str,
        request: Request,
        tenant: TenantContext = Depends(require_tenant),  # noqa: B008
    ) -> PiiCloakPolicy:
        resolved = resolve_named_policy(request, tenant.tenant_id, policy_name)
        if resolved is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Policy not found.")
        return resolved

    @app.put("/v1/policies/{policy_name}", response_model=PiiCloakPolicy, tags=["Policies"])
    def update_policy(
        policy_name: str,
        policy: PiiCloakPolicy,
        request: Request,
        tenant: TenantContext = Depends(require_tenant),  # noqa: B008
    ) -> PiiCloakPolicy:
        clean = policy_name.strip().lower()
        if clean in AVAILABLE_PRESETS:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Built-in presets are immutable. Create a custom policy instead.",
            )
        store = get_policy_store(request)
        if store.get(tenant.tenant_id, clean) is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Custom policy '{clean}' not found.",
            )
        updated = policy.model_copy(update={"name": clean})
        store.set(tenant.tenant_id, clean, updated)
        return updated

    @app.delete("/v1/policies/{policy_name}", tags=["Policies"])
    def delete_policy(
        policy_name: str,
        request: Request,
        tenant: TenantContext = Depends(require_tenant),  # noqa: B008
    ) -> dict[str, bool]:
        clean = policy_name.strip().lower()
        if clean in AVAILABLE_PRESETS:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Built-in presets cannot be deleted.",
            )
        deleted = get_policy_store(request).delete(tenant.tenant_id, clean)
        if not deleted:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Custom policy '{clean}' not found.",
            )
        return {"deleted": True}

    @app.post("/v1/policies/validate", response_model=PolicyValidateResponse, tags=["Policies"])
    def validate_policy(
        body: PolicyValidateRequest,
        _tenant: TenantContext = Depends(require_tenant),  # noqa: B008
    ) -> PolicyValidateResponse:
        try:
            parsed = PiiCloakPolicy.model_validate(body.policy)
            return PolicyValidateResponse(valid=True, policy=parsed)
        except Exception as exc:
            return PolicyValidateResponse(valid=False, error=str(exc))

    return app
