"""Zero-PII structured logging and Prometheus metrics for the FastAPI service."""

from __future__ import annotations

import logging
from typing import Any

from prometheus_client import CONTENT_TYPE_LATEST, Counter, Histogram, generate_latest

from pii_cloak.types import RedactionStats

REQUEST_COUNT = Counter(
    "pii_cloak_requests_total",
    "Total HTTP requests handled by PII Cloak",
    ["endpoint", "status_code"],
)

REQUEST_LATENCY = Histogram(
    "pii_cloak_request_duration_seconds",
    "Request latency in seconds",
    ["endpoint"],
    buckets=(0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5),
)

ENTITIES_PROTECTED = Counter(
    "pii_cloak_entities_protected_total",
    "Total PII/NER entities protected (non-PII aggregate counts by type)",
    ["entity_type"],
)


def configure_logging(level: str = "INFO") -> None:
    """Configures structured logging (never logs raw input text or PII values)."""
    logging.basicConfig(
        level=getattr(logging, level.upper(), logging.INFO),
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
    )


def record_redaction_metrics(stats: RedactionStats) -> None:
    """Exports non-PII entity counts by type to Prometheus."""
    for entity_type, count in stats.by_type.items():
        if count > 0:
            ENTITIES_PROTECTED.labels(entity_type=entity_type).inc(count)


def render_prometheus_metrics() -> tuple[bytes, str]:
    """Returns Prometheus exposition bytes and content type."""
    return generate_latest(), CONTENT_TYPE_LATEST


def safe_audit_summary(
    *,
    endpoint: str,
    tenant_id: str,
    stats: RedactionStats,
    duration_ms: float,
    request_id: str | None = None,
) -> dict[str, Any]:
    """Builds a strictly zero-PII audit dictionary safe for log aggregators."""
    summary: dict[str, Any] = {
        "event": "pii_cloak_operation",
        "endpoint": endpoint,
        "tenant_id": tenant_id,
        "total_entities": stats.total_entities,
        "by_type": stats.by_type,
        "denied_fields": stats.denied_fields,
        "masked_fields": stats.masked_fields,
        "hashed_fields": stats.hashed_fields,
        "tokenized_fields": stats.tokenized_fields,
        "duration_ms": round(duration_ms, 2),
    }
    if request_id:
        summary["request_id"] = request_id
    return summary
