"""FastAPI microservice package for PII Shield."""

from pii_shield.api.app import build_engine_from_settings, create_app

__all__ = ["build_engine_from_settings", "create_app"]
