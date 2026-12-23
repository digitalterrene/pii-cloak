"""Typed runtime configuration powered by pydantic-settings."""

from __future__ import annotations

import secrets
from functools import lru_cache
from typing import Literal

from pydantic import Field, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Environment-driven configuration for the PII Cloak SDK and FastAPI service."""

    model_config = SettingsConfigDict(
        env_prefix="PII_CLOAK_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    # Server
    host: str = "0.0.0.0"  # noqa: S104
    port: int = 8080
    log_level: str = "INFO"
    env: Literal["development", "staging", "production", "test"] = "production"

    # Auth
    api_keys: str = ""
    allow_unauthenticated: bool = False

    # Cryptography (ephemeral random defaults outside prod; MUST be >= 32 chars in prod)
    vault_secret_key: str = Field(default="")
    vault_previous_keys: str = ""
    hash_secret_key: str = Field(default="")

    # API Documentation
    enable_api_docs: bool = True

    # Vault
    vault_backend: Literal["envelope", "memory", "redis"] = "envelope"
    vault_ttl_seconds: int = Field(default=300, ge=10, le=86400)
    redis_url: str = "redis://localhost:6379/0"

    # Detection & Policy
    default_preset: str = "default"
    default_phone_regions: str = "ZA,US,GB"
    enable_spacy: bool = False
    spacy_model: str = "en_core_web_sm"
    enable_gliner: bool = False
    gliner_model: str = "urchade/gliner_small-v2.1"

    # Security & Resource Guardrails
    max_text_length: int = Field(default=200_000, ge=1024, le=5_000_000)
    max_json_depth: int = Field(default=32, ge=4, le=128)
    max_batch_size: int = Field(default=100, ge=1, le=1000)
    cors_origins: str = ""

    @field_validator("log_level")
    @classmethod
    def _upper_log_level(cls, v: str) -> str:
        return v.strip().upper()

    @model_validator(mode="after")
    def _validate_production_secrets(self) -> Settings:
        if self.env == "production":
            if not self.vault_secret_key or len(self.vault_secret_key) < 32:
                raise ValueError(
                    "PII_CLOAK_VAULT_SECRET_KEY must be explicitly set and at least 32 characters "
                    "long when PII_CLOAK_ENV=production."
                )
            if not self.hash_secret_key or len(self.hash_secret_key) < 32:
                raise ValueError(
                    "PII_CLOAK_HASH_SECRET_KEY must be explicitly set and at least 32 characters "
                    "long when PII_CLOAK_ENV=production."
                )
        else:
            if not self.vault_secret_key:
                self.vault_secret_key = secrets.token_urlsafe(32)
            if not self.hash_secret_key:
                self.hash_secret_key = secrets.token_urlsafe(32)
        return self

    @property
    def parsed_vault_previous_keys(self) -> list[str]:
        return [k.strip() for k in self.vault_previous_keys.split(",") if k.strip()]

    @property
    def parsed_api_keys(self) -> list[str]:
        return [k.strip() for k in self.api_keys.split(",") if k.strip()]

    @property
    def parsed_phone_regions(self) -> list[str]:
        return [r.strip().upper() for r in self.default_phone_regions.split(",") if r.strip()]

    @property
    def parsed_cors_origins(self) -> list[str]:
        return [o.strip() for o in self.cors_origins.split(",") if o.strip()]


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Returns cached application settings."""
    return Settings()
