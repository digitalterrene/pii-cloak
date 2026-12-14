"""CLI launcher for the PII Cloak FastAPI microservice."""

from __future__ import annotations

import uvicorn

from pii_cloak.config import get_settings


def main() -> None:
    """Starts the Uvicorn ASGI server using PII_CLOAK_* environment settings."""
    settings = get_settings()
    uvicorn.run(
        "pii_cloak.api.app:create_app",
        factory=True,
        host=settings.host,
        port=settings.port,
        log_level=settings.log_level.lower(),
    )


if __name__ == "__main__":
    main()
