"""CLI launcher for the PII Shield FastAPI microservice."""

from __future__ import annotations

import uvicorn

from pii_shield.config import get_settings


def main() -> None:
    """Starts the Uvicorn ASGI server using PII_SHIELD_* environment settings."""
    settings = get_settings()
    uvicorn.run(
        "pii_shield.api.app:create_app",
        factory=True,
        host=settings.host,
        port=settings.port,
        log_level=settings.log_level.lower(),
    )


if __name__ == "__main__":
    main()
