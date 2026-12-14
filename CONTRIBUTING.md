# Contributing to PII Shield

We welcome contributions from engineers, security researchers, and maintainers — especially new regional ID recognizers, compliance policy presets, and performance benchmarks.

## Local Development Setup

```bash
python -m venv .venv
source .venv/bin/activate   # Windows: .venv\Scripts\Activate.ps1
pip install -e ".[api,dev]"
```

## Pre-PR Quality Gates

All PRs must pass the following checks cleanly before review:

```bash
ruff check src tests
mypy src
pytest --cov=pii_shield --cov-report=term-missing
```

## Branching & Commit Conventions

- Never push directly to `main`. Cut a micro-scoped branch (`feat/<scope>`, `fix/<scope>`, `docs/<scope>`).
- Use [Conventional Commits](https://www.conventionalcommits.org/) (`feat(recognizers): add UK NINO checksum validator`).
- Never commit `.env` files, API keys, or real personal data in test fixtures (always use synthetic test fixtures such as `8001015009087` or `example.com`).
