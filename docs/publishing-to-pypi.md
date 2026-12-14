# Publishing `pii-cloak` to PyPI

Once published to [PyPI](https://pypi.org/), any Python developer can install your package with `pip install pii-cloak-sdk` or `pip install "pii-cloak[api]"`.

---

## Step 1: Check Package Name Availability

Visit `https://pypi.org/project/pii-cloak/` in your browser:
- If it returns **404 Not Found**, `pii-cloak` is available!
- If it is already taken, pick an available name (e.g. `authentic-pii-cloak` or `veil-pii`) and update `name = "..."` in [pyproject.toml](../pyproject.toml). *(Your Python import stays `import pii_cloak` either way!)*

---

## Step 2 (Recommended): Automated Releases via GitHub Trusted Publishing (Zero API Tokens)

This repository already includes [.github/workflows/release.yml](../.github/workflows/release.yml) configured for PyPI's **Trusted Publishing (OIDC)** — no long-lived PyPI secrets needed.

1. Create an account (with 2FA enabled) at [pypi.org](https://pypi.org/account/register/).
2. In PyPI, go to **Your Account → Publishing → Add a new pending publisher**:
   - **PyPI Project Name:** `pii-cloak-sdk` (must match `name` in `pyproject.toml`)
   - **Owner:** `digitalterrene` (your GitHub org/username)
   - **Repository name:** `pii-cloak`
   - **Workflow name:** `release.yml`
   - **Environment name:** `pypi`
3. In your GitHub repository, go to **Settings → Environments → New environment** and create an environment named **`pypi`** (optionally add yourself as a required reviewer).
4. Whenever you are ready to release:
   - Bump `version = "0.1.0"` in `pyproject.toml` and `src/pii_cloak/__init__.py`.
   - Push to `main` and wait for **CI** (`ci.yml`) to pass.
   - On GitHub, click **Releases → Draft a new release → Create tag `v0.1.0` → Publish release**.
   - GitHub Actions automatically builds `dist/*.whl` + `dist/*.tar.gz`, verifies metadata with `twine check`, and publishes straight to PyPI!

---

## Alternative: Manual Local Publish (TestPyPI Dry-Run + PyPI)

If you want to test packaging locally before creating a GitHub Release:

```bash
cd C:\Users\User\DevProjects\pii-cloak
.\.venv\Scripts\Activate.ps1

pip install --upgrade build twine

# 1. Build wheel and source distribution into dist/
python -m build

# 2. Verify README rendering and metadata
twine check dist/*

# 3. (Optional) Dry-run upload to TestPyPI first
twine upload --repository testpypi dist/*

# 4. Upload to production PyPI (uses your PyPI API token as password, username = __token__)
twine upload dist/*
```

### Verify Installation

```bash
pip install pii-cloak-sdk
python -c "import pii_cloak; print(pii_cloak.__version__)"
```
