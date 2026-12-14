# Developer & Plugin Authoring Guide

Everything you need to develop, test, extend, and benchmark **PII Shield** locally.

---

## 1. Local Environment Setup

```bash
git clone https://github.com/digitalterrene/pii-shield.git
cd pii-shield

python -m venv .venv
# macOS / Linux:
source .venv/bin/activate
# Windows PowerShell:
.\.venv\Scripts\Activate.ps1

# Install editable package with FastAPI + dev tooling:
pip install -e ".[api,dev]"
```

### Running the FastAPI Server Locally

```bash
cp .env.example .env
# For quick local testing without auth (never in prod):
# PII_SHIELD_ALLOW_UNAUTHENTICATED=true
pii-shield-api
```

Open `http://127.0.0.1:8080/docs` for interactive Swagger UI.

---

## 2. Running Quality Gates

Before opening any pull request, run all three gates:

```bash
ruff check src tests
mypy src
pytest --cov=pii_shield --cov-report=term-missing
```

---

## 3. Writing a Custom Recognizer Plugin

Every recognizer implements the `EntityRecognizer` Protocol in `pii_shield.recognizers.base`.

### Option A: Programmatic Registration (In-Process SDK)

```python
from pii_shield import MaskingEngine, RecognizerRegistry, RegexRecognizer

registry = RecognizerRegistry()
registry.register(
    RegexRecognizer(
        name="acme.employee_id",
        entity_type="EMPLOYEE_ID",
        pattern=r"\bEMP-\d{6}\b",
        confidence=0.98,
    )
)

engine = MaskingEngine(registry=registry)
res = engine.mask("Assigned to EMP-482910", return_vault=False)
print(res.masked)  # "Assigned to [[PII_EMPLOYEE_ID_1]]"
```

### Option B: Publishable Community Plugin via Entry Points

Create a small Python package exposing a factory or class in `pyproject.toml`:

```toml
[project.entry-points."pii_shield.recognizers"]
uk_nino = "pii_shield_uk.recognizers:UkNinoRecognizer"
```

Once installed in the same environment as `pii-shield`, `RecognizerRegistry(load_plugins=True)` (enabled by default in the FastAPI server) automatically discovers and loads it.

---

## 4. Enabling Optional ML NER Backends

### spaCy
```bash
pip install "pii-shield[spacy]"
python -m spacy download en_core_web_sm
```
```python
from pii_shield import MaskingEngine, RecognizerRegistry
from pii_shield.recognizers.spacy_adapter import SpacyRecognizer

reg = RecognizerRegistry()
reg.register(SpacyRecognizer(model_name="en_core_web_sm"))
engine = MaskingEngine(registry=reg)
```

### GLiNER (Zero-Shot Custom Entities)
```bash
pip install "pii-shield[gliner]"
```
```python
from pii_shield import MaskingEngine, RecognizerRegistry
from pii_shield.recognizers.gliner_adapter import GlinerRecognizer

reg = RecognizerRegistry()
reg.register(
    GlinerRecognizer(
        label_map={"medical diagnosis": "MEDICAL_CONDITION", "case number": "CASE_NUMBER"},
        threshold=0.5,
    )
)
engine = MaskingEngine(registry=reg)
```
