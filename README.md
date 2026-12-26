# DEADLINK 2.0

A local, ML-assisted phishing URL risk assessment prototype with a FastAPI backend, browser extension, and web dashboard. Designed as a portfolio and learning project, not a production security product.

## What it does

- Scores explicitly submitted HTTP(S) URL strings with a frozen URL model and risk thresholds.
- Separately presents experimental email subject/body evidence and optional local reputation lookup evidence.
- Exposes token-authenticated analysis over a loopback-only FastAPI service.
- Provides a web dashboard and a user-triggered Manifest V3 Chrome extension.
- Reports incomplete input coverage and unavailable evidence instead of presenting missing evidence as safety.

The system does not visit submitted sites, automatically block navigation, generate a fused phishing probability, or declare a whole message safe.

## Architecture

```mermaid
flowchart TD
    A[Chrome extension] --> C[Local FastAPI service]
    B[Web dashboard] --> C
    C --> D[Evidence fusion engine]
    D --> E[URL classifier and frozen thresholds]
    D --> F[Experimental text classifier]
    D --> G[Optional local reputation snapshot]
    E --> H[Structured evidence and coverage]
    F --> H
    G --> H
    H --> A
    H --> B
```

## Technology

Python, scikit-learn, pandas, NumPy, joblib, FastAPI, pytest, JavaScript, HTML, CSS, Chrome Manifest V3, Jupyter development notebooks.

## Evaluation

| Evaluation cohort | Result | Interpretation |
|---|---:|---|
| Held-back historical PhreshPhish, 10,000 URLs | Robust-model ROC-AUC 0.9544 | Historical benchmark, not live validation |
| OpenPhish local snapshot, 300 feed-listed indicators | 208/300 flagged at warning threshold | Feed-to-model agreement only |
| External 2026 PhishTrap, 10,000 source proxy-labeled URLs | Robust-model ROC-AUC 0.5078 | Near-random separation on this specific cohort |
| External PhishTrap, frozen warning | 99.42% positive-proxy recall; 98.50% nominal-negative flagged fraction | Excessive warnings; poor generalization |

Results are from local project runs. Provider and source labels are proxy evidence, not independently adjudicated live ground truth. Source and URL-shape differences limit the external benchmark. The project deliberately retains its frozen thresholds and does not automatically block traffic.

## Repository structure

- `src/` — model inference, features, evidence integration, reputation interface, evaluation helpers, and API
- `tests/` — automated tests
- `extension/` — Chrome extension and associated tests
- `frontend/` — dashboard and UI tests
- `docs/` — earlier module documentation (historical setup and research notes; the latest local dashboard/API supersede older instructions)

## Run locally

**Release status:** source-review draft. The local trained model and calibration artifacts, original training data, private feeds, notebooks and full evaluation reports are not included. The trained inference service cannot run from this source-only checkout until compatible, authorized artifacts and their verified configuration/provenance files are supplied. No independently reproducible public training bundle is claimed.

For an existing configured DEADLINK installation with trusted locally trained artifacts, use the original environment and project directory. Do not load untrusted joblib/pickle files.

In PowerShell, after activating the original virtual environment:

```powershell
python -m pip install -r requirements-api.txt
$env:DEADLINK_API_TOKEN = (python -c "import secrets; print(secrets.token_urlsafe(32))")
$env:DEADLINK_ENABLE_REPUTATION = "0"
python -m src.api.main
```

The supplied API launcher binds to loopback. Enter `http://127.0.0.1:8000/dashboard` in your browser (without query parameters). Use the locally generated token in the dashboard password field; do not share it. For the extension, see the local extension instructions in `docs/README-CHROME-EXTENSION.md`. Keep reputation disabled for the public showcase. Do not expose this prototype using a public server or tunnel.

To verify the existing configured installation, run:

```powershell
python -m pytest tests/test_api.py tests/test_extension_api.py tests/test_dashboard.py -v
```

Some tests for model integrations and historical evaluations depend on the private local artifacts and reports; test status in an unconfigured release can differ. Source code and dependencies still require manual review before release.

## Limitations

- URL scores reflect model estimates only. Low risk or absence from a reputation feed does not establish safety.
- Text scores and local reputation are advisory evidence.
- Model performance varies substantially across datasets.
- No automatic blocking, live crawling, production-security guarantee or public hosted service.
- Dataset and artifact redistribution rights must be confirmed before adding any data or trained models.

## Demo

## Application Showcase

### Web Dashboard

An interactive interface for URL risk assessment
and experimental email text analysis.

![Web Dashboard](docs/screenshots/dashboard.png)

### Chrome Extension

User-triggered URL assessment through a
Manifest V3 Chrome extension.

![Chrome Extension](docs/screenshots/extension.png)

### Backend Testing

Automated testing of the FastAPI backend
and application integrations.

![Backend Testing](docs/screenshots/backend.png)

### Historical Model Evaluation

ROC curves and frozen risk-threshold comparison.
These historical results do not establish
real-world detection reliability.

![Model Evaluation](docs/screenshots/evaluation.png)
