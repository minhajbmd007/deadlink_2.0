# DEADLINK 2.0 — Evidence fusion v1 (research baseline)

Extract in DEADLINK-2.0. The prior URL, text and intelligence modules must
already be installed. Do not overwrite the trained artifacts or previous
reports. This ZIP does not include indicators or trained models.

## Run
From the project root with the training virtual environment active:

```powershell
python -m pytest tests/test_risk_fusion.py -v
python -m src.fusion.risk_fusion --url "https://example.com/" --subject "Meeting" --body "Project review on Monday."
```

Optional private academic feed evaluation requires the local authorized
OpenPhish text snapshot from Notebook 16; explicitly add `--include-reputation`.
Use under its terms only; never redistribute indicators or derived data without
permission. No live URLs are visited. Run Notebook 17 (all cells) to verify the
local three-module integration and save a private functional integration audit.

## Policy
- URL estimates and thresholds are unchanged. Compare thresholds with the
  Notebook 9 manifest; record current hashes of the URL artifacts. Notebook 9
  did not record historical model hashes, so this does not prove artifact
  identity with that earlier run.
- Report the most severe tier among successfully scored explicit URLs.
  This is not a calibrated message-level risk estimate. The scope is limited to
  supplied URLs; it does not extract links from text or parse MIME/attachments.
- Text is research-only; report raw score or unavailability, never a threshold.
- Exact reputation matches are advisory, with local age metadata. They cannot
  increase/decrease the URL tier. Feed absence is not evidence of safety.
- Missing, invalid, failed or partial URL evidence is explicit. No automatic
  blocking, phishing verdict, fused probability or safety guarantee.
- Identical trimmed URLs are scored once per request; output retains input
  indices, not raw URLs/content. Cap input list at 20 URL entries.
- Only deserialize your own locally trained trusted joblib artifacts.
- Critical URL startup failure aborts. Optional text/feed load failures degrade
  to unavailable and are recorded; independently troubleshoot these modules.
  Run their individual CLIs or Notebook 16 to diagnose.
- Functional checks and scenario demonstrations do NOT measure fusion accuracy.
  A later decision-level ensemble needs an independent, temporally appropriate,
  aligned multi-modal labeled dataset. Do not tune against the earlier heldouts.

## Python
```python
from src.fusion.risk_fusion import RiskFusionEngine
engine = RiskFusionEngine.from_project(include_reputation=False)
result = engine.assess(urls=["https://example.com/"], subject="Meeting", body="Review on Monday.")
```
