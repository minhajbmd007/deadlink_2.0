# DEADLINK 2.0 — Experimental text evidence module

**Research only: no warning, blocking, or calibrated probability.**

Notebook 13 exposed poor transfer to the Manual subset. Notebook 14 consumed
that subset for exploratory adaptation. Notebook 15 compared the frozen
original and adapted models on a controlled synthetic diagnostic; the original
had better transfer there, but neither has demonstrated dependable real-world
performance. Keep all prior models, calibrators, thresholds, notebooks and
reports unchanged. Use the original model only as an experimental reference.

## Install

1. Finish Notebook 15, including its final save cell.
2. Extract this ZIP in the DEADLINK-2.0 project root, merging the existing
   folders. Do not replace the URL detector or other files.
3. Activate the same virtual environment used to train the pipeline.
4. Run from the project root:

```powershell
python -m unittest discover -s tests -p test_text_detector.py -v
python -m src.detectors.text_detector --subject "Meeting" --body "The project review is on Monday."
```

Alternatively, run `python -m pytest tests/test_text_detector.py -v`.

The module loads the locally generated original model and verifies its SHA-256
against the manifests from Notebooks 11 and 15. Do not deserialize untrusted
joblib files. A version mismatch should be resolved using the training
environment, not by removing the check.

## Python usage

```python
from src.detectors.text_detector import TextDetector

detector = TextDetector.from_project()
evidence = detector.predict(subject="Meeting", body="Review on Monday.")
print(evidence)
```

Inputs are decoded subject/body strings, not raw MIME email. No attachments,
sender identity or URLs are scored by this text module. The cleaning matches
Notebook 11, including stripping literal URLs, email addresses and HTML.
No network requests, external APIs, automatic logging or model refitting.
Overlong inputs are rejected rather than silently truncated; empty/URL-only
input returns an unavailable score. The raw score is not a calibrated
probability and cannot establish that an email is safe or malicious.

For future fusion: keep this signal separate and **disabled for decisions**.
Any learned combination needs separate aligned and independently labelled
multimodal evidence; do not average text and URL scores or invent weights.
