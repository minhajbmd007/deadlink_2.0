# DEADLINK 2.0 — URL module integration

## Before extracting
Complete Cell 7 in notebook 08 so the model directory contains:
- url_robust_pipeline.joblib
- url_score_calibrator.joblib
- url_risk_thresholds.json
- url_phishing_pipeline.joblib (original comparison baseline)

Extract this package into the existing DEADLINK-2.0 project root. It adds a URL detector, its tests, and the held-out evaluation notebook. No existing model, dataset or notebook is overwritten. The only initializer supplied is an empty-purpose package initializer.

From the project root with the .venv activated:
1. Run: python -m pytest tests/test_url_detector.py -v
2. Run: python -m src.detectors.url_detector "https://example.com"
3. Open notebooks/09_url_detector_heldout_evaluation.ipynb, select the .venv kernel, and Run All.

The notebook downloads only URL/label/date columns from a subset of the pinned PhreshPhish official test files. It uses the frozen thresholds, excludes known development domain groups, and does not tune on held-out results. Preserve the unused official test shards for future system-level evaluation and exclude overlapping domain groups. Never open or visit URLs in the dataset.

The URL detector analyzes text locally. It accepts absolute HTTP(S) URLs only, has a provisional 8,192-character input limit, and never fetches pages. A high score is a review signal; a low score is not proof of safety.
