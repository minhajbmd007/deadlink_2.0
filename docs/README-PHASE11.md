# DEADLINK 2.0 — Phase 11A: System URL evaluation

This package adds an evaluation notebook, evaluation helpers, unit tests and an
optional separate local API benchmark. It does not replace the existing API,
models, calibrator, thresholds, datasets or prior notebooks/reports.

## A. Install and test

Extract into the existing DEADLINK-2.0 root (merge folders). In the existing
PowerShell virtual environment:

    python -m pytest tests/test_url_evaluation.py -v

Expected: 10 tests pass. If pytest is unavailable, the standard-library
alternative is:

    python -m unittest discover -s tests -p test_url_evaluation.py -v

All model and evaluation dependencies should already be installed from Notebooks
07–09. If an import is missing, report its name rather than upgrading the model
environment indiscriminately.

## B. Run Notebook 18

Open notebooks/18_system_url_evaluation.ipynb in VS Code, select the existing
.venv kernel and run all seven code cells in order. Internet access is needed
only for the pinned PhreshPhish dataset repository metadata and Parquet data.
No indicator URL is visited. Do not open or click URLs in the dataset.

Prerequisites:
- data/external/phreshphish_revision.txt (immutable revision from training)
- reports/url_heldout_manifest.json (Notebook 9)
- data/processed/train.csv, validation.csv, test.csv
- data/processed/phreshphish_train.csv, phreshphish_validation.csv
- data/processed/phreshphish_url_holdout.csv
- existing original model, robust model, calibrator and threshold config
- existing URL detector, offline feature extractor and risk fusion modules

The notebook chooses at most four previously unused official test shards.
It also excludes all earlier recorded domain groups, including Notebook 9's
holdout. Each class is capped at 5,000 separately, so the sample may have
altered prevalence. Scores are compared on the same jointly scored cohort;
inference failures are counted by class before computing accuracy. Domain
macro metrics and descriptive confidence intervals are reported. Nothing
is fitted or tuned. If no unused shards or either class remains, stop and
report the message: do not substitute training data.

Optional Cell 6: set INCLUDE_REPUTATION = True before running the notebook if
you are permitted to use your local OpenPhish snapshot for private research.
This measures exact membership across differing collection dates, not
reputation accuracy or fused detection accuracy. A disabled/failed feed does
not change URL detection. No raw indicators are saved in Phase 11 reports.

Cell 7 saves a new private aggregate reports/phase11_url_evaluation_<stamp>.json.
No previous report or model artifact is overwritten. Re-running the notebook
repeats the same cohort and does not create a fresh independent test.

## C. Optional local API benchmark

Keep your existing backend running at 127.0.0.1:8000. In the same terminal
session containing the server's DEADLINK_API_TOKEN:

    python -m src.evaluation.api_benchmark

This checks request guards and score/policy parity, then measures 25 sequential
requests after 3 warmups per case, using harmless example URLs and fixture
text. Reports median/p95 round-trip latency, not concurrent load, startup
latency or browser rendering. Both URL and text modules must be READY.
It never prints or stores the token. It does not visit any supplied URL or
contact external services. Results go to
reports/phase11_api_benchmark_<stamp>.json.

## D. Interpretation and next cohort

Notebook 18 is an additional held-back historical benchmark from the same
dataset family, not a newly collected independent external dataset. A real
contemporary cohort should be separately sourced, dated and independently
labeled (both benign and phishing classes), screened against all previous
development and evaluated domains, then tested without threshold tuning.
The local feed alone is not independent ground truth. The system does not
inspect live page contents. No URL or text verdict is proof of safety.

Share screenshots of aggregate cells 3–5 and 7, the optional feed audit,
and the benchmark summary (never token, raw phishing URL or private material).
