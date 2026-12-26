# DEADLINK 2.0 — Phase 11B fallback: OpenPhish ML agreement diagnostic

The PhishTank CSV was empty. This package evaluates the existing
data/external/openphish_feed.txt using the frozen URL ML model alone.

Private academic research only, subject to the operator's authorization.
Do not open, visit, resolve, print or redistribute any indicator URL.
The existing OpenPhish parser reads and validates the local snapshot.
The model is not given a reputation flag, and no reputation result is
used to promote risk tiers. No message-level verdict or blocking is added.

## Install

Extract into DEADLINK-2.0. This package adds three files and leaves the
existing code, models, calibrator, thresholds and reports unchanged.

Prerequisites: Phase 11A and the previously extracted Phase 11B PhishTank
module code (the empty PhishTank CSV is NOT required), existing
ReputationSnapshot module, local authorized OpenPhish feed, frozen
models, and Notebook 18 aggregate report.

Run:

    python -m pytest tests/test_openphish_diagnostic.py -v

Expected: 7 passed.

## Run Notebook 20

Open notebooks/20_openphish_ml_diagnostic.ipynb with the project .venv
kernel. There are five code cells. It runs offline by default.

Cell 1 verifies earlier artifacts and disables the text and reputation
prediction modules. Cell 2 parses the local feed, records its hash and
local timestamp freshness, and screens overlaps with the recorded local
experimental splits (including Notebook 9). At most 5,000 valid unique
indicators are used per cohort. For the previously observed 300 indicators
the main cohort uses all valid ones.

Optional: set RECONSTRUCT_NOTEBOOK18 = True in Cell 2 for stricter prior
domain screening. This accesses the pinned PhreshPhish dataset host only,
reconstructs Notebook 18's previous sample and verifies its digest. If
disabled, the secondary cohort excludes local recorded splits, but NOT
the additional domains from Notebook 18. Neither cohort is necessarily an
independent test; overlap and source dependence remain possible.

Cell 3 measures ML agreement on feed-selected records and explicit
inference failures. Cell 4 displays the frozen risk tiers. Cell 5 saves a
private aggregate report to reports/phase11b_openphish_ml_diagnostic_*.json.

## Interpretation

- Listed indicators are provider assertions; no independent adjudication.
- No legitimate controls: accuracy, precision, FPR and ROC-AUC unavailable.
- Below-threshold counts show disagreement, not proven false negatives.
- A recently modified local file is not proof of provider publication time
  or current website activity.
- No thresholds tuned; this does not replace the planned independent
  contemporary evaluation. Preserve the PhishTank notebook for a later
  non-empty authorized snapshot.
- Share only aggregate screenshots of Cells 2–5, no raw indicators.
