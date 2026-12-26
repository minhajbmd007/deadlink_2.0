# DEADLINK 2.0 — Phase 11B.1 (PhishTank recent positives)

Extract into the existing DEADLINK-2.0 root, merging directories. This ZIP
adds files only; it does not overwrite the Phase 11A evaluation helpers,
backend, detector, models, calibration, threshold configuration or reports.

## Prerequisites

- Completed Notebook 18 and saved its aggregate phase11_url_evaluation_*.json.
- Existing Phase 11A utility src/evaluation/url_evaluation.py.
- All previous frozen artifacts and recorded experimental split files.
- Official manually downloaded PhishTank CSV at
  data/external/phishtank_online_valid.csv.
- The existing project Python virtual environment and internet access for
  the *previous* pinned PhreshPhish data projection in Cell 2.

PhishTank's documented CSV fields are described at
https://phishtank.org/developer_info.php. Only the URL, verified, online,
submission_time and verification_time fields are used. Do not open the
CSV as a spreadsheet, click URLs in it, visit, resolve or fetch indicators,
or distribute raw records. Use the provider's material only as authorized.

## Test

In the activated project .venv PowerShell terminal:

    python -m pytest tests/test_phishtank_evaluation.py -v

Expected: 8 tests pass.

## Run

Open notebooks/19_phishtank_recent_evaluation.ipynb in VS Code and select
the same .venv kernel used for Notebook 18. The **SNAPSHOT_DAY_IST** setting
in Cell 1 defaults to 2026-12-26 (the reported download day). Correct it only
if you actually downloaded the snapshot on another day; this is an
operator-supplied date, not authentication of snapshot creation time.

Run the seven code cells in order. Cell 2 must reconstruct Notebook 18's
sample SHA-256 to recover prior evaluated domain groups; no raw historical
URL output is written. If the hash differs or any prior report disagrees,
stop rather than skipping overlap screening. The prior pinned data host
may take several minutes to respond.

Cell 3 screens the snapshot's reported status and submission dates for
the previous 30 calendar days including the operator-reported IST day.
At most 5,000 recent URLs per cohort are selected with the predefined seed.
The all-recent cohort can include previously seen domains, whereas the
new-domain cohort excludes all previously recorded experimental groups,
including the reconstructed Notebook 18 sample. Both samples can overlap.
Neither is a random sample of all real-world phishing.

Cell 4 compares the fixed raw and calibrated score policies using recall
and inference coverage only. Cell 5 reports the frozen risk tiers. When
there are no legitimate records, do not calculate precision, FPR, ROC-AUC,
or binary accuracy. Scoring failures are accounted for in a conservative
all-submitted recall measure. If the new-domain cohort is empty, report it.

Optional Cell 6: enable INCLUDE_REPUTATION only if you are authorized to
use your existing local OpenPhish snapshot for private research. This
measures exact overlap, not independent performance, since source and
collection times can be correlated. It does not change URL risk tiers.

Cell 7 saves private aggregate
reports/phase11b_phishtank_positive_<stamp>.json. No raw URLs, domain
names or indicator-level predictions are saved. Preserve the frozen models and
all prior evaluation files. No threshold tuning on this cohort.

Send only aggregate screenshots from Cells 2–5 and 7, plus Cell 6 if used.
A separately labeled contemporary legitimate cohort is needed before
estimating false-positive rates.
