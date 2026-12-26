# DEADLINK 2.0 — Phase 11B: external PhishTrap evaluation

## Install
Extract the ZIP into `D:\Projects\DeadLink\DEADLINK-2.0` (the existing project root).
This package adds one new notebook, evaluation module, and tests; it does not replace your trained models or previous notebooks.
Keep the existing Notebook 18 historical evaluation, Notebook 20 strict reconstruction report, local OpenPhish snapshot, original pipeline, URL model/calibrator/thresholds, prior local split files and manifests unchanged.

In the project's activated PowerShell virtual environment:
```powershell
python -m pytest tests/test_phishtrap_evaluation.py -v
```
Expected: 8 passed. Then open `notebooks/21_phishtrap_external_evaluation.ipynb` using the same virtual environment and run cells 1–6 in order. The backend need not run. No API token is required for the notebook. Read dataset terms before use.

## Protocol
- Repository: saidutta69/PhishTrap
- Fixed user-verified revision: f85dfc27a01410562595101b898b09dcc92dbb51
- File: data/phishtrap_full.parquet (do not concatenate train/test/val copies).
- Network access to Hugging Face is needed to retrieve pinned Parquet data and reconstruct the earlier historical cohort. Do not open any indicator URLs. No network queries to indicator hosts, reputation override, or text model.
- Positive proxies: phishing_database and phishstats. Negative proxy: tranco. Explicit OpenPhish source identities are excluded, including linked duplicates. Prior recorded experimental domain groups and local snapshot groups are excluded. Unknown or inconsistent source/label combinations, invalid/conflicting rows, invalid dates, duplicates and overlap are counted.
- Both classes: reported first_seen and collected_at within 2026 through Dec 26 UTC; last_seen Nov 27–Dec 26, 2026 UTC. Up to 5,000 per class, seed 42; classes need not be balanced if a class is smaller. If either class is unavailable after screening, stop and review the aggregate error without changing the dates or labels based on results.
- Source and URL-shape subgroup analysis exposes potential confounders. These are provider proxy labels, not independently adjudicated class labels. Tranco controls may represent popular roots rather than representative legitimate traffic. Exact or canonical identity and approximate domain screening cannot guarantee complete source independence or prevent all unrecorded overlap.
- No threshold fitting, tuning, model changes, site visits, blocking, or message verdict. Scores below a threshold do not establish safety.

## Results
Cell 2 verifies previous cohort and feed hashes. Cell 3 reports screening counts and sample digest. Cell 4 produces jointly scored source-proxy metrics with coverage. Cell 5 shows subgroup comparisons and graphs. Cell 6 verifies artifact hashes and saves `reports/phase11b_phishtrap_external_<UTC timestamp>.json`.
Only aggregates are printed and saved; do not redistribute source indicators.

Dataset: https://huggingface.co/datasets/saidutta69/PhishTrap
Collection project: https://github.com/instax-dutta/PhishTrap

Validation of package: eight synthetic screening tests and complete notebook fixture execution with mock datasets/models. The actual external data and local model artifacts have not been executed here.
