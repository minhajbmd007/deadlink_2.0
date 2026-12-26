# DEADLINK 2.0 — Local threat intelligence research module

For personal academic research only. No automatic alert or blocking decision.
This code contains no real phishing indicators and does not fetch or visit URLs.

1. Extract the ZIP into DEADLINK-2.0, merging existing folders.
2. Review the OpenPhish terms at https://openphish.com/terms.html. The public
   feed is limited and intended for permitted research, not commercial or
   organizational security operations. Obtain written permission for other uses.
3. From https://www.openphish.com/phishing_feeds.html use the Community
   feed text download (Free). Save the TXT file locally as
   `data/external/openphish_feed.txt`. Do not open any listed URL.
   Keep the feed private; do not redistribute indicators, including in a
   public repo, or use this module in a public service with the community feed.
4. Activate your project environment and run:

```powershell
python -m pytest tests/test_reputation.py -v
python -m src.intelligence.reputation
python -m src.intelligence.reputation --url "https://example.com/"
```

5. Open notebooks/16_threat_intelligence_preparation.ipynb, Run All.
   The final cell saves an aggregate local audit (no URLs) in reports/.
   Do not publish feed data or derived materials without appropriate permission.

The 24-hour local-file age window is an implementation choice, not a provider
timestamp or assurance of freshness. Redownloading a file does not establish
that all entries are still active. Missing, invalid or stale inputs must not
be mistaken for benign input. Refresh by manually downloading again when
appropriate under the terms. No external API or network calls occur at runtime.

Only exact lexical URL matches are reported, with outer whitespace trimmed.
Case, slash, query, fragment and path variants intentionally do not match.
This favors narrow matches over unsupported domain-wide reputation assumptions,
but may miss equivalent representations. A feed hit is evidence, not proof;
a feed miss is not safe. The self-check tests lookup mechanics, not real-world
accuracy. Never use the feed as an independent ground-truth evaluator of a
model trained on overlapping or time-incompatible data.
