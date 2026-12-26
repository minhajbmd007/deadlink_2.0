# DEADLINK 2.0 — Local research API

Extract into the DEADLINK-2.0 project root. This is a local-only research
backend, not a deployed or internet-facing product. Keep the existing model
artifacts, frozen configuration and reports intact.

## Install and test

In the VS Code PowerShell terminal with the existing training virtual
environment active:

```powershell
python -m pip install -r requirements-api.txt
python -m pytest tests/test_api.py -v
```

The requirements intentionally do not upgrade scikit-learn or other model
packages. Do not change the trained-model environment just to run the API.

## Start a local server

Run the following in one PowerShell terminal. Generate a random token locally;
do not print it, paste it into chat, commit it, or include it in screenshots.

```powershell
$env:DEADLINK_API_TOKEN = (python -c "import secrets; print(secrets.token_urlsafe(32))")
# Optional: only for permitted private academic research with the local feed.
$env:DEADLINK_ENABLE_REPUTATION = "1"
$server = Start-Process -FilePath (Get-Command python).Source -ArgumentList "-m","src.api.main" -WorkingDirectory (Get-Location).Path -PassThru
python -m src.api.smoke_test
```

If the new server window closes, diagnose by running
`python -m src.api.main` in the same terminal (after setting the variables).
Stop the server with Ctrl+C in its own window. Clear the token after use:
`Remove-Item Env:DEADLINK_API_TOKEN`.

By default reputation is disabled; omit the variable or set it to "0" to
disable it. The optional feed is private research only, subject to provider
terms. Do not expose it in a public API or redistribute data. Feed is loaded
once on server startup and the local file age is recomputed at lookup.
Restart after authorized manual refresh. No target URL is visited.

## Endpoints

| Method | Endpoint | Purpose |
| --- | --- | --- |
| GET | /health | Local startup and module availability |
| GET | /openapi.json | Local machine-readable API schema |
| POST | /api/v1/analyze | Analyze explicit URLs, optional subject/body |

Example (same PowerShell that generated the token):

```powershell
$headers = @{"X-DeadLink-Token" = $env:DEADLINK_API_TOKEN}
$body = @{ urls = @("https://example.com/"); subject = "Meeting"; body = "Project review on Monday." } | ConvertTo-Json
Invoke-RestMethod -Method Post -Uri "http://127.0.0.1:8000/api/v1/analyze" -Headers $headers -ContentType "application/json" -Body $body | ConvertTo-Json -Depth 10
```

The API does not extract URLs from text. Submit explicit URLs as a JSON array.
Maximum 20 URLs, 8192 characters per URL, 100,000 combined subject/body
characters, 1 MiB request bytes. Missing optional evidence is explicit.
The frozen URL tiers are preserved; text and feed remain advisory.
No fused phishing probability, message verdict or automatic blocking.

## Local protections / limitations

Loopback peer/Host restrictions, fixed allowed local browser origins, no
wildcard CORS, random API token, no access log in the provided launcher,
redacted validation/inference errors, bounded JSON body, and no-store
responses. Only `application/json` is accepted for analysis. Query strings
are rejected. API docs UI is deliberately disabled to avoid loading external
Swagger UI scripts; the OpenAPI schema remains local. Future extension and
dashboard integration require an explicit origin/access design, not relaxing
these guards. Do not bind to 0.0.0.0, use a proxy/tunnel, enable public access,
or share tokens. These controls do not make a local demo production-secure.

Unit tests use injected fixture engines and test HTTP contracts/guards,
not accuracy. The smoke test verifies your real trained engine integration
on your own machine. Preserve all previous research evidence.
