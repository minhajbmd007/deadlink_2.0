# DEADLINK 2.0 — Phase 10: Local web dashboard

The dashboard is served directly by the existing FastAPI backend at
http://127.0.0.1:8000/dashboard (type the address without query parameters).
No Node.js server, public service or internet access is needed.

## Install

1. Stop the existing backend via Ctrl+C in its separate server window.
2. Extract this ZIP into the DEADLINK-2.0 project root. It replaces the Phase 9
   `src/api/main.py` with API v1.2.0 and adds frontend files and tests. Preserve
   your own custom changes if any. The Phase 9 extension origin allowlist remains
   intact; no model, threshold, training artifact or report is modified.
3. Run in the activated virtual environment:

```powershell
python -m pytest tests/test_api.py tests/test_extension_api.py tests/test_dashboard.py -v
```

Optional JavaScript tests, if Node.js is already installed:

```powershell
node --test frontend/tests/client.test.mjs
```

4. In the original PowerShell terminal preserve the existing
   DEADLINK_API_TOKEN and DEADLINK_EXTENSION_ID values. If the token is missing,
   generate one locally and use that same token for the new server. If the
   extension ID is missing, copy your actual ID from chrome://extensions/ and
   set it again. The ID is optional for the dashboard but needed for the extension.
   Enable reputation only for your permitted private academic use.

```powershell
if (-not $env:DEADLINK_API_TOKEN) { $env:DEADLINK_API_TOKEN = (python -c "import secrets; print(secrets.token_urlsafe(32))") }
$env:DEADLINK_ENABLE_REPUTATION = "1"
$server = Start-Process -FilePath (Get-Command python).Source -ArgumentList "-m","src.api.main" -WorkingDirectory (Get-Location).Path -PassThru
python -m src.api.smoke_test
Set-Clipboard -Value $env:DEADLINK_API_TOKEN
```

5. Type http://127.0.0.1:8000/dashboard into Chrome. Paste the token into the
   API connection password field, click Connect, click Load example, and then
   Analyze evidence. Copy a nonsensitive string afterward to clear the token
   from the clipboard. Do not include the token in screenshots.

The token is only retained in this dashboard tab's memory. Refreshing the
page clears it. Nothing is written to localStorage/sessionStorage or sent
outside the local backend. No URLs are visited or automatically extracted.

## Test cases

- Example combined input: two example URLs and optional synthetic meeting text.
- Text only: clear URL input and analyze a harmless subject/body.
- Partial invalid URL: enter example.com with scheme, then an invalid URL on a
  separate line. Verify incomplete evidence (or an existing warning with
  incomplete coverage).
- Click Clear to remove inputs and assessment. Click Disconnect to forget token.
- Reopen Chrome extension and verify identical URL result with unchanged token.

## Limits

Up to 20 explicit URLs, 8,192 characters per URL, 100,000 combined email text
characters and 1 MiB JSON request. No raw MIME, attachments or link extraction.
Invalid URL strings are forwarded to the model interface for explicit coverage
reporting. The highest URL tier refers only to scored URLs, not the whole
message. Text scores are experimental; threat intelligence is advisory. No
automatic blocking or combined probability. A feed miss is not evidence of
safety; local file age is not a verified feed publication timestamp.
Private feed use is subject to provider terms; no redistribution or public API.

The local dashboard uses fixed file routes, same-origin requests, restrictive
CSP, token authentication on analysis, no-store responses, no wildcard CORS and
no external assets. The API still binds to loopback only. Do not expose it to
the network or use a proxy/tunnel. These protections are for a local prototype,
not a production security guarantee.

Backend tests, JS logic tests and an actual loopback HTTP fixture test passed.
The real Chrome rendering and trained-model results still require verification
on your PC. These are functional tests, not an independent performance study.
