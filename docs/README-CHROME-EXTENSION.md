# DEADLINK 2.0 — Phase 9: Chrome extension (private research)

This package adds an unpacked Manifest V3 extension and updates
`src/api/main.py` from version 1.0.0 to 1.1.0. The replacement allows exactly
one explicitly configured Chrome extension origin. It does not alter the URL
thresholds, trained artifacts, fusion rules or evaluation reports. Install only
over the Phase 8 API supplied earlier; preserve any of your own custom changes.

## 1. Stop the earlier server and extract

Press Ctrl+C in the separate window running your previous API, then extract
this ZIP into the DEADLINK-2.0 project root. Accept replacement of
`src/api/main.py`. Do not replace model files.

From the activated project venv:

```powershell
python -m pytest tests/test_api.py tests/test_extension_api.py -v
```

Optional JavaScript tests if Node.js is already installed:

```powershell
node --test extension/tests/client.test.mjs
```

## 2. Load the unpacked extension

1. Open Chrome and type `chrome://extensions/` directly into the address bar.
2. Enable Developer mode.
3. Click Load unpacked and select **DEADLINK-2.0/extension/deadlink** (the folder
   containing manifest.json).
4. Copy the 32-character extension ID displayed on the extension card.
5. Pin DEADLINK 2.0 from Chrome's extensions menu.

Do not upload the extension to the Chrome Web Store yet.

## 3. Authorize precisely this extension and restart API

In your original VS Code PowerShell terminal:

```powershell
$env:DEADLINK_EXTENSION_ID = "PASTE_YOUR_32_CHARACTER_EXTENSION_ID_HERE"
if (-not $env:DEADLINK_API_TOKEN) { $env:DEADLINK_API_TOKEN = (python -c "import secrets; print(secrets.token_urlsafe(32))") }
# Optional: use the private feed only for permitted academic research.
$env:DEADLINK_ENABLE_REPUTATION = "1"
$server = Start-Process -FilePath (Get-Command python).Source -ArgumentList "-m","src.api.main" -WorkingDirectory (Get-Location).Path -PassThru
python -m src.api.smoke_test
```

Do not use a wildcard extension ID, public server, tunnel or proxy. The token
still protects the analysis endpoint. The API also rejects other web/extension
origins, nonloopback peers, disallowed Host headers and oversized payloads.
If you use a different unpacked path/profile and Chrome assigns a new ID,
update this environment variable and restart the backend. If a Chrome local
network access prompt appears, allow access only for your own verified local
extension. Never disable browser protection.

## 4. Configure the popup and test

Copy the token locally without printing it:

```powershell
Set-Clipboard -Value $env:DEADLINK_API_TOKEN
```

Click the DEADLINK toolbar icon; open API connection, paste into the password
field, and select **Save for session**. Copy a nonsensitive string afterward to
clear the token from the clipboard. Never send the token in a screenshot or
share it with anyone. The token is kept only in extension session storage,
cleared on browser restart, extension reload/update/disable, or pressing Clear.

Enter `https://example.com/` and click **Analyze URL**. The popup should display
the actual model tier, calibrated URL score, coverage and snapshot status.
To test current-tab mode, open a harmless site like example.com, then click
the pinned extension, click **Use current tab**, and **Analyze URL**. The full
address, including query and fragment if present, is sent only to the local
API after pressing Analyze. The extension does not navigate to a pasted URL,
scan pages in the background or inspect page content.

If backend status is disconnected or authorization is denied, check that the
old server was stopped, the new server has the correct extension ID, and the
token matches that process. Do not relax the origin guard.

## Scope and limitations

Uses activeTab and storage permissions plus loopback host access. The fetch
destination is fixed to 127.0.0.1:8000 and redirects are not followed. No
content scripts, all-sites permission, background tracking, browsing-history
storage, remote analytics, automatic blocking, external assets or email
extraction. Chrome host permissions are host-scoped; the extension's CSP and
fixed URL further restrict actual network destination.

A risk tier applies only to URL model evidence. A feed listing is separately
advisory; NOT_LISTED or LOW_RISK does not establish safety. The initial popup
does not provide a message or combined phishing verdict. The text detector is
reserved for the later dashboard. Feed freshness is based on local file age
and is not a verified publication timestamp. Use the private community feed
under provider terms only; do not redistribute its content or deploy to users.

The Python API and JavaScript logic have automated fixture tests. The actual
Chrome installation and live user model connection need testing on your PC.
