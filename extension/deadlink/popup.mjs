import {TOKEN_KEY, validToken, validateUrl, requestLocal, describeResult} from "./client.mjs";

const $ = id => document.getElementById(id);
let token = "";
let busy = false;
function notice(message, tone="warning") {
  $("notice").textContent = message;
  $("notice").dataset.tone = tone;
  $("notice").hidden = !message;
}
function resetResult() {
  $("result").hidden = true;
  $("empty").hidden = false;
}
function updateToken() {
  const configured = validToken(token);
  $("token-state").textContent = configured ? "Session configured" : "Not configured";
  $("token-state").classList.toggle("ready", configured);
  $("clear-token").disabled = !configured || busy;
  if (!configured) $("connection-panel").open = true;
}
function setBusy(next) {
  busy = next;
  for (const id of ["url","current-tab","analyze","save-token","token"]) $(id).disabled = next;
  $("clear-token").disabled = next || !validToken(token);
  $("analyze").textContent = next ? "Assessing…" : "Analyze URL";
  $("scan-form").setAttribute("aria-busy", String(next));
}
async function checkHealth() {
  $("health").disabled = true;
  $("health-text").textContent = "Checking…";
  $("health").dataset.health = "";
  try {
    const result = await requestLocal("/health");
    if (result?.status !== "ready" || result.url_model !== "READY") throw new Error("Not ready");
    $("health-text").textContent = "Backend ready";
    $("health").dataset.health = "ready";
  } catch {
    $("health-text").textContent = "Disconnected";
    $("health").dataset.health = "offline";
  } finally { $("health").disabled = false; }
}
function render(result) {
  const view = describeResult(result);
  $("tier").textContent = view.title;
  $("tier-note").textContent = view.note;
  $("risk-indicator").className = "signal " + view.tone;
  $("risk-indicator").textContent = view.tone === "neutral" ? "?" : view.tone === "low" ? "−" : "!";
  for (const id of ["score","coverage","reputation","freshness"]) $(id).textContent = view[id];
  $("reputation-note").textContent = view.advisory;
  $("reputation-note").hidden = !view.advisory;
  $("result").hidden = false;
  $("empty").hidden = true;
}

$("health").addEventListener("click", checkHealth);
$("url").addEventListener("input", () => { resetResult(); notice(""); });
$("current-tab").addEventListener("click", async () => {
  if (busy) return;
  resetResult(); notice("");
  $("current-tab").disabled = true;
  try {
    const [tab] = await chrome.tabs.query({active:true, currentWindow:true});
    if (busy) return;
    $("url").value = validateUrl(tab?.url);
    notice("Current tab filled in. Choose Analyze URL to send it locally.", "success");
  } catch { notice("The current tab URL is unavailable or unsupported. Paste an HTTP(S) URL instead."); }
  finally { if (!busy) $("current-tab").disabled = false; }
});
$("save-token").addEventListener("click", async () => {
  if (busy) return;
  const candidate = $("token").value.trim();
  if (!validToken(candidate)) return notice("Enter the current URL-safe backend token (32–128 characters).");
  try {
    await chrome.storage.session.set({[TOKEN_KEY]:candidate});
    token = candidate;
    $("token").value = "";
    updateToken();
    $("connection-panel").open = false;
    resetResult();
    notice("Session token saved. You can now assess a URL.", "success");
    void checkHealth();
  } catch { notice("Could not save the session token. Reload the extension."); }
});
$("clear-token").addEventListener("click", async () => {
  try {
    await chrome.storage.session.remove(TOKEN_KEY);
    token = "";
    $("token").value = "";
    updateToken(); resetResult();
    notice("Session token cleared.", "success");
  } catch { notice("Could not clear the session token. Reload the extension."); }
});
$("scan-form").addEventListener("submit", async event => {
  event.preventDefault();
  if (busy) return;
  resetResult(); notice("");
  let url;
  try {
    url = validateUrl($("url").value);
    if (!validToken(token)) {
      $("connection-panel").open = true;
      $("token").focus();
      throw new Error("Save your local API token first.");
    }
  } catch (error) { notice(error.message); return; }
  setBusy(true);
  try {
    const result = await requestLocal("/api/v1/analyze", token, {urls:[url]});
    render(result);
    $("health-text").textContent = "Backend ready";
    $("health").dataset.health = "ready";
  } catch (error) {
    notice(error.message);
    void checkHealth();
  } finally { setBusy(false); }
});

async function initialize() {
  try {
    const data = await chrome.storage.session.get(TOKEN_KEY);
    token = validToken(data[TOKEN_KEY]) ? data[TOKEN_KEY] : "";
  } catch { notice("Session storage unavailable. Reload the extension."); }
  updateToken();
  void checkHealth();
}
void initialize();
