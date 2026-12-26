// No visited URL is fetched. The destination is fixed and local.
export const BASE = "http://127.0.0.1:8000";
export const TOKEN_KEY = "deadlinkSessionToken";
export function validToken(token) {
  return typeof token === "string" && /^[A-Za-z0-9_-]{32,128}$/.test(token);
}
export function validateUrl(input) {
  if (typeof input !== "string") throw new Error("Enter an HTTP or HTTPS URL.");
  const raw = input.trim();
  if (!raw || raw.length > 8192 || /[\s\x00-\x1f\x7f\\]/u.test(raw)) {
    throw new Error("Enter a complete URL without whitespace or unsupported characters.");
  }
  if (!/^https?:\/\//iu.test(raw)) throw new Error("Only absolute HTTP(S) URLs are supported.");
  let parsed;
  try { parsed = new URL(raw); } catch { throw new Error("That URL is not valid."); }
  if (!["http:", "https:"].includes(parsed.protocol) || !parsed.hostname.replace(/\.+$/, "")) {
    throw new Error("Only absolute HTTP(S) URLs are supported.");
  }
  return raw; // Preserve exact lexical input, not URL.href.
}

export async function requestLocal(path, token, payload, fetcher = globalThis.fetch) {
  if (!["/health", "/api/v1/analyze"].includes(path)) throw new Error("Unsupported API route.");
  if (path === "/api/v1/analyze" && !validToken(token)) throw new Error("Save your local API token first.");
  const options = {
    method: path === "/health" ? "GET" : "POST",
    redirect: "error", credentials: "omit", cache: "no-store",
    referrerPolicy: "no-referrer", signal: AbortSignal.timeout(20000),
  };
  if (path === "/api/v1/analyze") {
    options.headers = {"Content-Type": "application/json", "X-DeadLink-Token": token};
    options.body = JSON.stringify(payload);
  }
  let response;
  try { response = await fetcher(BASE + path, options); }
  catch { throw new Error("Cannot reach the local API. Check that the server is running and the extension ID is authorized."); }
  if (response.status === 401) throw new Error("API token rejected. Save the current server token again.");
  if (response.status === 403) throw new Error("Connection denied. Verify the extension ID and restart the local API.");
  if (response.status === 422 || response.status === 400) throw new Error("The API rejected this request. Check the URL.");
  if (!response.ok) throw new Error("The local API could not complete the request.");
  if (!(response.headers.get("content-type") || "").includes("application/json")) {
    throw new Error("Unexpected API response.");
  }
  try { return await response.json(); } catch { throw new Error("Unexpected API response."); }
}

export function describeResult(result) {
  if (result?.policy_id !== "evidence_fusion_v1" || result?.automatic_blocking !== false
      || result?.message_verdict !== null || result?.fused_probability !== null
      || result?.url_coverage?.submitted !== 1 || !Array.isArray(result.url_evidence)
      || result.url_evidence.length !== 1) throw new Error("Unexpected assessment format.");
  const entry = result.url_evidence[0];
  const model = entry?.url_model;
  const rep = entry?.reputation;
  const label = {
    LOW_RISK: ["Low-risk URL tier", "low", "No warning at the frozen URL threshold."],
    SUSPICIOUS: ["Suspicious URL", "suspicious", "URL model warning threshold reached."],
    HIGH_RISK: ["High-risk URL", "high", "URL model high-risk threshold reached."],
  };
  let tier = ["No usable URL score", "neutral", "The URL could not be assessed."], score = "—";
  if (result.url_coverage.complete === true && result.url_coverage.scored === 1
      && model?.status === "SCORED") {
    const choice = label[model.risk_level];
    const consistent = model.risk_level === "LOW_RISK"
      ? result.url_policy_status === "NO_URL_WARNING"
      : result.url_policy_status === "URL_WARNING_PRESENT";
    if (!choice || !consistent || result.highest_scored_url_tier !== model.risk_level
        || !Number.isFinite(model.calibrated_score) || model.calibrated_score < 0 || model.calibrated_score > 1) {
      throw new Error("Inconsistent URL assessment.");
    }
    tier = choice;
    score = model.calibrated_score.toFixed(4);
  }
  const reputation = rep?.status === "LISTED" && rep.match === true ? "Listed (advisory)"
    : rep?.status === "NOT_LISTED" && rep.match === false ? "Not listed"
    : rep?.status === "NOT_CHECKED" ? "Not checked" : "Unavailable";
  const freshness = {
    RECENT_LOCAL_FILE: "Recent local file", STALE_LOCAL_FILE: "Stale local file",
    CLOCK_UNCERTAIN: "Clock uncertain",
  }[rep?.freshness] || "Not available";
  const advisory = reputation === "Listed (advisory)"
    ? "Listed in the local snapshot. Review this evidence separately; it does not override the URL tier."
    : ["STALE_LOCAL_FILE", "CLOCK_UNCERTAIN"].includes(rep?.freshness)
      ? "Snapshot age is stale or uncertain. Refresh the local feed before relying on it." : "";
  return {title:tier[0], tone:tier[1], note:tier[2], score,
    coverage: result.url_coverage.complete === true && result.url_coverage.scored === 1 ? "1 of 1 scored" : "Incomplete",
    reputation, freshness, advisory};
}
