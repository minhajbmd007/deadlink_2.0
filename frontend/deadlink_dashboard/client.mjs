export const MAX_URLS = 20, MAX_URL = 8192, MAX_TEXT = 100000, MAX_BODY = 1048576;
export const validToken = token => typeof token === "string" && /^[A-Za-z0-9_-]{32,128}$/.test(token);
export const characterCount = value => Array.from(value).length;
export const splitUrls = value => value.split(/\r?\n/).map(s => s.trim()).filter(Boolean);

export function preparePayload(urlInput, subject, body) {
  if (![urlInput,subject,body].every(x=>typeof x==="string")) throw new Error("Provide text inputs.");
  const urls = splitUrls(urlInput);
  if (urls.length > MAX_URLS) throw new Error("Submit at most 20 URLs.");
  if (urls.some(url => characterCount(url) > MAX_URL)) throw new Error("Each URL must be at most 8,192 characters.");
  if (characterCount(subject) + characterCount(body) > MAX_TEXT) throw new Error("Combined message text must be at most 100,000 characters.");
  if (!urls.length && !subject.trim() && !body.trim()) throw new Error("Enter at least one URL or some message text.");
  const payload = {urls,subject,body};
  if (new TextEncoder().encode(JSON.stringify(payload)).length > MAX_BODY) throw new Error("Request exceeds the local API's one-mebibyte limit.");
  return payload;
}

export async function requestLocal(path, token, payload, fetcher=globalThis.fetch) {
  if (!["/health","/api/v1/analyze"].includes(path)) throw new Error("Unsupported local API route.");
  if (path !== "/health" && !validToken(token)) throw new Error("Connect with the current backend token first.");
  const options={method:path==="/health"?"GET":"POST",credentials:"omit",redirect:"error",cache:"no-store",
    referrerPolicy:"no-referrer",signal:AbortSignal.timeout(30000)};
  if(path!=="/health"){
    options.headers={"Content-Type":"application/json","X-DeadLink-Token":token};
    options.body=JSON.stringify(payload);
  }
  let response;
  try { response=await fetcher(path,options); } catch { throw new Error("Cannot reach the local API. Check that the backend is running."); }
  if(response.status===401) throw new Error("API token rejected. Reconnect with the current server token.");
  if(response.status===403) throw new Error("Local origin denied. Open the dashboard from the local API.");
  if(response.status===413) throw new Error("The request is too large.");
  if(response.status===422 || response.status===400) throw new Error("The API rejected this request. Check the fields and limits.");
  if(!response.ok) throw new Error("The local API could not complete the request.");
  if(!(response.headers.get("content-type")||"").includes("application/json")) throw new Error("Unexpected API response.");
  try{return await response.json();}catch{throw new Error("Unexpected API response.");}
}
const tiers = {
 LOW_RISK:["Low risk","low"], SUSPICIOUS:["Suspicious","warning"],HIGH_RISK:["High risk","high"]
};
const policies = {
 URL_WARNING_PRESENT:["URL warning present","warning"], NO_URL_WARNING:["No URL warning","low"],
 NO_URLS_PROVIDED:["No URLs supplied","neutral"], NO_URL_SCORE_AVAILABLE:["No URL score available","neutral"],
 INCOMPLETE_URL_EVIDENCE:["Incomplete URL evidence","warning"]
};
const fresh = {
 RECENT_LOCAL_FILE:"Recent local file", STALE_LOCAL_FILE:"Stale local file",CLOCK_UNCERTAIN:"Clock uncertain"
};
const probability=v=>typeof v==="number"&&Number.isFinite(v)&&v>=0&&v<=1;
const integer=v=>Number.isInteger(v)&&v>=0;
function reputationView(rep) {
  if(rep?.status==="LISTED"&&rep.match===true) return {label:"Listed · advisory", tone:"warning", checked:true, listed:true, freshness:fresh[rep.freshness]||"Unknown file age"};
  if(rep?.status==="NOT_LISTED"&&rep.match===false) return {label:"Not listed",tone:"neutral",checked:true,listed:false,freshness:fresh[rep.freshness]||"Unknown file age"};
  return {label:rep?.status==="NOT_CHECKED"?"Not checked":"Unavailable",tone:"neutral",checked:false,listed:false,freshness:"Not available"};
}

export function describeAssessment(result, urls) {
  if(result?.policy_id!=="evidence_fusion_v1"||result.message_verdict!==null||
     result.fused_probability!==null||result.automatic_blocking!==false||
     !Array.isArray(result.url_evidence)||!Array.isArray(urls))throw new Error("Unexpected assessment format.");
  const c=result.url_coverage;
  if(!c||!["submitted","unique_valid","scored","invalid","inference_failed"].every(key=>integer(c[key]))||
     c.submitted!==urls.length||result.url_evidence.length!==urls.length||
     c.scored+c.invalid+c.inference_failed!==c.submitted||
     c.unique_valid>c.submitted-c.invalid||
     c.complete!==(c.submitted>0&&c.scored===c.submitted))throw new Error("Inconsistent URL coverage.");
  const indexes=new Set();
  const rows=result.url_evidence.map(entry=>{
    const index=entry?.input_index;
    if(!integer(index)||index>=urls.length||indexes.has(index))throw new Error("Invalid URL evidence index.");
    indexes.add(index);
    const m=entry.url_model;
    const rep=reputationView(entry.reputation);
    const base={index,url:urls[index],rep,duplicate:integer(entry.duplicate_of)?entry.duplicate_of:null};
    if(m?.status==="SCORED"){
      if(!tiers[m.risk_level]||!probability(m.calibrated_score)||!probability(m.raw_score)||
         !probability(m.warning_threshold)|| !(m.high_risk_threshold===null||probability(m.high_risk_threshold)&&m.high_risk_threshold>m.warning_threshold))
        throw new Error("Invalid URL model evidence.");
      const expected=m.high_risk_threshold!==null&&m.calibrated_score>=m.high_risk_threshold?"HIGH_RISK":m.calibrated_score>=m.warning_threshold?"SUSPICIOUS":"LOW_RISK";
      if(m.risk_level!==expected)throw new Error("Inconsistent URL tier.");
      return {...base, status:"SCORED", label:tiers[m.risk_level][0],tone:tiers[m.risk_level][1],tier:m.risk_level,score:m.calibrated_score,warning:m.warning_threshold,high:m.high_risk_threshold};
    }
    if(!["INVALID_URL","UNAVAILABLE"].includes(m?.status))throw new Error("Unexpected URL evidence status.");
    return {...base,status:m.status,label:m.status==="INVALID_URL"?"Invalid URL":"Unavailable",tone:"neutral",tier:null,score:null};
  }).sort((a,b)=>a.index-b.index);
  if(rows.filter(r=>r.status==="SCORED").length!==c.scored||rows.filter(r=>r.status==="INVALID_URL").length!==c.invalid)throw new Error("Inconsistent score count.");
  const highest=rows.some(r=>r.tier==="HIGH_RISK")?"HIGH_RISK":rows.some(r=>r.tier==="SUSPICIOUS")?"SUSPICIOUS":rows.some(r=>r.tier==="LOW_RISK")?"LOW_RISK":null;
  const expectedPolicy=highest&&highest!=="LOW_RISK"?"URL_WARNING_PRESENT":!c.submitted?"NO_URLS_PROVIDED":!c.scored?"NO_URL_SCORE_AVAILABLE":!c.complete?"INCOMPLETE_URL_EVIDENCE":"NO_URL_WARNING";
  if(result.highest_scored_url_tier!==highest||result.url_policy_status!==expectedPolicy)throw new Error("Inconsistent URL policy.");
  const t=result.text_evidence;
  if(!t||t.decision_authority!==false)throw new Error("Unexpected text evidence.");
  const textLabels={EXPERIMENTAL_EVIDENCE:"Experimental evidence",NO_USABLE_TEXT:"No usable text",NOT_PROVIDED:"Not provided",UNAVAILABLE:"Unavailable"};
  if(!textLabels[t.status]||
     (t.status==="EXPERIMENTAL_EVIDENCE"?(!probability(t.raw_score)||t.calibrated!==false):t.raw_score!==null))
    throw new Error("Unexpected text evidence status.");
  const unique=rows.filter(row=>row.duplicate===null);
  const checked=unique.filter(r=>r.rep.checked).length;
  const listed=unique.filter(r=>r.rep.listed).length;
  const policy=policies[expectedPolicy];
  return {
    rows,policyLabel:policy[0],policyTone:highest==="HIGH_RISK"?"high":policy[1],highest:highest?tiers[highest][0]:"No scored URL",
    coverage:c,coverageLabel:c.submitted?c.scored+" / "+c.submitted:"—",
    textLabel:textLabels[t.status],textScore:t.status==="EXPERIMENTAL_EVIDENCE"?t.raw_score:null,
    textModel:t.status==="EXPERIMENTAL_EVIDENCE"?"Original frozen model":"—",
    checked,listed,uniqueValid:c.unique_valid,
    scope:"The highest tier refers only to successfully scored supplied URLs. The text model and feed are advisory; no message-level verdict or fused probability is produced."
  };
}
