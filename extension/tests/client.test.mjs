import assert from "node:assert/strict";
import test from "node:test";
import {validateUrl, validToken, requestLocal, describeResult, BASE} from "../deadlink/client.mjs";
const TOKEN = "fixture_" + "a".repeat(40);

function fixture(tier="LOW_RISK", score=.32) {
  return {policy_id:"evidence_fusion_v1", automatic_blocking:false, message_verdict:null, fused_probability:null,
    highest_scored_url_tier:tier, url_policy_status:tier==="LOW_RISK"?"NO_URL_WARNING":"URL_WARNING_PRESENT",
    url_coverage:{submitted:1,scored:1,complete:true},
    url_evidence:[{url_model:{status:"SCORED",risk_level:tier,calibrated_score:score},
      reputation:{status:"NOT_LISTED",match:false,freshness:"RECENT_LOCAL_FILE"}}]};
}
test("preserve lexical URL representation", () => {
  assert.equal(validateUrl(" HTTPS://Example.com:443/P?x=1#F "), "HTTPS://Example.com:443/P?x=1#F");
});
test("reject unsupported and malformed URLs", () => {
  for (const input of ["", "chrome://extensions", "file:///tmp", "https://", "https://exa mple.com", "https://example.com:99999", "https://example.com\\a", "example.com", "https://."]) assert.throws(() => validateUrl(input));
});
test("token syntax", () => {
  assert.ok(validToken(TOKEN)); assert.equal(validToken("weak"),false);
  assert.equal(validToken("x".repeat(33)+"?"),false);
});
test("request always sends to fixed localhost, not submitted URL", async () => {
  const fake = async (url, options) => {
    assert.equal(url, BASE+"/api/v1/analyze");
    assert.equal(options.headers["X-DeadLink-Token"],TOKEN);
    assert.equal(options.redirect,"error"); assert.equal(options.credentials,"omit");
    assert.equal(options.cache,"no-store");
    assert.deepEqual(JSON.parse(options.body),{urls:["https://example.com/"]});
    return new Response(JSON.stringify(fixture()),{headers:{"Content-Type":"application/json"}});
  };
  const res=await requestLocal("/api/v1/analyze",TOKEN,{urls:["https://example.com/"]},fake);
  assert.equal(res.highest_scored_url_tier,"LOW_RISK");
});
test("reject unconfigured token and route without a request", async () => {
  let called=false; const fake=async()=>{called=true;};
  await assert.rejects(requestLocal("/api/v1/analyze","bad",{},fake));
  await assert.rejects(requestLocal("https://remote.invalid/",TOKEN,{},fake));
  assert.equal(called,false);
});
test("HTTP errors do not reflect content or token", async () => {
  const fake=async()=>new Response('private-token-content',{status:401});
  await assert.rejects(requestLocal("/api/v1/analyze",TOKEN,{},fake),/API token rejected/);
});
test("risk tier displayed without safe verdict", () => {
  assert.equal(describeResult(fixture()).title,"Low-risk URL tier");
  assert.equal(describeResult(fixture("HIGH_RISK",.9)).tone,"high");
  assert.equal(describeResult(fixture("SUSPICIOUS",.7)).tone,"suspicious");
});
test("unavailable score never becomes low risk",()=>{
  const data=fixture(); data.url_coverage={submitted:1,scored:0,complete:false};
  data.highest_scored_url_tier=null; data.url_policy_status="NO_URL_SCORE_AVAILABLE"; data.url_evidence[0].url_model={status:"INVALID_URL"};
  assert.equal(describeResult(data).title,"No usable URL score");
  assert.equal(describeResult(data).score,"—");
});
test("listed advisory does not change URL tier",()=>{
  const data=fixture(); data.url_evidence[0].reputation={status:"LISTED",match:true,freshness:"STALE_LOCAL_FILE"};
  const result=describeResult(data); assert.equal(result.tone,"low");assert.equal(result.reputation,"Listed (advisory)");assert.equal(result.freshness,"Stale local file");assert.ok(result.advisory.includes("does not override"));
});
test("reject inconsistent risk results",()=>{
  const data=fixture();data.url_policy_status="URL_WARNING_PRESENT";
  assert.throws(()=>describeResult(data),/Inconsistent/);
});
test("reject blocking and verdict fields",()=>{
  const data=fixture();data.automatic_blocking=true;assert.throws(()=>describeResult(data));
});
