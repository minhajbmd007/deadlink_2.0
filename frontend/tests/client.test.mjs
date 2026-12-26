import test from "node:test";
import assert from "node:assert/strict";
import {preparePayload,describeAssessment,requestLocal,validToken} from "../deadlink_dashboard/client.mjs";
const TOKEN="fixture_"+"x".repeat(36);
const url="https://example.com/";
function result(tier="LOW_RISK",score=.2){
 return {policy_id:"evidence_fusion_v1",fused_probability:null,message_verdict:null,automatic_blocking:false,
  url_policy_status:tier==="LOW_RISK"?"NO_URL_WARNING":"URL_WARNING_PRESENT",highest_scored_url_tier:tier,
  url_coverage:{submitted:1,scored:1,unique_valid:1,invalid:0,inference_failed:0,complete:true},
  text_evidence:{status:"EXPERIMENTAL_EVIDENCE",raw_score:.3,model:"original_frozen",calibrated:false,decision_authority:false},
  url_evidence:[{input_index:0,url_model:{status:"SCORED",raw_score:score,calibrated_score:score,
   risk_level:tier,warning_threshold:.65,high_risk_threshold:.8},reputation:{status:"NOT_LISTED",match:false,freshness:"RECENT_LOCAL_FILE"}}]};
}
test("prepare explicit input, preserve lexical representations and invalid entries",()=>{
 const p=preparePayload(" HTTPS://Example.com/ \ninvalid\n\n"+url,"Subject","Body");
 assert.deepEqual(p.urls,["HTTPS://Example.com/","invalid",url]);
 assert.equal(p.subject,"Subject");assert.equal(p.body,"Body");
});
test("empty, excessive URLs and combined text rejected",()=>{
 for(const p of [["","",""],[Array(21).fill(url).join("\n"),"",""],["x".repeat(8193),"",""],["","x".repeat(60000),"x".repeat(50000)]]) assert.throws(()=>preparePayload(...p));
});
test("relative same-origin request, no navigation to submitted URL",async()=>{
 const fake=async(path,opts)=>{
  assert.equal(path,"/api/v1/analyze");assert.equal(opts.redirect,"error");assert.equal(opts.credentials,"omit");
  assert.equal(opts.headers["X-DeadLink-Token"],TOKEN);
  assert.deepEqual(JSON.parse(opts.body),{urls:[url]});
  return new Response(JSON.stringify(result()),{headers:{"Content-Type":"application/json"}});
 };
 assert.equal((await requestLocal("/api/v1/analyze",TOKEN,{urls:[url]},fake)).highest_scored_url_tier,"LOW_RISK");
});
test("reject unsupported route and bad token before fetch",async()=>{
 let called=false;const fake=async()=>{called=true;};
 await assert.rejects(requestLocal("/api/v1/analyze","",{},fake));
 await assert.rejects(requestLocal("https://example.invalid/",TOKEN,{},fake));
 assert.equal(called,false);assert.ok(validToken(TOKEN));
});
test("no safe label, separate text and feed evidence",()=>{
 const v=describeAssessment(result(),[url]);
 assert.equal(v.policyLabel,"No URL warning");assert.equal(v.textLabel,"Experimental evidence");assert.equal(v.textScore,.3);
 assert.equal(v.highest,"Low risk");assert.equal(v.checked,1);assert.equal(v.listed,0);
});
test("actual high tier and advisory feed match displayed separately",()=>{
 const r=result("HIGH_RISK",.9);r.url_evidence[0].reputation={status:"LISTED",match:true,freshness:"STALE_LOCAL_FILE"};
 const v=describeAssessment(r,[url]);assert.equal(v.highest,"High risk");assert.equal(v.listed,1);
 assert.equal(v.rows[0].rep.freshness,"Stale local file");assert.equal(v.policyTone,"high");
});
test("invalid URL partial coverage cannot become no warning",()=>{
 const r=result();r.url_policy_status="INCOMPLETE_URL_EVIDENCE";
 r.url_coverage={submitted:2,scored:1,unique_valid:1,invalid:1,inference_failed:0,complete:false};
 r.url_evidence.push({input_index:1,url_model:{status:"INVALID_URL"},reputation:{status:"NOT_CHECKED",decision_authority:false}});
 const v=describeAssessment(r,[url,"bad"]);assert.equal(v.policyLabel,"Incomplete URL evidence");assert.equal(v.coverageLabel,"1 / 2");
});
test("text-only is no URL evidence",()=>{
 const r=result();r.url_evidence=[];r.highest_scored_url_tier=null;r.url_policy_status="NO_URLS_PROVIDED";
 r.url_coverage={submitted:0,scored:0,unique_valid:0,invalid:0,inference_failed:0,complete:false};
 const v=describeAssessment(r,[]);assert.equal(v.policyLabel,"No URLs supplied");assert.equal(v.coverageLabel,"—");assert.equal(v.textScore,.3);
});
test("duplicate evidence not counted twice for reputation",()=>{
 const r=result();r.url_coverage={submitted:2,scored:2,unique_valid:1,invalid:0,inference_failed:0,complete:true};
 r.url_evidence.push({...r.url_evidence[0],input_index:1,duplicate_of:0});
 const v=describeAssessment(r,[url,url]);assert.equal(v.checked,1);assert.equal(v.rows.length,2);
});
test("invalid policy responses rejected",()=>{
 const r=result();r.message_verdict="safe";assert.throws(()=>describeAssessment(r,[url]));
 const r2=result();r2.url_policy_status="URL_WARNING_PRESENT";assert.throws(()=>describeAssessment(r2,[url]));
 const r3=result();r3.url_evidence[0].url_model.calibrated_score=.99;assert.throws(()=>describeAssessment(r3,[url]));
});
test("redacted errors",async()=>{
 const fake=async()=>new Response("private-token",{status:401});
 await assert.rejects(requestLocal("/api/v1/analyze",TOKEN,{},fake),/API token rejected/);
});
