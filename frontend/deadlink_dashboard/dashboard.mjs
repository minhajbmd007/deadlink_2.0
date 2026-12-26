import {validToken, characterCount, splitUrls, preparePayload, requestLocal, describeAssessment, MAX_TEXT} from "./client.mjs";
const $=id=>document.getElementById(id);
let token="", busy=false;
function notice(message,tone="warning"){
  $("notice").textContent=message;$("notice").dataset.tone=tone;$("notice").hidden=!message;
}
function reset(){
  $("results-content").hidden=true;$("empty-state").hidden=false;$("assessment-state").textContent="Awaiting input";
  $("assessment-state").className="chip";$("result-caption").textContent="Results appear after an analysis request.";
  $("url-rows").replaceChildren();$("text-detail").replaceChildren();
}
function count(){
  const n=splitUrls($("urls").value).length;
  $("url-count").textContent=n+" URL"+(n===1?"":"s");
  $("text-count").textContent=(characterCount($("subject").value)+characterCount($("body").value)).toLocaleString()+" / "+MAX_TEXT.toLocaleString();
}
function updateToken(){
  const connected=validToken(token);
  $("token-status").textContent=connected?"Token configured":"Not configured";
  $("token-status").classList.toggle("ready",connected);
  $("clear-token").disabled=busy||!connected;
}
function setBusy(value){
  busy=value;
  for(const id of ["urls","subject","body","token","save-token","analyze","use-example","clear-inputs"])$(id).disabled=value;
  $("clear-token").disabled=value||!validToken(token);
  $("analyze").textContent=value?"Analyzing…":"Analyze evidence";
  $("assessment-form").setAttribute("aria-busy",String(value));
}
async function checkHealth(){
  $("health").disabled=true;$("health-text").textContent="Checking backend…";$("health").dataset.health="";
  try{
    const result=await requestLocal("/health");
    if(result.status!=="ready"||result.url_model!=="READY")throw new Error();
    $("health-text").textContent="Backend ready";$("health").dataset.health="ready";
  }catch{$("health-text").textContent="Backend disconnected";$("health").dataset.health="offline";}
  finally{$("health").disabled=false;}
}
function el(tag,content="",className=""){const item=document.createElement(tag);item.textContent=content;if(className)item.className=className;return item;}
function render(view){
  $("url-policy").textContent=view.policyLabel;$("url-policy").className="tone-"+view.policyTone;
  $("url-tier").textContent="Highest scored tier: "+view.highest;
  $("coverage").textContent=view.coverageLabel;
  $("coverage-note").textContent=view.coverage.submitted
    ? view.coverage.unique_valid+" unique valid · "+view.coverage.invalid+" invalid · "+view.coverage.inference_failed+" failed"
    : "No URL assessment";
  $("text-score").textContent=view.textScore===null?"—":view.textScore.toFixed(4);
  $("text-status").textContent=view.textLabel+(view.textScore!==null?" · raw score":"");
  $("reputation-count").textContent=view.checked?String(view.listed):"—";
  $("reputation-count").className=view.listed?"tone-warning":"";
  $("reputation-summary").textContent=view.checked?view.checked+" unique URLs checked · advisory only": "No reputation evidence";
  $("url-rows").replaceChildren();
  for(const row of view.rows){
    const tr=el("tr");
    const url=el("td");url.append(el("span","URL "+(row.index+1)+(row.duplicate!==null?" · duplicate of "+(row.duplicate+1):""),"index"),el("span",row.url,"url-display"));
    const tier=el("td");tier.append(el("span",row.label,"result-label tone-"+row.tone));
    const score=el("td");
    if(row.score===null){score.append(el("span","—","score-number"));}
    else{
      score.append(el("span",row.score.toFixed(4),"score-number"));
      const meter=document.createElement("meter");
      meter.min=0;meter.max=1;meter.optimum=0;meter.low=row.warning;meter.high=row.high===null?1:row.high;meter.value=row.score;
      meter.setAttribute("aria-label","Calibrated URL score "+row.score.toFixed(4));
      score.append(meter);
      score.append(el("span","Warn ≥ "+row.warning.toFixed(4)+(row.high===null?" · high disabled":" · high ≥ "+row.high.toFixed(4)),"cell-note"));
    }
    const rep=el("td");rep.append(el("span",row.rep.label,"result-label tone-"+row.rep.tone),el("span",row.rep.freshness,"cell-note"));
    tr.append(url,tier,score,rep);$("url-rows").append(tr);
  }
  $("no-urls").hidden=view.rows.length!==0;
  $("text-detail").replaceChildren();
  for(const [label,value] of [
    ["Status",view.textLabel],["Raw score",view.textScore===null?"Unavailable":view.textScore.toFixed(4)],
    ["Reference",view.textModel],["Decision authority","Disabled"]
  ]){
    const box=el("div","","detail-item");box.append(el("span",label),el("strong",value));$("text-detail").append(box);
  }
  $("scope-note").textContent=view.scope;
  $("result-caption").textContent="Latest local assessment · results reflect only submitted evidence.";
  $("assessment-state").textContent="Assessment returned";$("assessment-state").className="chip ready";
  $("empty-state").hidden=true;$("results-content").hidden=false;
}
$("health").addEventListener("click",checkHealth);
$("save-token").addEventListener("click",()=>{
  if(busy)return;
  const candidate=$("token").value.trim();
  if(!validToken(candidate))return notice("Enter the current URL-safe backend token (32–128 characters).");
  token=candidate;$("token").value="";updateToken();reset();
  notice("Token configured in this page. Authorization is verified when you analyze.", "success");void checkHealth();
});
$("clear-token").addEventListener("click",()=>{
  token="";$("token").value="";updateToken();reset();notice("Token cleared from this page.","success");
});
for(const id of ["urls","subject","body"])$(id).addEventListener("input",()=>{count();reset();notice("");});
$("use-example").addEventListener("click",()=>{
  $("urls").value="https://example.com/\nhttps://example.org/";
  $("subject").value="Meeting reminder";$("body").value="The project review is on Monday.";
  count();reset();notice("Harmless example prepared. Select Analyze evidence to submit it locally.","success");
});
$("clear-inputs").addEventListener("click",()=>{
  for(const id of ["urls","subject","body"])$(id).value="";
  count();reset();notice("");
});
$("assessment-form").addEventListener("submit",async event=>{
  event.preventDefault();if(busy)return;
  reset();notice("");
  let payload;
  try{
    if(!validToken(token)){ $("token").focus();throw new Error("Connect using your local API token first."); }
    payload=preparePayload($("urls").value,$("subject").value,$("body").value);
  }catch(error){notice(error.message);return;}
  setBusy(true);
  try{
    const result=await requestLocal("/api/v1/analyze",token,payload);
    render(describeAssessment(result,payload.urls));
    notice("");$("health-text").textContent="Backend ready";$("health").dataset.health="ready";
  }catch(error){notice(error.message);void checkHealth();}
  finally{setBusy(false);}
});
count();updateToken();void checkHealth();
