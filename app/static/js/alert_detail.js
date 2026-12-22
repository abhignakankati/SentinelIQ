"use strict";
const content=byId("detailContent"), url="/api/alerts/"+content.dataset.id;
let shap=[];
const queueUrl="/alerts"+location.search;
byId("backToQueue").href=queueUrl;
function chart() {
  byId("plotShap").hidden=!shap.length;
  if (!shap.length) return;
  const colors=SentinelIQ.chartColors();
  drawChart("shapChart","bar",shap.map(x=>x.feature),[{
    label:"SHAP",data:shap.map(x=>+x.shap_value.toFixed(5)),borderRadius:4,
    backgroundColor:shap.map(x=>x.shap_value>=0?colors.critical:colors.accent)
  }],{indexAxis:"y"});
}
async function load() {
  report();
  byId("loading").hidden=false;
  try {
    const data=await apiFetch(url);
    const a=data.alert;
    content.hidden=false;
    byId("deleteBtn").hidden=!data.can_delete;
    byId("identity").innerHTML=`<strong>${esc(a.predicted_class)}</strong>${riskBadge(a.risk_level)}
      ${statusBadge(a.status)}${a.is_anomaly?'<span class="badge medium">Suspicious / unknown</span>':""}`;
    byId("description").textContent=data.description;
    byId("origin").innerHTML=esc(data.source_type.toUpperCase())+" · "+connection(a)+" · "+esc(formatTime(a.created_at));
    byId("score").textContent="Anomaly score "+(data.anomaly_score?.toFixed(4)??"—");
    byId("confidence").textContent=pct(a.confidence);
    byId("statusSelect").value=a.status;
    byId("notesInput").value=a.notes;
    shap=data.shap_explanation||[];
    chart();
    byId("reasons").innerHTML=list(shap.map(x=>x.plain_english))||"<li>No explanation available.</li>";
    byId("actions").innerHTML=list(data.recommended_actions);
    byId("probabilities").innerHTML=Object.entries(data.probabilities).sort((a,b)=>b[1]-a[1]).map(([name,value])=>
      `<li>${esc(name)}<b>${pct(value,2)}</b><progress max="1" value="${value}" aria-label="${esc(name)}"></progress></li>`).join("");
    byId("timelineList").innerHTML=data.history.map(h=>`<li>${h.old_status ? esc(h.old_status)+" → ":""}<strong>${esc(h.new_status)}</strong>
      <p>${esc(h.changed_by)} · ${esc(formatTime(h.created_at))}</p>${esc(h.note)}</li>`).join("")||"<li>No changes yet.</li>";
    byId("features").innerHTML=Object.entries(data.features).map(([k,v])=>`<div><dt>${esc(k)}</dt><dd>${esc(v)}</dd></div>`).join("");
  } catch(error){report(error,load);}
  finally {byId("loading").hidden=true;}
}
byId("triage").onsubmit=async event=>{
  event.preventDefault();
  const button=event.currentTarget.querySelector("button");
  button.disabled=true;
  try {
    await apiFetch(url,{method:"PATCH",headers:{"Content-Type":"application/json"},
      body:JSON.stringify({status:byId("statusSelect").value,notes:byId("notesInput").value})});
    announce("Triage saved");
    await load();
  } catch(error){report(error);}
  finally {button.disabled=false;}
};
byId("deleteBtn").onclick=()=>byId("confirm").showModal();
byId("confirm").onclose=async event=>{
  if(event.target.returnValue!=="delete") return;
  event.target.returnValue="";
  try {await apiFetch(url,{method:"DELETE"});location.assign(queueUrl);}
  catch(error){report(error);}
};
window.addEventListener("sentineliq:theme-change",chart);
load();
