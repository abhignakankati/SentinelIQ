"use strict";
const scope=byId("includeSimulation");
async function load(){
  scope.disabled=byId("reload").disabled=true;
  byId("data").hidden=true;
  byId("loading").hidden=false;
  report();
  try {
    const data=await apiFetch("/api/analytics"+(scope.checked?"?include_simulation=1":""));
    for (const ul of byId("data").querySelectorAll("ul")) {
      const rows=data[ul.id], max=Math.max(0,...rows.map(r=>r.count));
      ul.innerHTML=max?rows.map(r=>`<li class="${ul.id==="risk_distribution"?esc(r.label.toLowerCase()):""}">
        ${esc(r.label)} <b>${r.count.toLocaleString()}</b>
        <progress aria-label="${esc(r.label)}" max="${max}" value="${r.count}"></progress></li>`).join("") :
        '<li class="empty">No matching records in this view.</li>';
    }
    byId("data").hidden=false;
  }catch(error){report(error,load);}
  finally{byId("loading").hidden=true;scope.disabled=byId("reload").disabled=false;}
}
scope.onchange=load;
byId("reload").onclick=load;
load();
