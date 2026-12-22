"use strict";
const filters = byId("filters"), rows = byId("alertsBody"), simulation = byId("includeSimulation");
const all = [byId("selectAllBox"),byId("allMobile")];
let current = 1, generation = 0;
const initial = new URLSearchParams(location.search);
for (const field of filters.elements) {
  if (field.name && initial.has(field.name)) field.value = initial.get(field.name);
}
byId("bulkStatus").value = "Investigating";
function selection() {
  const ids = Array.from(rows.querySelectorAll("input:checked"), cb=>Number(cb.value));
  for (const checkbox of all) {
    checkbox.disabled = !rows.children.length;
    checkbox.checked = !!ids.length && ids.length === rows.children.length;
    checkbox.indeterminate = !!ids.length && !checkbox.checked;
  }
  byId("bulk").hidden = !ids.length;
  byId("selectedCount").textContent = ids.length + " selected";
  return ids;
}
function selectPage(checked) {
  for(const box of rows.querySelectorAll("input")) box.checked = checked;
  selection();
}
all.forEach(box => box.onchange = () => selectPage(box.checked));
byId("clear").onclick = () => selectPage(false);
rows.onchange = selection;
rows.onclick = event => {
  if (!event.target.closest("a,input,label") && !window.getSelection().toString()) {
    const row = event.target.closest("tr");
    if (event.target === row?.firstElementChild) row.querySelector("input").click();
    else row?.querySelector("a").click();
  }
};
function cellRow(a) {
  return `<tr>
    <td><input type="checkbox" value="${a.id}" aria-label="Select alert ${a.id}"></td>
    <td>${alertLink(a.id)}${a.source_type==="simulation" ? "<small>Simulation</small>" : ""}</td>
    <td>${esc(formatTime(a.created_at))}</td>
    <td>${esc(a.predicted_class)}${a.is_anomaly?"<small>Anomaly</small>":""}</td>
    <td>${pct(a.confidence)}</td><td>${riskBadge(a.risk_level)}</td>
    <td>${connection(a)}</td><td>${statusBadge(a.status)}</td>
    <td><span class="note" title="${esc(a.notes)}">${esc(a.notes || "—")}</span></td>
  </tr>`;
}
async function load(page=1) {
  const stamp = ++generation;
  report();
  const params = new URLSearchParams();
  const chips = byId("chips");
  chips.replaceChildren();
  for (const [key,value] of new FormData(filters)) {
    if (!value.trim()) continue;
    params.set(key,value.trim());
    if (key==="sort") continue;
    const button = document.createElement("button");
    button.className = "chip";
    button.textContent = key + " · " + value + " ×";
    button.setAttribute("aria-label","Remove "+key+" filter");
    button.onclick = () => {filters.elements.namedItem(key).value="";load();};
    chips.append(button);
  }
  if (simulation.checked) params.set("include_simulation","1");
  for(const type of ["Csv","Pdf"]) byId("export"+type+"Link").href = "/api/alerts/export/"+type.toLowerCase()+"?"+params;
  params.set("page",page);
  history.replaceState(null,"","?"+params);
  rows.replaceChildren();
  selection();
  byId("loading").hidden=false;
  byId("queuePanel").hidden=true;
  try {
    const data=await apiFetch("/api/alerts?"+params);
    if (stamp!==generation) return;
    const pages = Math.max(1,data.pages);
    if (page>pages) return load(pages);
    current=data.page;
    rows.innerHTML=data.items.map(cellRow).join("");
    for (const link of rows.querySelectorAll("a")) {
      link.search = location.search;
    }
    labelRows(rows.parentElement);
    selection();
    byId("empty").hidden=!!data.items.length;
    byId("queueTable").hidden=!data.items.length;
    byId("total").textContent=data.total.toLocaleString();
    byId("pageInfo").textContent=`Page ${current} of ${pages}`;
    byId("prevPageBtn").disabled=current<=1;
    byId("nextPageBtn").disabled=current>=pages;
    byId("queuePanel").hidden=false;
  } catch(error) {if (stamp===generation) report(error,()=>load(page));}
  finally {if(stamp===generation) byId("loading").hidden=true;}
}
byId("applyBulk").onclick=async event=>{
  const button=event.currentTarget;
  button.disabled=true;
  const status=byId("bulkStatus").value;
  try {
    const result=await apiFetch("/api/alerts/bulk",{method:"POST",headers:{"Content-Type":"application/json"},
      body:JSON.stringify({alert_ids:selection(),status})});
    announce("Updated alerts · "+result.updated);
    await load(current);
  } catch(error) {report(error);}
  finally {button.disabled=false;}
};
filters.onsubmit=event=>{event.preventDefault();load();};
filters.onchange=event=>{if(event.target.tagName==="SELECT")load();};
simulation.onchange=()=>load();
byId("prevPageBtn").onclick=()=>load(current-1);
byId("nextPageBtn").onclick=()=>load(current+1);
load(Math.max(1,parseInt(initial.get("page"),10)||1));
