"use strict";
const manual = byId("manualForm"), upload = byId("csvForm"), file = byId("csvFileInput");
const results = byId("results");
function switchTab(csv) {
  byId("tabCsvBtn").setAttribute("aria-pressed",String(csv));
  byId("tabManualBtn").setAttribute("aria-pressed",String(!csv));
  byId("csvPanel").hidden = !csv;
  manual.hidden = csv;
  results.hidden = true;
  report();
}
byId("tabCsvBtn").onclick = () => switchTab(true);
byId("tabManualBtn").onclick = () => switchTab(false);
for (const button of manual.querySelectorAll("[data-preset]")) {
  button.onclick = () => {
    for (const [name,value] of Object.entries(JSON.parse(button.dataset.preset))) manual.elements[name].value = value;
    results.hidden = true;
  };
}
manual.querySelector("[data-preset]").click();
const drop = byId("drop");
drop.ondragover = event => {event.preventDefault();drop.classList.add("over");};
drop.ondragleave = () => drop.classList.remove("over");
drop.ondrop = event => {
  event.preventDefault();
  drop.classList.remove("over");
  if (event.dataTransfer.files.length !== 1) return report(new Error("Drop one file at a time."));
  file.files = event.dataTransfer.files;
  file.dispatchEvent(new Event("change"));
};
file.onchange = () => {
  report();
  results.hidden = true;
  byId("filename").textContent = file.files[0]?.name || "Drop a CSV or TXT file here";
};
function batch(data) {
  return `<h2>Analysis results</h2>
    <p>${data.total_records} records · ${data.alerts_created} alerts · ${data.normal_records} unflagged
    ${data.truncated_preview ? " · Showing the first " + data.results.length : ""}</p>
    <table class="responsive"><thead><tr><th>Row</th><th>Protocol / Service / Flag</th><th>Src / dst bytes</th>
    <th>Class</th><th>Confidence</th><th>Risk</th><th>Alert</th></tr></thead><tbody>
    ${data.results.map(r=>`<tr><td>${r.record_index}</td><td>${connection(r)}</td>
    <td>${r.src_bytes} / ${r.dst_bytes}</td><td>${esc(r.predicted_class)}${r.is_anomaly ? " · Anomaly" : ""}</td>
    <td>${pct(r.confidence)}</td><td>${riskBadge(r.risk_level)}</td><td>${alertLink(r.alert_id)}</td></tr>`).join("")}
    </tbody></table>`;
}
function single(data) {
  return `<h2>${esc(data.predicted_class)} · ${pct(data.confidence)} confidence ${riskBadge(data.risk_level)}</h2>
    <p>${esc(data.description)} ${data.is_anomaly ? "Suspicious / unknown" : "No anomaly flag"}</p>
    ${data.alert_id ? "Inspect alert " + alertLink(data.alert_id) : ""}
    <div class="duo"><div><h2>SHAP explanation</h2><ul class="steps">
    ${list(data.shap_explanation.map(x=>x.plain_english)) || "<li>Explanation unavailable.</li>"}</ul></div>
    <div><h2>Recommended actions</h2><ul class="steps">${list(data.recommended_actions)}</ul></div></div>`;
}
async function analyze(event) {
  event.preventDefault();
  const csv = event.target === upload;
  const body = new FormData(event.target);
  const options = csv ? {body} : {body:JSON.stringify(Object.fromEntries(body)),headers:{"Content-Type":"application/json"}};
  report();
  results.hidden = true;
  byId("progress").hidden = false;
  byId("progress").scrollIntoView({block:"nearest"});
  for (const form of [upload,manual,document.querySelector(".tabs")]) form.inert = true;
  try {
    const data = await apiFetch("/api/analyze/" + (csv ? "csv" : "manual"),{method:"POST",...options});
    results.innerHTML = csv ? batch(data) : single(data);
    if (csv) labelRows(results);
    results.hidden = false;
    results.focus();
  } catch(error) {report(error);}
  finally {
    byId("progress").hidden = true;
    for (const form of [upload,manual,document.querySelector(".tabs")]) form.inert = false;
  }
}
upload.onsubmit = manual.onsubmit = analyze;
