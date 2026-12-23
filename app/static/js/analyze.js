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
function labeledReport(data) {
  const ip = data.mode === "ip_reports";
  const count = n => n.toLocaleString("en-US");
  const columns = ip ? ["Last report", "IP address", "Country", "Abuse score", "Risk", "Label"]
    : ["Time", "Source IP / port", "Destination IP / port", "Protocol", "Sent / received bytes", "Attack type"];
  const panels = Object.entries(data.groups).map(([name, group]) => {
    const entries = Object.entries(group).sort((a,b) => b[1] - a[1]);
    return `<div class="stack"><h3>${esc(name)} · Top ${entries.length}</h3>
      <ul class="bars">${entries.map(([value, n]) => `<li>${esc(value)} <b>${count(n)}</b>
        <progress aria-label="${esc(value)}" value="${n}" max="${data.total_records}"></progress></li>`).join("")}</ul></div>`;
  });
  const label = ip ? "malicious or suspicious" : "attacks";
  results.innerHTML = `<div><h2>${ip ? "IP reputation" : "Network traffic"} report</h2>
    <p>Labels come from this file. No model predictions or alerts were created. This report is not saved.</p></div>
    <div class="report-totals">
      <div><strong>${count(data.total_records)}</strong>Records</div>
      <div><strong>${count(data.flagged)}</strong>Marked as ${label}</div>
      <div><strong>${count(data.unique_ips)}</strong>Distinct ${ip ? "IP addresses" : "source IPs"}</div>
    </div>
    <div class="duo">${panels.join("")}</div>
    <div class="duo"><label>Search records<input type="search" id="reportSearch" placeholder="Search IPs, labels or values"></label>
    <label>Show<select id="reportScope"><option value="all">All records</option>
    <option value="flagged">Marked as ${label}</option><option value="other">Other records</option></select></label></div>
    <div class="pagination row"><span id="reportCount" aria-live="polite"></span>
    <button class="secondary" id="reportPrev">Previous</button><button class="secondary" id="reportNext">Next</button></div>
    <table class="responsive"><thead><tr><th>Row</th>${columns.map(c=>`<th>${c}</th>`).join("")}</tr></thead>
    <tbody></tbody></table>`;
  const scope = byId("reportScope"), search = byId("reportSearch");
  const prev = byId("reportPrev"), next = byId("reportNext");
  const pageSize = 25;
  let matches = [], start = 0;
  function render() {
    const end = Math.min(matches.length, start + pageSize);
    byId("reportCount").textContent = end ? `${count(start+1)}–${count(end)} of ${count(matches.length)}` : "No matching records";
    prev.disabled = start === 0;
    next.disabled = end >= matches.length;
    results.querySelector("tbody").innerHTML = matches.slice(start,end).map(i => {
      const r = data.rows[i];
      const values = ip ? r.slice(0,-1) : [r[0], r[1]+" / "+r[3], r[2]+" / "+r[4], r[5],
        count(r[6])+" / "+count(r[7]), r[8]];
      return `<tr><td>${i+1}</td>${values.map(v=>`<td>${esc(v)}</td>`).join("")}</tr>`;
    }).join("");
    labelRows(results);
  }
  function filter() {
    const term = search.value.trim().toLowerCase();
    matches = [];
    data.rows.forEach((row,i) => {
      if (scope.value !== "all" && row.at(-1) !== (scope.value === "flagged")) return;
      if (!term || row.slice(0,-1).join(" ").toLowerCase().includes(term)) matches.push(i);
    });
    start = 0;
    render();
  }
  prev.onclick = () => { start -= pageSize; render(); };
  next.onclick = () => { start += pageSize; render(); };
  search.oninput = scope.onchange = filter;
  filter();
}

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
    if (csv && ["ip_reports", "traffic"].includes(data.mode)) {
      labeledReport(data);
    } else {
      results.innerHTML = csv ? batch(data) : single(data);
      if (csv) labelRows(results);
    }
    results.hidden = false;
    results.focus();
  } catch(error) {report(error);}
  finally {
    byId("progress").hidden = true;
    for (const form of [upload,manual,document.querySelector(".tabs")]) form.inert = false;
  }
}
upload.onsubmit = manual.onsubmit = analyze;
