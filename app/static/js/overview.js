"use strict";
const el = id => document.getElementById(id);
const number = n => n.toLocaleString("en-US");
const css = name => getComputedStyle(document.documentElement).getPropertyValue("--" + name).trim();
const percentages = (n, total) => total ? (100 * n / total).toFixed(1) + "%" : "0%";
const safe = SentinelIQ.escapeHtml;
const scope = el("includeSimulation");
let last, trend, donut, notification;

function drawTrend(rows) {
  trend?.destroy();
  el("trendEmpty").hidden = !!rows.length;
  el("plot").hidden = !rows.length;
  if (!rows.length) return;
  const single = rows.length === 1;
  const accent = css("accent");
  const labels = rows.map(r => r.bucket);
  const values = rows.map(r => r.threats);
  el("points").textContent = rows.map(r => r.bucket + " UTC, " + r.threats + " threats").join(". ");
  const font = {family: "JetBrains Mono", size: 11};
  trend = new Chart(el("timeline"), {
    type: single ? "bar" : "line",
    data: { labels, datasets: [{
      label: "Threats", data: values, borderColor: accent, borderWidth: 2.5,
      backgroundColor: single ? accent : accent + "18", fill: true, tension: .3,
      pointBackgroundColor: css("card"), pointBorderWidth: 2, pointRadius: 3.5,
      pointHoverRadius: 5, maxBarThickness: 50, borderRadius: 5
    }]},
    options: {
      responsive: true, maintainAspectRatio: false, animation: false,
      interaction: {mode:"index", intersect:false},
      layout: {padding: {top:single ? 24 : 8, right:6}},
      plugins: {legend: {display:false}, tooltip:{displayColors:false}},
      scales: {
        x: {border:{display:false}, grid:{display:false}, ticks:{
          font, color:css("muted"), maxRotation:0, autoSkip:true, autoSkipPadding:10,
          callback: i => single ? labels[i] : labels[i].slice(-5)
        }},
        y: {beginAtZero:true, border:{display:false, dash:[4,4]},
          ticks:{precision:0, maxTicksLimit:6, padding:8, font, color:css("muted")},
          grid:{color:css("line"), drawTicks:false}}
      }
    },
    plugins:[{
      id:"singleHour",
      afterDatasetsDraw(chart) {
        if (!single) return;
        const {x,y} = chart.getDatasetMeta(0).data[0];
        const ctx = chart.ctx;
        ctx.save();
        ctx.fillStyle = css("text");
        ctx.font = "600 13px JetBrains Mono";
        ctx.textAlign = "center";
        ctx.fillText(number(values[0]), x, y - 9);
        ctx.restore();
      }
    }]
  });
}

function drawClasses(rows, total) {
  donut?.destroy();
  el("mix").hidden = !total;
  el("classEmpty").hidden = !!total;
  if (!total) return;
  const names = ["Normal","DoS","Probe","R2L","U2R"];
  const counts = names.map(name => rows.find(r => r.label === name)?.count ?? 0);
  el("total").textContent = total < 100000 ? number(total) :
    new Intl.NumberFormat("en", {notation:"compact"}).format(total);
  el("legend").innerHTML = names.map((name,i) => `
    <li><span class="dot ${name.toLowerCase()}"></span>${name}<strong>${number(counts[i])}</strong></li>
  `).join("");
  donut = new Chart(el("donut"), {
    type:"doughnut",
    data:{labels:names, datasets:[{
      data:counts, borderColor:css("card"), borderWidth:2, hoverOffset:2,
      backgroundColor:Array.from(el("legend").querySelectorAll(".dot"), dot => getComputedStyle(dot).backgroundColor)
    }]},
    options:{responsive:true, maintainAspectRatio:false, animation:false, cutout:"74%",
      plugins:{legend:{display:false}, tooltip:{callbacks:{
        label: c => number(c.raw) + " (" + percentages(c.raw, total) + ")"
      }}}}
  });
}

function renderRisk(rows) {
  const total = rows.reduce((sum,r) => sum + r.count,0);
  el("alertTotal").textContent = number(total) + (total === 1 ? " alert" : " alerts");
  el("riskEmpty").hidden = !!total;
  el("bars").hidden = !total;
  el("bars").innerHTML = rows.map(({label,count}) => `
    <li class="${safe(label.toLowerCase())}">
      <div><span class="dot"></span>${safe(label)}<strong>${number(count)}</strong>
        <small>${percentages(count,total)}</small></div>
      <progress aria-label="${safe(label)} risk" max="${total || 1}" value="${count}"></progress>
    </li>`).join("");
}

function renderAlerts(rows) {
  el("alertEmpty").hidden = !!rows.length;
  el("alerts").closest("table").hidden = !rows.length;
  const more = el("more");
  more.hidden = rows.length <= 5;
  more.setAttribute("aria-expanded", "false");
  more.textContent = "Show more alerts";
  el("alerts").innerHTML = rows.map((a,i) => {
    const stamp = new Date(/(Z|[+-]\d\d:\d\d)$/.test(a.created_at) ? a.created_at : a.created_at + "Z");
    const date = stamp.toLocaleDateString("en-US",{month:"short", day:"numeric",timeZone:"UTC"});
    const service = [a.protocol_type,a.service,a.flag].join(" / ");
    return `<tr${i >= 5 ? ' hidden' : ''}>
      <td><a href="/alerts/${a.id}${scope.checked ? "?include_simulation=1" : ""}" aria-label="Inspect alert ${a.id}">#${a.id}</a>
        ${a.source_type === "simulation" ? "<small>Simulation</small>" : ""}</td>
      <td>${safe(a.predicted_class)}${a.is_anomaly ? ' <span class="flag" title="Anomaly flag"><i data-lucide="radar" aria-hidden="true"></i><span class="sr">Anomaly</span></span>' : ""}
        <small title="${safe(service)}">${safe(service)}</small></td>
      <td class="mono">${SentinelIQ.formatPct(a.confidence)}</td>
      <td><span class="badge ${safe(a.risk_level.toLowerCase())}">${safe(a.risk_level)}</span></td>
      <td><span class="status ${safe(a.status.toLowerCase().replaceAll(" ","-"))}"><span class="dot"></span>${safe(a.status)}</span></td>
      <td><time datetime="${stamp.toISOString()}" title="${stamp.toUTCString()}">${stamp.toISOString().slice(11,19)}</time><small>${date}</small></td>
      <td><i data-lucide="chevron-right" aria-hidden="true"></i></td>
    </tr>`;
  }).join("");
  SentinelIQ.refreshIcons();
}

function draw() {
  drawTrend(last.attack_trend);
  drawClasses(last.class_distribution, last.kpis.total_records);
}

async function loadOverview(notify = false) {
  scope.disabled = el("refresh").disabled = true;
  el("dashboard").setAttribute("aria-busy","true");
  el("failure").hidden = el("empty").hidden = el("toast").hidden = true;
  const query = scope.checked ? "?include_simulation=1" : "";
  try {
    const data = await SentinelIQ.apiFetch("/api/overview" + query);
    last = data;
    const k = data.kpis;
    el("dashboard").hidden = false;
    el("empty").hidden = !!k.total_records;
    el("queue").href = "/alerts" + query;
    const values = {records:k.total_records, threats:k.threats, anomalies:k.anomalies,
      critical:k.critical_alerts, open:k.open_alerts, false:k.false_positives, openCount:k.open_alerts};
    for (const [id,value] of Object.entries(values)) el(id).textContent = number(value);
    el("openCount").hidden = !k.open_alerts;
    el("openCount").title = number(k.open_alerts) + " open alerts";
    renderRisk(data.risk_distribution);
    renderAlerts(data.latest_alerts);
    draw();
    el("updated").textContent = "Updated " + new Date().toISOString().slice(11,19) + " UTC";
    if (notify) {
      el("toast").textContent = "Overview refreshed";
      el("toast").hidden = false;
      clearTimeout(notification);
      notification = setTimeout(() => el("toast").hidden = true, 2200);
    }
  } catch (error) {
    last = null;
    el("failure").hidden = false;
    el("dashboard").hidden = el("openCount").hidden = el("empty").hidden = true;
    el("message").textContent = "Unable to load the overview. " + error.message;
    el("updated").textContent = "Update failed";
  } finally {
    el("dashboard").setAttribute("aria-busy","false");
    scope.disabled = el("refresh").disabled = false;
  }
}
el("more").addEventListener("click", event => {
  const control = event.currentTarget;
  const expand = control.getAttribute("aria-expanded") !== "true";
  control.setAttribute("aria-expanded", String(expand));
  control.textContent = expand ? "Show fewer alerts" : "Show more alerts";
  for (const row of el("alerts").querySelectorAll("tr:nth-child(n+6)")) row.hidden = !expand;
});
el("alerts").addEventListener("click", event => {
  if (!event.target.closest("a") && !window.getSelection().toString()) {
    event.target.closest("tr")?.querySelector("a").click();
  }
});
el("explain").addEventListener("click", () => document.querySelector("dialog").showModal());
el("retry").addEventListener("click", () => loadOverview());
el("refresh").addEventListener("click", () => loadOverview(true));
scope.addEventListener("change", () => loadOverview());
window.addEventListener("sentineliq:theme-change", () => { if (last) draw(); });
document.fonts.ready.then(() => loadOverview());
