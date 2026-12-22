"use strict";
SentinelIQ.refreshIcons();
document.getElementById("theme").addEventListener("click", SentinelIQ.toggleTheme);

const rail = document.getElementById("rail");
const shade = document.getElementById("shade");
const menu = document.getElementById("openNav");
function navigation(open) {
  rail.classList.toggle("open", open);
  document.getElementById("workspace").inert = open;
  menu.setAttribute("aria-expanded", String(open));
  shade.hidden = !open;
  if (open) document.getElementById("closeNav").focus();
  else if (menu.offsetWidth) menu.focus();
}
menu.addEventListener("click", () => navigation(true));
shade.addEventListener("click", () => navigation(false));
document.getElementById("closeNav").addEventListener("click", () => navigation(false));
document.addEventListener("keydown", event => {
  if (event.key === "Escape" && !shade.hidden) navigation(false);
});
matchMedia("(max-width:1160px)").addEventListener("change", () => navigation(false));

const byId = id => document.getElementById(id);
const {apiFetch, escapeHtml: esc, formatPct: pct, riskBadge, statusBadge, formatTime} = SentinelIQ;
function report(error, retry) {
  const box = byId("notice");
  box.hidden = !error;
  if (!error) return;
  box.querySelector("span").textContent = error.message;
  byId("retry").hidden = !retry;
  byId("retry").onclick = retry || null;
  box.scrollIntoView({block:"nearest"});
}
let toastTimer;
function announce(message) {
  const toast = byId("toast");
  toast.textContent = message;
  toast.hidden = false;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => toast.hidden = true, 3000);
}

function list(items) {
  return items.map(text => "<li>" + esc(text) + "</li>").join("");
}
function connection(row) {
  return [row.protocol_type, row.service, row.flag].map(esc).join(" / ");
}
function alertLink(id) {
  return id ? '<a class="link" href="/alerts/' + id + '">#' + id + '</a>' : "—";
}
function drawChart(id,type,labels,datasets,options={}) {
  const canvas = byId(id);
  Chart.getChart(canvas)?.destroy();
  const c = SentinelIQ.chartColors();
  const axis = {ticks:{color:c.text,font:{family:"Inter",size:11}},grid:{color:c.grid},border:{display:false}};
  const numeric = {...axis,beginAtZero:true};
  const category = {...axis,grid:{display:false}};
  const horizontal = options.indexAxis === "y";
  canvas.setAttribute("aria-label", labels.map((label,i) => label + " " +
    datasets.map(set => set.label + " " + set.data[i]).join(", ")).join(". "));
  new Chart(canvas,{type,data:{labels,datasets},options:{
    responsive:true,maintainAspectRatio:false,animation:false,
    plugins:{legend:{display:datasets.length>1,labels:{color:c.text,usePointStyle:true,boxHeight:8}}},
    scales:{x:horizontal?numeric:category,y:horizontal?category:numeric},...options
  }});
}

function labelRows(root) {
  const table = root.matches("table") ? root : root.querySelector("table");
  const labels = Array.from(table.tHead.rows[0].cells, cell=>cell.textContent);
  for (const row of table.tBodies[0].rows) {
    for (const cell of row.cells) cell.dataset.label = labels[cell.cellIndex];
  }
}
