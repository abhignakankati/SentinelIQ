"use strict";
let running=false, busy=false, timer, total=0, flagged=0, correct=0;
const feed=[],toggle=byId("toggleSimBtn"), speed=byId("simSpeed");
function plot() {
  if(!feed.length) return;
  const colors=SentinelIQ.chartColors();
  const windowRows=feed.slice(0,25).reverse();
  drawChart("simChart","line",windowRows.map(r=>new Date(r.timestamp).toLocaleTimeString()),[{
    label:"Confidence (%)",data:windowRows.map(r=>+(r.confidence*100).toFixed(2)),
    borderColor:colors.accent,pointBackgroundColor:windowRows.map(r=>colors[r.risk_level.toLowerCase()]),
    pointRadius:5,tension:0.2
  }],{scales:{x:{ticks:{color:colors.text,maxTicksLimit:7},grid:{display:false}},
    y:{min:0,max:100,ticks:{color:colors.text},grid:{color:colors.grid}}}});
}
function update() {
  byId("simTotal").textContent=total.toLocaleString();
  byId("simThreats").textContent=flagged.toLocaleString();
  byId("simCorrect").textContent=total?pct(correct/total):"—";
  byId("events").hidden=byId("stream").hidden=!feed.length;
  byId("chartEmpty").hidden=byId("simEmpty").hidden=!!feed.length;
  byId("simFeedBody").innerHTML=feed.map(r=>`<tr>
    <td>${new Date(r.timestamp).toLocaleTimeString()}</td><td>#${r.sample_id}</td><td>${connection(r)}</td>
    <td>${esc(r.predicted_class)}${r.is_anomaly?"<small>Suspicious</small>":""}</td>
    <td><span class="badge ${r.correct?"low":"critical"}">${esc(r.ground_truth)} · ${r.correct?"match":"miss"}</span></td>
    <td>${pct(r.confidence)}</td><td>${riskBadge(r.risk_level)}</td><td>${alertLink(r.alert_id)}</td></tr>`).join("");
  for(const link of byId("events").querySelectorAll("a")) link.search="?include_simulation=1";
  labelRows(byId("events"));
  plot();
}
function schedule(){
  clearTimeout(timer);
  if(running && !busy) timer=setTimeout(step,Number(speed.value));
}
function controls(){
  byId("step").disabled=busy||running;
  byId("simState").textContent=running?"Running":busy?"Processing…":"Paused";
  toggle.innerHTML=running?'<i data-lucide="pause"></i> Pause simulation':'<i data-lucide="play"></i> Start simulation';
  SentinelIQ.refreshIcons();
}
async function step() {
  if(busy)return;
  busy=true;
  controls();
  report();
  try {
    const r=await apiFetch("/api/simulation/next",{method:"POST",headers:{"Content-Type":"application/json"},body:"{}"});
    total++;
    if(r.is_anomaly||r.predicted_class!=="Normal")flagged++;
    if(r.correct)correct++;
    feed.unshift(r);
    if(feed.length>30)feed.pop();
    update();
  } catch(error){running=false;report(error);}
  finally {busy=false;controls();schedule();}
}
toggle.onclick=()=>{running=!running;controls();if(running)step();else schedule();};
byId("step").onclick=step;
speed.onchange=schedule;
window.addEventListener("sentineliq:theme-change",plot);
window.addEventListener("pagehide",()=>{running=false;schedule();controls();});
update();
