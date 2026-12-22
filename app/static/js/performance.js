"use strict";
function evaluateCharts(){
  const c=SentinelIQ.chartColors();
  const classes=Array.from(byId("classTable").tBodies[0].rows);
  const runs=Array.from(byId("experiments").tBodies[0].rows);
  const features=JSON.parse(byId("importance").dataset.features);
  const series=(rows,index,label,color)=>({label,backgroundColor:color,borderRadius:3,
    data:rows.map(row=>parseFloat(row.cells[index].textContent))});
  drawChart("perClassChart","bar",classes.map(row=>row.cells[0].textContent),[
    series(classes,1,"Precision %",c.accent),series(classes,2,"Recall %",c.purple),
    series(classes,3,"F1 %",c.high)]);
  drawChart("expChart","bar",runs.map(row=>row.dataset.key),[
    series(runs,2,"Validation F1",c.accent),series(runs,5,"Test F1",c.purple)],{indexAxis:"y"});
  drawChart("importance","bar",features.map(f=>f.feature),[{label:"Importance (%)",
    backgroundColor:c.accent,borderRadius:3,data:features.map(f=>+(100*f.importance).toFixed(2))}],{indexAxis:"y"});
}
if(byId("evaluation")){
  labelRows(byId("experiments"));
  evaluateCharts();
  window.addEventListener("sentineliq:theme-change",evaluateCharts);
}
