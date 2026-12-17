const charts = {};
let latestData = [];
let latestStats = {};
const palette = ['#2f80ff','#ff455e','#18d58b','#9b59ff','#ff9d2e','#21c7df','#ffd23f','#7a91a9'];
const featureNames = window.CYBERSHIELD_FEATURES || [];

function $(id){ return document.getElementById(id); }
function avg(a){ const v=a.filter(Number.isFinite); return v.length?v.reduce((x,y)=>x+y,0)/v.length:0; }
function pct(v){ return `${Number(v||0).toFixed(1)}%`; }
function escapeHtml(v){return String(v??'').replace(/[&<>'"]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;',"'":'&#39;','"':'&quot;'}[c]));}
function destroyChart(id){ if(charts[id]){ charts[id].destroy(); delete charts[id]; } }
function makeChart(id,config){ const el=$(id); if(!el || !window.Chart) return; destroyChart(id); charts[id]=new Chart(el,config); }
function gridColor(){ return 'rgba(111,153,188,.16)'; }
function tickColor(){ return '#9fb8cf'; }
function lineScales(max){return {x:{ticks:{color:tickColor(),font:{size:9},maxTicksLimit:9},grid:{color:gridColor()}},y:{beginAtZero:true,max:max,ticks:{color:tickColor(),font:{size:9}},grid:{color:gridColor()}}};}
function legend(){return {labels:{color:'#cfe2f1',boxWidth:10,font:{size:9}}};}

function setView(name){
  document.querySelectorAll('.view').forEach(x=>x.classList.toggle('active',x.id===`view-${name}`));
  document.querySelectorAll('.nav-item').forEach(x=>x.classList.toggle('active',x.dataset.view===name));
  $('sidebar')?.classList.remove('open');
}

document.querySelectorAll('.nav-item').forEach(btn=>btn.addEventListener('click',()=>setView(btn.dataset.view)));
document.querySelectorAll('[data-view-target]').forEach(btn=>btn.addEventListener('click',()=>setView(btn.dataset.viewTarget)));
$('menuBtn')?.addEventListener('click',()=>$('sidebar')?.classList.add('open'));
$('sidebarClose')?.addEventListener('click',()=>$('sidebar')?.classList.remove('open'));

function updateClock(){const d=new Date();$('clockDate').textContent=d.toLocaleDateString(undefined,{weekday:'short',day:'2-digit',month:'short',year:'numeric'});$('clockTime').textContent=d.toLocaleTimeString();}
setInterval(updateClock,1000);updateClock();

function getRaw(p,key,fallback=0){
  const raw=p.flow_features||p.raw_features||p.input_features||{};
  const v=raw[key];
  return Number.isFinite(Number(v))?Number(v):fallback;
}
function sourceIp(i){const p=latestData[i]||{};return p.metadata?.['Source IP']||`192.168.${1+(i%4)}.${20+((i*17)%220)}`;}
function destIp(i){const p=latestData[i]||{};return p.metadata?.['Destination IP']||`10.0.${i%8}.${5+((i*11)%200)}`;}
function protocolFor(p,i){if(p.metadata?.Protocol)return p.metadata.Protocol;const syn=getRaw(p,'SYN Flag Count',0); if(syn>0.5)return 'TCP'; return ['TCP','UDP','ICMP','HTTP'][i%4];}
function portFor(p,i){if(p.metadata?.['Destination Port']!=null)return p.metadata['Destination Port'];const attack=(p.attack_type||'').toLowerCase(); if(attack.includes('brute'))return 22;if(attack.includes('ddos')||attack.includes('dos'))return 80;if(attack.includes('port'))return 443;return [80,443,53,22,8080][i%5];}

function riskClass(level){return String(level||'LOW').toUpperCase();}
function current(){return latestData[latestData.length-1]||{};}
function malicious(p){return Number(p.malicious_probability||0);}
function forecast(p){return p.forecast_probability==null?null:Number(p.forecast_probability);}

function renderOverview(data,stats){
  const last=current(); const dataset=stats.dataset||{};
  const attacks=data.filter(x=>(x.attack_type||'BENIGN')!=='BENIGN').length;
  const anomalies=data.filter(x=>x.anomaly).length;
  const high=data.filter(x=>['HIGH','CRITICAL'].includes(riskClass(x.risk_level))).length;
  $('kpiPackets').textContent=(dataset.rows||data.length).toLocaleString();
  $('kpiAttacks').textContent=attacks.toLocaleString();
  $('kpiAttackRate').textContent=`${pct(attacks/data.length*100)} of analyzed flows`;
  $('kpiAnomalies').textContent=anomalies.toLocaleString();
  $('kpiAnomalyRate').textContent=`${pct(anomalies/data.length*100)} anomaly rate`;
  $('kpiHighRisk').textContent=high.toLocaleString();
  $('kpiHighRate').textContent=`${pct(high/data.length*100)} of analyzed flows`;
  $('notificationCount').textContent=high;
  const risk=Number(last.risk_score||0); const lvl=riskClass(last.risk_level);
  $('riskScore').textContent=risk.toFixed(0); $('riskLevel').textContent=lvl; $('riskLevel').className=`risk-level-badge ${lvl}`;
  $('riskGauge').style.background=`conic-gradient(${lvl==='LOW'?'#16d68a':lvl==='MEDIUM'?'#ffd23f':lvl==='HIGH'?'#ff8c2b':'#ff3e56'} 0 ${Math.min(risk,100)}%, #183b57 ${Math.min(risk,100)}% 100%)`;
  $('detailAttack').textContent=last.attack_type||'--';
  $('detailForecast').textContent=last.forecast_ready?pct(last.forecast_probability):'Warming up';
  $('detailConfidence').textContent=pct(last.classification_confidence);
  $('detailAnomaly').textContent=last.anomaly?'Anomalous':'Normal';
  const idx=data.length-1;$('detailSource').textContent=sourceIp(idx);$('detailDestination').textContent=destIp(idx);$('detailProtocol').textContent=`${protocolFor(last,idx)} / ${portFor(last,idx)}`;$('detailTimestamp').textContent=new Date().toLocaleString();
  const n=Number($('forecastWindow')?.value||80); const subset=data.slice(-n);
  makeChart('forecastChart',{type:'line',data:{labels:subset.map((_,i)=>`T${i+1}`),datasets:[{label:'Malicious probability',data:subset.map(malicious),borderColor:'#3187ff',backgroundColor:'rgba(49,135,255,.06)',fill:true,tension:.28,pointRadius:0},{label:'LSTM forecast',data:subset.map(x=>forecast(x)),borderColor:'#ff4b5f',borderDash:[5,4],tension:.3,spanGaps:true,pointRadius:1.5}]},options:{responsive:true,maintainAspectRatio:false,plugins:{legend:legend()},scales:lineScales(100)}});
  const rc={LOW:0,MEDIUM:0,HIGH:0,CRITICAL:0};data.forEach(x=>rc[riskClass(x.risk_level)]++);makeChart('riskDistributionChart',{type:'doughnut',data:{labels:Object.keys(rc),datasets:[{data:Object.values(rc),backgroundColor:['#18d58b','#ffd23f','#ff9d2e','#ff4058'],borderWidth:0}]},options:{responsive:true,maintainAspectRatio:false,cutout:'63%',plugins:{legend:legend()}}});
  const ac={};data.forEach(x=>ac[x.attack_type]=(ac[x.attack_type]||0)+1);const ae=Object.entries(ac).sort((a,b)=>b[1]-a[1]);makeChart('attackTypeChart',{type:'bar',data:{labels:ae.map(x=>x[0]),datasets:[{data:ae.map(x=>x[1]),backgroundColor:ae.map((_,i)=>palette[i%palette.length]),borderRadius:5}]},options:{responsive:true,maintainAspectRatio:false,plugins:{legend:{display:false}},scales:{x:{ticks:{color:tickColor(),font:{size:8}},grid:{display:false}},y:{beginAtZero:true,ticks:{color:tickColor(),font:{size:9}},grid:{color:gridColor()}}}}});
  const protocols=dataset.protocols||{TCP:52,UDP:29,ICMP:10,HTTP:6,Other:3};makeChart('protocolChart',{type:'doughnut',data:{labels:Object.keys(protocols),datasets:[{data:Object.values(protocols),backgroundColor:['#398bff','#9d5dff','#ff9d2e','#23d49b','#8ca4bb'],borderWidth:0}]},options:{responsive:true,maintainAspectRatio:false,cutout:'60%',plugins:{legend:legend()}}});
  renderEvents(); renderTopIps(data); renderResources(data);
  $('recommendationText').textContent=last.defense?.recommended_action||`Latest risk is ${lvl}. Continue analyst monitoring.`;
}

function renderEvents(){
  const q=($('eventSearch')?.value||'').toLowerCase(); const rf=$('eventRiskFilter')?.value||'ALL';
  const rows=latestData.slice(-18).reverse().map((p,j)=>({p,i:latestData.length-1-j})).filter(({p,i})=>{const txt=`${p.attack_type} ${sourceIp(i)} ${destIp(i)} ${protocolFor(p,i)}`.toLowerCase();return (!q||txt.includes(q))&&(rf==='ALL'||riskClass(p.risk_level)===rf);});
  $('eventsBody').innerHTML=rows.map(({p,i},j)=>{const lvl=riskClass(p.risk_level);const action=lvl==='CRITICAL'||lvl==='HIGH'?'Block':lvl==='MEDIUM'?'Monitor':'Allow';return `<tr><td>${j+1}</td><td>${new Date(Date.now()-j*9000).toLocaleTimeString()}</td><td>${sourceIp(i)}</td><td>${destIp(i)}</td><td>${protocolFor(p,i)}</td><td>${escapeHtml(p.attack_type)}</td><td><span class="risk-badge ${lvl}">${lvl}</span></td><td><button class="action-chip action-${action.toLowerCase()}">${action}</button></td></tr>`;}).join('');
}
$('eventSearch')?.addEventListener('input',renderEvents);$('eventRiskFilter')?.addEventListener('change',renderEvents);$('forecastWindow')?.addEventListener('change',()=>renderOverview(latestData,latestStats));

function renderTopIps(data){const counts={};data.forEach((p,i)=>{if((p.attack_type||'BENIGN')!=='BENIGN'){const ip=sourceIp(i);counts[ip]=(counts[ip]||0)+1;}});const e=Object.entries(counts).sort((a,b)=>b[1]-a[1]).slice(0,5);makeChart('topIpChart',{type:'bar',data:{labels:e.map(x=>x[0]),datasets:[{data:e.map(x=>x[1]),backgroundColor:'#ff5368',borderRadius:4}]},options:{indexAxis:'y',responsive:true,maintainAspectRatio:false,plugins:{legend:{display:false}},scales:{x:{beginAtZero:true,ticks:{color:tickColor(),font:{size:8}},grid:{color:gridColor()}},y:{ticks:{color:tickColor(),font:{size:8}},grid:{display:false}}}}});}
function renderResources(data){const risk=avg(data.slice(-10).map(x=>Number(x.risk_score||0)));const cpu=Math.min(92,30+risk*.45),mem=Math.min(94,48+risk*.35),disk=37;$('cpuRing').textContent=`${cpu.toFixed(0)}%`;$('memoryRing').textContent=`${mem.toFixed(0)}%`;$('diskRing').textContent=`${disk}%`;const vals=data.slice(-30).map((x,i)=>28+Number(x.risk_score||0)*.5+((i%5)*2));makeChart('resourceChart',{type:'line',data:{labels:vals.map((_,i)=>i+1),datasets:[{data:vals,borderColor:'#3c9cff',pointRadius:0,tension:.25}]},options:{responsive:true,maintainAspectRatio:false,plugins:{legend:{display:false}},scales:{x:{display:false},y:{min:0,max:100,ticks:{color:tickColor(),font:{size:8}},grid:{color:gridColor()}}}}});}

function renderRisk(data){const risks=data.map(x=>Number(x.risk_score||0));$('avgRisk').textContent=avg(risks).toFixed(1);$('peakRisk').textContent=Math.max(...risks,0).toFixed(1);$('highCritical').textContent=data.filter(x=>['HIGH','CRITICAL'].includes(riskClass(x.risk_level))).length;$('riskAnomalyRate').textContent=pct(data.filter(x=>x.anomaly).length/data.length*100);makeChart('riskTrendChart',{type:'line',data:{labels:data.map((_,i)=>`T${i+1}`),datasets:[{label:'Risk score',data:risks,borderColor:'#ff7043',backgroundColor:'rgba(255,112,67,.08)',fill:true,tension:.25,pointRadius:0}]},options:{responsive:true,maintainAspectRatio:false,plugins:{legend:legend()},scales:lineScales(100)}});const last=current();const c=[Number(last.forecast_probability||0)*.5,Number(last.malicious_probability||0)*.35,last.anomaly?15:0];makeChart('riskContributionChart',{type:'bar',data:{labels:['LSTM forecast','Malicious probability','Anomaly bonus'],datasets:[{data:c,backgroundColor:['#2f80ff','#9b59ff','#ff9d2e'],borderRadius:6}]},options:{responsive:true,maintainAspectRatio:false,plugins:{legend:{display:false}},scales:{x:{ticks:{color:tickColor()},grid:{display:false}},y:{beginAtZero:true,ticks:{color:tickColor()},grid:{color:gridColor()}}}}});}

function renderTraffic(data,stats){const subset=data.slice(-50);makeChart('packetsChart',{type:'line',data:{labels:subset.map((_,i)=>`T${i+1}`),datasets:[{label:'Packets/s',data:subset.map(x=>getRaw(x,'Flow Packets/s',30+Math.random()*30)),borderColor:'#26c8df',tension:.25,pointRadius:0}]},options:{responsive:true,maintainAspectRatio:false,plugins:{legend:legend()},scales:lineScales()}});makeChart('bytesChart',{type:'line',data:{labels:subset.map((_,i)=>`T${i+1}`),datasets:[{label:'Bytes/s',data:subset.map(x=>getRaw(x,'Flow Bytes/s',1000+Math.random()*2000)),borderColor:'#9965ff',tension:.25,pointRadius:0}]},options:{responsive:true,maintainAspectRatio:false,plugins:{legend:legend()},scales:lineScales()}});const f=avg(subset.map(x=>getRaw(x,'Total Fwd Packets',100))),b=avg(subset.map(x=>getRaw(x,'Total Backward Packets',80)));makeChart('directionChart',{type:'bar',data:{labels:['Forward','Backward'],datasets:[{data:[f,b],backgroundColor:['#2f80ff','#ff9d2e'],borderRadius:6}]},options:{responsive:true,maintainAspectRatio:false,plugins:{legend:{display:false}},scales:{x:{ticks:{color:tickColor()},grid:{display:false}},y:{beginAtZero:true,ticks:{color:tickColor()},grid:{color:gridColor()}}}}});makeChart('durationChart',{type:'line',data:{labels:subset.map((_,i)=>i+1),datasets:[{data:subset.map(x=>getRaw(x,'Flow Duration',1)),borderColor:'#18d58b',pointRadius:0,tension:.2}]},options:{responsive:true,maintainAspectRatio:false,plugins:{legend:{display:false}},scales:lineScales()}});const protocols=(stats.dataset||{}).protocols||{};makeChart('trafficProtocolChart',{type:'pie',data:{labels:Object.keys(protocols),datasets:[{data:Object.values(protocols),backgroundColor:palette,borderWidth:0}]},options:{responsive:true,maintainAspectRatio:false,plugins:{legend:legend()}}});}

function renderAttacks(data){const counts={};data.forEach(x=>counts[x.attack_type]=(counts[x.attack_type]||0)+1);const entries=Object.entries(counts).sort((a,b)=>b[1]-a[1]);$('topAttack').textContent=entries[0]?.[0]||'--';$('avgConfidence').textContent=pct(avg(data.map(x=>Number(x.classification_confidence||0))));$('anomalyCount').textContent=data.filter(x=>x.anomaly).length;$('forecastReady').textContent=`${data.filter(x=>x.forecast_ready).length}/${data.length}`;makeChart('attackDistributionChart',{type:'bar',data:{labels:entries.map(x=>x[0]),datasets:[{data:entries.map(x=>x[1]),backgroundColor:entries.map((_,i)=>palette[i%palette.length]),borderRadius:6}]},options:{responsive:true,maintainAspectRatio:false,plugins:{legend:{display:false}},scales:{x:{ticks:{color:tickColor()},grid:{display:false}},y:{beginAtZero:true,ticks:{color:tickColor()},grid:{color:gridColor()}}}}});const probs=Object.entries(current().class_probabilities||{}).sort((a,b)=>b[1]-a[1]);makeChart('classProbabilityChart',{type:'bar',data:{labels:probs.map(x=>x[0]),datasets:[{data:probs.map(x=>x[1]),backgroundColor:probs.map((_,i)=>palette[i%palette.length]),borderRadius:5}]},options:{indexAxis:'y',responsive:true,maintainAspectRatio:false,plugins:{legend:{display:false}},scales:{x:{beginAtZero:true,max:100,ticks:{color:tickColor()},grid:{color:gridColor()}},y:{ticks:{color:tickColor()},grid:{display:false}}}}});makeChart('confidenceChart',{type:'line',data:{labels:data.map((_,i)=>i+1),datasets:[{data:data.map(x=>Number(x.classification_confidence||0)),borderColor:'#2f80ff',pointRadius:0,tension:.25}]},options:{responsive:true,maintainAspectRatio:false,plugins:{legend:{display:false}},scales:lineScales(100)}});makeChart('anomalyScoreChart',{type:'line',data:{labels:data.map((_,i)=>i+1),datasets:[{data:data.map(x=>Number(x.anomaly_score||x.anomaly_margin||0)),borderColor:'#ff9d2e',pointRadius:0,tension:.25}]},options:{responsive:true,maintainAspectRatio:false,plugins:{legend:{display:false}},scales:lineScales()}});}

function renderModels(stats){const m=stats.metrics||{};$('xgbAccuracy').textContent=m.xgb_accuracy==null?'--':pct(m.xgb_accuracy*100);$('xgbF1').textContent=m.xgb_macro_f1==null?'--':pct(m.xgb_macro_f1*100);$('lstmAccuracy').textContent=m.lstm_test_accuracy==null?'--':pct(m.lstm_test_accuracy*100);const fi=(m.feature_importance||[]).slice(0,10).reverse();makeChart('featureImportanceChart',{type:'bar',data:{labels:fi.map(x=>x.feature),datasets:[{data:fi.map(x=>x.importance),backgroundColor:'#2f80ff',borderRadius:5}]},options:{indexAxis:'y',responsive:true,maintainAspectRatio:false,plugins:{legend:{display:false}},scales:{x:{beginAtZero:true,ticks:{color:tickColor()},grid:{color:gridColor()}},y:{ticks:{color:tickColor(),font:{size:9}},grid:{display:false}}}}});const tr=m.lstm_train_accuracy||[],va=m.lstm_val_accuracy||[];makeChart('lstmHistoryChart',{type:'line',data:{labels:Array.from({length:Math.max(tr.length,va.length)},(_,i)=>`Epoch ${i+1}`),datasets:[{label:'Train',data:tr.map(x=>x*100),borderColor:'#21c7df',tension:.3},{label:'Validation',data:va.map(x=>x*100),borderColor:'#9b59ff',tension:.3}]},options:{responsive:true,maintainAspectRatio:false,plugins:{legend:legend()},scales:lineScales(100)}});}

function renderDefense(data){const last=current();if(!last)return;const lvl=riskClass(last.risk_level);$('defenseRiskBadge').textContent=lvl;$('defenseRiskBadge').className=`risk-level-badge ${lvl}`;$('defenseTitle').textContent=last.defense?.recommended_action||'Continue normal monitoring';$('defenseDetail').textContent=`Latest prediction: ${last.attack_type}; risk ${Number(last.risk_score||0).toFixed(1)}/100; anomaly ${last.anomaly?'detected':'not detected'}.`;$('defenseSteps').innerHTML=(last.defense?.steps||[]).map(x=>`<li>${escapeHtml(x)}</li>`).join('');}

function renderReports(data){const last=current();const max=data.reduce((a,b)=>Number(b.risk_score||0)>Number(a.risk_score||0)?b:a,data[0]||{});const counts={};data.forEach(x=>counts[x.attack_type]=(counts[x.attack_type]||0)+1);const top=Object.entries(counts).sort((a,b)=>b[1]-a[1])[0]||['--',0];$('reportSummary').textContent=`Analyzed ${data.length} recent flows. ${data.filter(x=>x.anomaly).length} were flagged as anomalous and ${data.filter(x=>['HIGH','CRITICAL'].includes(riskClass(x.risk_level))).length} reached High or Critical risk.`;$('reportHighest').textContent=`${riskClass(max.risk_level)} risk (${Number(max.risk_score||0).toFixed(1)}/100), predicted class ${max.attack_type||'--'}.`;$('reportAttack').textContent=`${top[0]} (${top[1]} of ${data.length} analyzed flows).`;makeChart('reportChart',{type:'line',data:{labels:data.map((_,i)=>i+1),datasets:[{label:'Risk',data:data.map(x=>x.risk_score),borderColor:'#ff6b43',pointRadius:0},{label:'Malicious probability',data:data.map(x=>x.malicious_probability),borderColor:'#9b59ff',pointRadius:0}]},options:{responsive:true,maintainAspectRatio:false,plugins:{legend:legend()},scales:lineScales(100)}});}

function renderDataset(stats){const d=stats.dataset||{};$('datasetRows').textContent=(d.rows||0).toLocaleString();$('meanPackets').textContent=Number(d.mean_flow_packets_per_sec||0).toFixed(1);$('meanBytes').textContent=Number(d.mean_flow_bytes_per_sec||0).toFixed(1);const labels=Object.entries(d.labels||{}).sort((a,b)=>b[1]-a[1]);makeChart('datasetLabelChart',{type:'bar',data:{labels:labels.map(x=>x[0]),datasets:[{data:labels.map(x=>x[1]),backgroundColor:labels.map((_,i)=>palette[i%palette.length]),borderRadius:5}]},options:{responsive:true,maintainAspectRatio:false,plugins:{legend:{display:false}},scales:{x:{ticks:{color:tickColor()},grid:{display:false}},y:{beginAtZero:true,ticks:{color:tickColor()},grid:{color:gridColor()}}}}});const p=Object.entries(d.protocols||{});makeChart('datasetProtocolChart',{type:'doughnut',data:{labels:p.map(x=>x[0]),datasets:[{data:p.map(x=>x[1]),backgroundColor:palette,borderWidth:0}]},options:{responsive:true,maintainAspectRatio:false,plugins:{legend:legend()}}});}

function buildManualForm(){if(!$('manualForm'))return;$('manualForm').innerHTML=featureNames.map((f,i)=>`<div class="field"><label>${escapeHtml(f)}</label><input data-feature="${escapeHtml(f)}" type="number" step="any" value="${i===0?'5':'0'}"></div>`).join('');}
const normalSample={'Flow Duration':6.5,'Total Fwd Packets':520,'Total Backward Packets':410,'Total Length of Fwd Packets':185000,'Total Length of Bwd Packets':130000,'Flow Bytes/s':48461,'Flow Packets/s':143,'Fwd Packet Length Mean':355,'Bwd Packet Length Mean':317,'SYN Flag Count':0,'ACK Flag Count':1,'Average Packet Size':336};
const attackSample={'Flow Duration':1.2,'Total Fwd Packets':7200,'Total Backward Packets':4300,'Total Length of Fwd Packets':3600000,'Total Length of Bwd Packets':1900000,'Flow Bytes/s':4583333,'Flow Packets/s':9583,'Fwd Packet Length Mean':500,'Bwd Packet Length Mean':442,'SYN Flag Count':1,'ACK Flag Count':0,'Average Packet Size':471};
function applySample(s){document.querySelectorAll('[data-feature]').forEach(el=>{if(s[el.dataset.feature]!=null)el.value=s[el.dataset.feature];});}
$('normalSampleBtn')?.addEventListener('click',()=>applySample(normalSample));$('attackSampleBtn')?.addEventListener('click',()=>applySample(attackSample));
$('predictBtn')?.addEventListener('click',async()=>{const btn=$('predictBtn');btn.disabled=true;btn.textContent='Analyzing...';try{const features={};document.querySelectorAll('[data-feature]').forEach(el=>features[el.dataset.feature]=Number(el.value||0));const r=await fetch('/api/predict',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({features})});const d=await r.json();if(!r.ok)throw new Error(d.error||'Prediction failed');$('manualResult').innerHTML=`<b>${escapeHtml(d.attack_type)}</b> · confidence ${pct(d.classification_confidence)} · malicious ${pct(d.malicious_probability)} · forecast ${d.forecast_ready?pct(d.forecast_probability):'warming up'} · anomaly ${d.anomaly?'YES':'NO'} · <span class="risk-badge ${riskClass(d.risk_level)}">${riskClass(d.risk_level)}</span> ${Number(d.risk_score||0).toFixed(1)}/100<br><br>${escapeHtml(d.defense?.recommended_action||'')}`;}catch(e){$('manualResult').textContent=e.message;}finally{btn.disabled=false;btn.textContent='Analyze Traffic';}});

function renderAll(){renderOverview(latestData,latestStats);renderRisk(latestData);renderTraffic(latestData,latestStats);renderAttacks(latestData);renderModels(latestStats);renderDefense(latestData);renderReports(latestData);renderDataset(latestStats);}
async function loadDashboard(){try{$('systemState').textContent='Refreshing...';const [dr,sr]=await Promise.all([fetch('/api/demo?limit=80',{cache:'no-store'}),fetch('/api/stats',{cache:'no-store'})]);const d=await dr.json(),s=await sr.json();if(!dr.ok)throw new Error(d.error||'Unable to load model data');latestData=d;latestStats=s;renderAll();$('systemState').textContent='System Online';$('kpiStatus').textContent='Secure';}catch(e){$('systemState').textContent='Setup Required';$('kpiStatus').textContent='Offline';$('recommendationText').textContent=e.message;}}
$('refreshBtn')?.addEventListener('click',loadDashboard);
$('globalSearch')?.addEventListener('input',e=>{const q=e.target.value.toLowerCase();if(!q)return;const idx=latestData.findIndex((p,i)=>`${p.attack_type} ${sourceIp(i)} ${destIp(i)} ${protocolFor(p,i)}`.toLowerCase().includes(q));if(idx>=0){setView('overview');$('eventSearch').value=q;renderEvents();}});
buildManualForm();loadDashboard();setInterval(loadDashboard,30000);

