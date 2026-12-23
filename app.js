const E=EventCairn,$=id=>document.getElementById(id);
let records=[], selected=null, anchor=Date.now(), running=false, sequence=0, lastReplay=null;
const fixtureBase='https://raw.githubusercontent.com/primus-labs/zktls-att-verification/c5f99a42f6ab3a8913dabdcac360a2be6429e945/data/';
function elem(tag,text,cls){const el=document.createElement(tag);if(text!=null)el.textContent=text;if(cls)el.className=cls;return el;}
function timestamp(ms){return new Date(ms).toLocaleString();}
function policy(){const strict=$('policy').value==='2.0';return {version:strict?'2.0':'1.0',maxAgeMinutes:strict?15:60,blockMinor:strict};}
function observations(){
 if($('domain').value==='production')return records.filter(r=>r.report.classification==='production').map(r=>({provider:r.report.provider,classification:'production',indicator:r.report.fields.indicator,observedAt:r.report.timestamp,evidenceHash:r.report.sha256}));
 const t=anchor-5*60000, scenario=$('scenario').value, time=scenario==='stale'?anchor-90*60000:t;
 const rows=[{provider:'GitHub',indicator:'none'},{provider:'DigitalOcean',indicator:scenario==='outage'?'major':'none'}].map(o=>({...o,classification:'synthetic',observedAt:time}));
 if(scenario==='conflict')rows.push({...rows[0],indicator:'critical'});
 return rows;
}
function renderDecision(reveal=true){
 const mode=$('domain').value, asOf=anchor+Number($('asOf').value)*60000;
 $('asOfLabel').textContent=timestamp(asOf); $('domainBadge').textContent=mode==='production'?'Production':'Synthetic scenario';
 $('scenario').disabled=mode!=='synthetic';
 const r=E.replay(observations(),policy(),asOf,mode);lastReplay=r;
 $('policyName').textContent='v'+r.policy.version;
 const nodes=[$('githubNode'),$('digitalNode')], labels=[$('githubStatus'),$('digitalStatus')];
 r.steps.forEach((s,i)=>{labels[i].textContent=reveal?s.status:'Evaluating…';nodes[i].className='node '+(reveal?(s.status==='none'?'active':['major','critical'].includes(s.status)?'bad':'warn'):'');});
 $('verdict').textContent=reveal?r.verdict:'…';$('verdict').className='decision '+(r.verdict==='ALLOW'?'allow':r.verdict==='BLOCK'?'block':'hold');
 $('decisionReason').textContent=reveal?r.steps.map(s=>s.provider+': '+s.reason).join(' · '):'Evaluating selected dependency observations…';
 $('trace').replaceChildren(...r.steps.map(s=>elem('span',s.provider+' → '+s.status,'step'+(reveal?' revealed':''))),elem('span','Policy v'+r.policy.version+' → '+r.verdict,'step'+(reveal?' revealed':'')));
 return r;
}
async function animateReplay(){
 const ticket=++sequence, r=renderDecision(false);
 for(const [i,s] of r.steps.entries()){
  await new Promise(resolve=>setTimeout(resolve,matchMedia('(prefers-reduced-motion: reduce)').matches?0:350));
  if(ticket!==sequence)return;
  const node=[ $('githubNode'),$('digitalNode') ][i]; const label=[ $('githubStatus'),$('digitalStatus') ][i];
  label.textContent=s.status;node.className='node '+(s.status==='none'?'active':['major','critical'].includes(s.status)?'bad':'warn');
  $('trace').children[i].classList.add('revealed');
 }
 if(ticket===sequence)renderDecision();
}
function update(){++sequence;renderDecision();renderTimeline();}
function renderTimeline(){
 for(const [id,kind] of [['prodCount','production'],['testCount','official-test'],['rejectCount','rejected']])$(id).textContent=records.filter(r=>r.report.classification===kind).length;
 const timeline=$('timeline');timeline.replaceChildren();
 if(!records.length)timeline.append(elem('div','No imported evidence yet.','empty'));
 records.slice().reverse().forEach(r=>{
  const p=r.report,row=elem('button',null,'row'+(selected===r?' selected':''));
  row.append(elem('span',null,'dot '+(p.classification==='rejected'?'bad':'good')));
  const info=elem('div');info.append(elem('strong',p.name||r.name),elem('small',timestamp(p.timestamp||p.now)));
  row.append(info,elem('span',p.classification==='official-test'?'Official test':p.classification==='production'?'Production':'Rejected','kind'));
  row.onclick=()=>{selected=r;renderTimeline();renderInspector();};timeline.append(row);
 });
 $('tamper').disabled=running||!selected||selected.report.classification==='rejected';
}
function renderInspector(){
 const panel=$('inspector');panel.replaceChildren();panel.className='';
 if(!selected){panel.className='empty';panel.textContent='Select an evidence record to inspect its verification trace.';return;}
 const r=selected.report;
 for(const c of r.checks){const row=elem('div',null,'check');row.append(elem('span',c.pass?'✓':'×','symbol'+(c.pass?'':' bad')));const detail=elem('div');detail.append(elem('strong',c.name),elem('small',c.detail));row.append(detail);panel.append(row);}
 const box=elem('details',null,'details');box.append(elem('summary','Signed metadata and decoded fields'),elem('pre',JSON.stringify({classification:r.classification,sha256:r.sha256,signer:r.signer,source:r.source,timestamp:r.timestamp,fields:r.fields},null,2)));panel.append(box);
}
function busy(value){running=value;for(const id of ['full','partial','import','clear'])$(id).disabled=value; $('tamper').disabled=value||!selected||selected.report.classification==='rejected';}
async function process(raw,name){
 if(!globalThis.ethers)throw new Error('Pinned cryptographic library failed to load. Reload with network access.');
 if(records.length>=30)throw new Error('Maximum 30 imported records per session');
 const report=await E.verify(raw,ethers);
 if(records.some(x=>x.report.sha256&&x.report.sha256===report.sha256)){throw new Error('Duplicate evidence bundle');}
 const record={raw,name,report};records.push(record);selected=record;
 $('status').textContent=report.classification==='rejected'?'Rejected: '+report.checks.at(-1).detail:'Verified '+report.name;
 update();renderInspector();
}
async function task(work){if(running)return;busy(true);$('status').textContent='Verifying…';try{await work();}catch(e){$('status').textContent=e.message;}finally{busy(false);}}
$('full').onclick=()=>task(async()=>{const res=await fetch(fixtureBase+'attestation_data.json',{signal:AbortSignal.timeout(15000)});if(!res.ok)throw new Error('Official fixture download failed; import the pinned file manually.');await process(await res.text(),'Official full fixture');});
$('partial').onclick=()=>task(async()=>{const res=await fetch(fixtureBase+'partial_attestation_data.json',{signal:AbortSignal.timeout(15000)});if(!res.ok)throw new Error('Official fixture download failed; import the pinned file manually.');await process(await res.text(),'Official partial fixture');});
$('import').onclick=()=>$('file').click();
$('file').onchange=()=>task(async()=>{const f=$('file').files[0];$('file').value='';if(!f)return;if(f.size>E.MAX_BYTES)throw new Error('File exceeds 256 KiB');await process(await f.text(),f.name);});
$('tamper').onclick=()=>task(async()=>{const raw=JSON.parse(selected.raw),p=raw.public_data||raw;p.signatures[0]='0x'+(p.signatures[0].slice(2,4)==='00'?'01':'00')+p.signatures[0].slice(4);await process(JSON.stringify(raw),'Modified signature test');});
$('clear').onclick=()=>{records=[];selected=null;update();renderInspector();$('status').textContent='Imports cleared.';};
$('replay').onclick=animateReplay;
$('now').onclick=()=>{anchor=Date.now();$('asOf').value=0;update();};
for(const id of ['domain','policy','asOf','scenario'])$(id).oninput=update;
$('githubNode').onclick=()=>{const row=records.find(r=>r.report.provider==='GitHub');if(row){selected=row;renderTimeline();renderInspector();}else $('status').textContent='No GitHub production evidence imported.';};
$('digitalNode').onclick=()=>{const row=records.find(r=>r.report.provider==='DigitalOcean');if(row){selected=row;renderTimeline();renderInspector();}else $('status').textContent='No DigitalOcean production evidence imported.';};
$('export').onclick=()=>{
 const report={schema:'eventcairn-audit-v1',createdAt:Date.now(),verifier:'Primus Core SDK 0.3.9 encoding; Rust fixture parity',replay:lastReplay,observations:observations(),records:records.map(r=>({name:r.name,raw:r.raw,verification:r.report}))};
 const a=elem('a');a.href=URL.createObjectURL(new Blob([JSON.stringify(report,null,2)],{type:'application/json'}));a.download='EventCairn-audit.json';a.click();setTimeout(()=>URL.revokeObjectURL(a.href),1000);
};
if(!globalThis.ethers)$('status').textContent='Cryptographic library unavailable. Refresh with internet access to verify.';
update();
