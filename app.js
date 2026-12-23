const E = EventCairn, $ = id => document.getElementById(id);
const fixtureBase = 'https://raw.githubusercontent.com/primus-labs/zktls-att-verification/c5f99a42f6ab3a8913dabdcac360a2be6429e945/data/';
const reducedMotion = matchMedia('(prefers-reduced-motion: reduce)');
let records = [], selected = null, anchor = Date.now(), running = false;
let sequence = 0, playback = null, lastReplay = null;
const wait = ms => new Promise(resolve => setTimeout(resolve, reducedMotion.matches ? 0 : ms));

function elem(tag, text, cls) {
  const el = document.createElement(tag);
  if (text != null) el.textContent = text;
  if (cls) el.className = cls;
  return el;
}
function timestamp(ms) { return new Date(ms).toLocaleString(); }
function status(message, state = '') {
  $('status').textContent = message;
  $('status').dataset.state = state;
}
function policy() {
  const strict = $('policy').value === '2.0';
  return {version: strict ? '2.0' : '1.0', maxAgeMinutes: strict ? 15 : 60, blockMinor: strict};
}
function observations() {
  if ($('domain').value === 'production') return records
    .filter(r => r.report.classification === 'production')
    .map(r => ({provider:r.report.provider, classification:'production', indicator:r.report.fields.indicator,
      observedAt:r.report.timestamp, evidenceHash:r.report.sha256}));
  const scenario = $('scenario').value, rows = [];
  function add(provider, indicator, minutes) {
    rows.push({provider, indicator, classification:'synthetic', observedAt:anchor-minutes*60000});
  }
  for (const provider of ['GitHub','DigitalOcean']) {
    add(provider,'none',90);
    if (scenario !== 'stale') add(provider,'none',45);
    if (scenario !== 'stale') add(provider,provider === 'DigitalOcean' && ['outage','recovery'].includes(scenario) ? 'major' : 'none',12);
    if (scenario !== 'stale') add(provider,provider === 'DigitalOcean' && scenario === 'outage' ? 'major' : provider === 'DigitalOcean' && scenario === 'minor' ? 'minor' : 'none',5);
  }
  if (scenario === 'conflict') add('GitHub','critical',5);
  return rows;
}
function showEvents(rows, asOf) {
  const strip = $('events');
  strip.replaceChildren();
  const times = [...new Set(rows.map(r=>r.observedAt))].sort((a,b)=>a-b);
  if (!times.length) { strip.append(elem('span','Import production evidence to populate playback.','label')); return; }
  const latest = times.filter(t=>t<=asOf).at(-1);
  times.forEach(time=>{
    const values=rows.filter(r=>r.observedAt===time);
    const chip=elem('button',new Date(time).toLocaleTimeString([], {hour:'2-digit',minute:'2-digit'})+' · '+values.length+' obs.','event-chip'+(time===latest?' current':''));
    chip.type='button';
    chip.title=values.map(v=>v.provider+': '+v.indicator).join(' / ');
    chip.onclick=()=>{
      stopPlayback();
      const minutes=Math.ceil((time-anchor)/60000);
      if(minutes<Number($('asOf').min))$('asOf').min=String(minutes);
      $('asOf').value=String(Math.min(0,minutes));update();
    };
    strip.append(chip);
  });
}
function setNode(i, step) {
  const node=[$('githubNode'),$('digitalNode')][i], label=[$('githubStatus'),$('digitalStatus')][i];
  label.textContent=step ? step.status : 'Evaluating…';
  const style=step ? step.status==='none'?'active':['major','critical'].includes(step.status)?'bad':'warn' : '';
  node.className='node '+style;
}
function assess() {
  const mode=$('domain').value, asOf=anchor+Number($('asOf').value)*60000, rows=observations();
  $('asOfLabel').textContent=timestamp(asOf);
  $('domainBadge').textContent=mode==='production'?'Production':'Synthetic scenario';
  $('scenario').disabled=mode!=='synthetic';
  const r=E.replay(rows,policy(),asOf,mode); lastReplay=r;
  $('policyName').textContent='v'+r.policy.version;
  showEvents(rows,asOf);
  return r;
}
function showCoverage(n) {
  $('coverageLabel').textContent=n+' of 2 dependencies covered';
  $('coverageFill').style.width=(n*50)+'%';
}
function revealDecision(r, animate=false) {
  const previous=$('verdict').textContent;
  $('verdict').textContent=r.verdict;
  $('verdict').className='decision '+(r.verdict==='ALLOW'?'allow':r.verdict==='BLOCK'?'block':'hold')+(animate&&previous!==r.verdict?' changed':'');
  $('decisionReason').textContent=r.steps.map(s=>s.provider+': '+s.reason).join(' · ');
}
function renderDecision() {
  const r=assess();
  r.steps.forEach((s,i)=>setNode(i,s));
  showCoverage(r.steps.filter(s=>!['unknown','conflict'].includes(s.status)).length);
  revealDecision(r);
  $('trace').replaceChildren(...r.steps.map(s=>elem('span',s.provider+' → '+s.status,'step revealed')),elem('span','Policy v'+r.policy.version+' → '+r.verdict,'step revealed'));
  for(const id of ['sourceLink','decisionLink'])$(id).classList.remove('flow');
  return r;
}
async function animateReplay() {
  stopPlayback();
  const ticket=++sequence,r=assess();
  r.steps.forEach((_,i)=>setNode(i,null));
  showCoverage(0);
  $('verdict').textContent='…';$('verdict').className='decision hold';
  $('decisionReason').textContent='Evaluating selected dependency observations…';
  $('trace').replaceChildren(...r.steps.map(s=>elem('span',s.provider+' → pending','step pending')),elem('span','Policy evaluation pending','step pending'));
  let covered=0;
  for (const [i,s] of r.steps.entries()) {
    await wait(320); if(ticket!==sequence)return;
    setNode(i,s);
    if(!['unknown','conflict'].includes(s.status))covered++;
    showCoverage(covered);
    const node=$('trace').children[i];node.textContent=s.provider+' → '+s.status; node.className='step revealed';
  }
  $('sourceLink').classList.add('flow');
  await wait(300);if(ticket!==sequence)return;
  $('decisionLink').classList.add('flow');
  const final=$('trace').lastElementChild;final.textContent='Policy v'+r.policy.version+' → '+r.verdict;final.className='step revealed';
  revealDecision(r,true);
}
function stopPlayback(){
  if(playback!==null)clearInterval(playback);
  playback=null;$('play').textContent='Play timeline';$('play').setAttribute('aria-pressed','false');
}
function playTimeline(){
  if(playback!==null){stopPlayback();return;}
  ++sequence;
  const input=$('asOf');
  if(Number(input.value)>=0)input.value=String(input.min);
  renderDecision();
  $('play').textContent='Pause timeline';$('play').setAttribute('aria-pressed','true');
  playback=setInterval(()=>{
    const next=Math.min(0,Number(input.value)+5);
    input.value=String(next);renderDecision();
    if(next===0)stopPlayback();
  },reducedMotion.matches?400:270);
}
function update(){++sequence;renderDecision();renderTimeline();}
function renderTimeline(){
  for(const [id,kind] of [['prodCount','production'],['testCount','official-test'],['rejectCount','rejected']])
    $(id).textContent=records.filter(r=>r.report.classification===kind).length;
  const timeline=$('timeline');timeline.replaceChildren();
  if(!records.length)timeline.append(elem('div','No imported evidence yet.','empty'));
  records.slice().reverse().forEach(r=>{
    const p=r.report, row=elem('button',null,'row'+(selected===r?' selected':''));
    row.setAttribute('aria-pressed',String(selected===r));
    row.append(elem('span',null,'dot '+(p.classification==='rejected'?'bad':'good')));
    const info=elem('div',null,'record');info.append(elem('strong',p.name||r.name),elem('small',timestamp(p.timestamp||p.now)));
    row.append(info,elem('span',p.classification==='official-test'?'Official test':p.classification==='production'?'Production':'Rejected','kind'));
    row.onclick=()=>{selected=r;renderTimeline();renderInspector();const current=timeline.querySelector('[aria-pressed=true]');current?.focus();};
    timeline.append(row);
  });
  $('tamper').disabled=running||!selected||selected.report.classification==='rejected';
}
function renderInspector(animate=false){
  const panel=$('inspector');panel.replaceChildren();panel.className='';
  if(!selected){panel.className='empty';panel.textContent='Select an evidence record to inspect its verification trace.';return;}
  const r=selected.report;
  // Only show checks returned by the completed verifier. Motion reveals existing results.
  for(const [i,c] of r.checks.entries()){
    const row=elem('div',null,'check'+(!c.pass?' failed':'')+(animate?' reveal':''));
    if(animate)row.style.setProperty('--delay',Math.min(i*100,600)+'ms');
    row.append(elem('span',c.pass?'✓':'×','symbol'+(c.pass?'':' bad')));
    const detail=elem('div');detail.append(elem('strong',c.name),elem('small',c.detail));row.append(detail);panel.append(row);
  }
  const box=elem('details',null,'details');
  box.append(elem('summary','Signed metadata and decoded fields'),elem('pre',JSON.stringify({classification:r.classification,sha256:r.sha256,signer:r.signer,source:r.source,timestamp:r.timestamp,fields:r.fields},null,2)));panel.append(box);
}
function busy(value){
  running=value;
  for(const id of ['full','partial','import','clear'])$(id).disabled=value;
  $('tamper').disabled=value||!selected||selected.report.classification==='rejected';
  $('inspector').setAttribute('aria-busy',String(value));
}
async function process(raw,name){
  if(!globalThis.ethers)throw new Error('Pinned cryptographic library failed to load. Reload with network access.');
  if(records.length>=30)throw new Error('Maximum 30 imported records per session');
  const report=await E.verify(raw,ethers);
  if(records.some(x=>x.report.sha256&&x.report.sha256===report.sha256))throw new Error('Duplicate evidence bundle');
  const record={raw,name,report};records.push(record);selected=record;
  const rejected=report.classification==='rejected';
  status(rejected?'Rejected: '+report.checks.at(-1).detail:'Verified '+report.name,rejected?'error':'success');
  update();renderInspector(true);
}
async function task(work){
  if(running)return;
  busy(true);status('Verifying evidence…','busy');
  try{await work();}catch(e){status(e.message,'error');}finally{busy(false);}
}
async function fixture(name,label){
  const res=await fetch(fixtureBase+name,{signal:AbortSignal.timeout(15000)});
  if(!res.ok)throw new Error('Official fixture download failed; import the pinned file manually.');
  await process(await res.text(),label);
}
$('full').onclick=()=>task(()=>fixture('attestation_data.json','Official full fixture'));
$('partial').onclick=()=>task(()=>fixture('partial_attestation_data.json','Official partial fixture'));
$('import').onclick=()=>$('file').click();
$('file').onchange=()=>task(async()=>{const f=$('file').files[0];$('file').value='';if(!f)return;if(f.size>E.MAX_BYTES)throw new Error('File exceeds 256 KiB');await process(await f.text(),f.name);});
$('tamper').onclick=()=>task(async()=>{const raw=JSON.parse(selected.raw),p=raw.public_data||raw;p.signatures[0]='0x'+(p.signatures[0].slice(2,4)==='00'?'01':'00')+p.signatures[0].slice(4);await process(JSON.stringify(raw),'Modified signature test');});
$('clear').onclick=()=>{stopPlayback();records=[];selected=null;update();renderInspector();status('Imports cleared.');};
$('replay').onclick=animateReplay;
$('play').onclick=playTimeline;
$('now').onclick=()=>{stopPlayback();anchor=Date.now();$('asOf').min='-120';$('asOf').value=0;update();};
for(const id of ['domain','policy','asOf','scenario'])$(id).oninput=()=>{stopPlayback();update();};
function inspectProvider(provider){
  const row=records.filter(r=>r.report.provider===provider).sort((a,b)=>b.report.timestamp-a.report.timestamp)[0];
  if(row){selected=row;renderTimeline();renderInspector();}
  else status('No '+provider+' production evidence imported.');
}
$('githubNode').onclick=()=>inspectProvider('GitHub');
$('digitalNode').onclick=()=>inspectProvider('DigitalOcean');
$('export').onclick=()=>{
  const report={schema:'eventcairn-audit-v1',createdAt:Date.now(),verifier:'Primus Core SDK 0.3.9 encoding; Rust fixture parity',replay:lastReplay,observations:observations(),records:records.map(r=>({name:r.name,raw:r.raw,verification:r.report}))};
  const a=elem('a');a.href=URL.createObjectURL(new Blob([JSON.stringify(report,null,2)],{type:'application/json'}));a.download='EventCairn-audit.json';a.click();setTimeout(()=>URL.revokeObjectURL(a.href),1000);
  status('Audit export prepared. Original evidence is included.','success');
};
if(!globalThis.ethers)status('Cryptographic library unavailable. Refresh with internet access to verify.','error');
update();
