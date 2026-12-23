const fs=require('node:fs');
const assert=require('node:assert/strict');
const ethers=require(process.env.ETHERS_FILE||'/private/tmp/eventcairn-ethers.umd.js');
require('./verifier.js');
(async()=>{
 const file=process.argv[2];assert(file,'Supply an exported audit path');
 assert(fs.statSync(file).size<16*1024*1024,'Audit too large');
 const audit=JSON.parse(fs.readFileSync(file,'utf8'));
 assert.equal(audit.schema,'eventcairn-audit-v1');
 assert(Array.isArray(audit.records)&&audit.records.length<=30);
 const obs=[];
 for(const r of audit.records){
  const actual=await EventCairn.verify(r.raw,ethers,r.verification.now);
  assert.deepEqual(actual,r.verification,'Record verification mismatch');
  if(actual.classification==='production')obs.push({provider:actual.provider,classification:'production',indicator:actual.fields.indicator,observedAt:actual.timestamp,evidenceHash:actual.sha256});
 }
 const {policy,asOf,mode}=audit.replay;
 assert(['production','synthetic'].includes(mode));
 assert.deepEqual(policy,policy.version==='1.0'?{version:'1.0',maxAgeMinutes:60,blockMinor:false}:{version:'2.0',maxAgeMinutes:15,blockMinor:true});
 const result=EventCairn.replay(mode==='production'?obs:audit.observations,policy,asOf,mode);
 assert.deepEqual(result,audit.replay,'Replay mismatch');
 console.log('Audit verified:',audit.records.length,'imported record(s);',mode,result.verdict);
})().catch(e=>{console.error(e.message);process.exitCode=1});
