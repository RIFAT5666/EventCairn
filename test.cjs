const fs=require('node:fs');
const assert=require('node:assert/strict');
const ethers=require(process.env.ETHERS_FILE||'/private/tmp/eventcairn-ethers.umd.js');
require('./verifier.js');
const {verify,replay}=globalThis.EventCairn;
(async()=>{
  for(const name of ['attestation_data.json','partial_attestation_data.json']){
    const raw=fs.readFileSync((process.env.FIXTURE_DIR||'/private/tmp/attestlens-official-verifier/data')+'/'+name,'utf8');
    const report=await verify(raw,ethers);
    assert.equal(report.classification,'official-test',JSON.stringify(report));
    assert.equal(report.eligible,false);
    assert.equal(typeof report.fields.followers,'number');
    for (const mutation of [
      o=>o.public_data.signatures[0]=o.public_data.signatures[0].slice(0,2)+'00'+o.public_data.signatures[0].slice(4),
      o=>o.public_data.request.url+='&changed=1',
      o=>o.public_data.data+=' ',
      o=>o.private_data.aes_key='00'.repeat(16)
    ]){
      const changed=JSON.parse(raw); mutation(changed);
      assert.equal((await verify(JSON.stringify(changed),ethers)).classification,'rejected');
    }
    console.log(name,'verified; four modified bundles rejected');
  }
  const now=Date.now(),policy={version:'1.0',maxAgeMinutes:60,blockMinor:false};
  const obs=[{provider:'GitHub',classification:'synthetic',indicator:'none',observedAt:now},{provider:'DigitalOcean',classification:'synthetic',indicator:'major',observedAt:now}];
  assert.equal(replay(obs,policy,now,'synthetic').verdict,'BLOCK');
  assert.equal(replay(obs,policy,now,'production').verdict,'HOLD');
  assert.equal(replay([...obs,{...obs[0],indicator:'major'}],policy,now,'synthetic').verdict,'HOLD');
  assert.equal(replay(obs,policy,now+3600001,'synthetic').verdict,'HOLD');
  assert.equal((await verify('x'.repeat(262145),ethers)).classification,'rejected');
  console.log('Policy isolation, incident, contradiction, freshness and size checks passed');
})().catch(e=>{console.error(e);process.exitCode=1});
