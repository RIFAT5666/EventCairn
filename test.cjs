const fs=require('node:fs');
const assert=require('node:assert/strict');
const ethers=require(process.env.ETHERS_FILE||'/private/tmp/eventcairn-ethers.umd.js');
require('./verifier.js');
const {verify,replay,supportedSource}=globalThis.EventCairn;
(async()=>{
  for(const name of ['attestation_data.json','partial_attestation_data.json']){
    const raw=fs.readFileSync((process.env.FIXTURE_DIR||'/private/tmp/attestlens-official-verifier/data')+'/'+name,'utf8');
    const report=await verify(raw,ethers);
    assert.equal(report.classification,'official-test',JSON.stringify(report));
    assert.equal(report.eligible,false);
    assert.equal(typeof report.fields.followers,'number');
    const plainTestSigner=JSON.stringify(JSON.parse(raw).public_data);
    assert.equal((await verify(plainTestSigner,ethers)).classification,'rejected');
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
  const source={url:'https://www.githubstatus.com/api/v2/status.json',method:'GET',body:''};
  assert.equal(supportedSource(source),true);
  for(const changed of [{...source,url:source.url+'?extra=1'},{...source,url:'https://www.githubstatus.com.evil.invalid/api/v2/status.json'},{...source,method:'POST'},{...source,body:'unexpected'}])assert.equal(supportedSource(changed),false);
  const later=[...obs,{...obs[1],indicator:'none',observedAt:now+60000}];
  assert.equal(replay(later,policy,now+60000,'synthetic').verdict,'ALLOW');
  const minor=[obs[0],{...obs[1],indicator:'minor'}];
  assert.equal(replay(minor,policy,now,'synthetic').verdict,'REVIEW');
  assert.equal(replay(minor,{version:'2.0',maxAgeMinutes:15,blockMinor:true},now,'synthetic').verdict,'BLOCK');
  assert.equal(replay(minor,{version:'2.0',maxAgeMinutes:15,blockMinor:true},now+900001,'synthetic').verdict,'HOLD');
  console.log('Policy isolation, incident, recovery, minor/strict, contradiction, exact source, test-signer isolation, freshness and size checks passed');
})().catch(e=>{console.error(e);process.exitCode=1});
