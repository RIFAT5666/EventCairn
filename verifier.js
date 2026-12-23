/* EventCairn independently implements the signed encoding in the Primus Core SDK
 * 0.3.9 and the published Rust verifier. No attestation service is called. */
(function (root) {
  const TEST_SIGNER = '0xe02bd7a6c8aa401189aebb5bad755c2610940a73';
  const PRODUCTION_SIGNER = '0x5ed3176045f68617b0958a61ac1868875c98c14d';
  const FIXTURES = {
    '8d845271aa948a59a66bb99b609683494b16cbfe18f7b1269787e470ab48397e': 'Official full ciphertext fixture',
    'f329e9c2d32febf4e243189648ee0a3554e413cedf48c407c65faa778722006e': 'Official partial ciphertext fixture'
  };
  const SOURCES = {
    'https://www.githubstatus.com/api/v2/status.json': 'GitHub',
    'https://status.digitalocean.com/api/v2/status.json': 'DigitalOcean'
  };
  const SELECTORS = {
    pageId: '$.page.id', updatedAt: '$.page.updated_at',
    indicator: '$.status.indicator', description: '$.status.description'
  };
  const MAX_BYTES = 256 * 1024;
  const enc = new TextEncoder(), decoder = new TextDecoder('utf-8', {fatal:true});
  const assert = (ok, message) => { if (!ok) throw new Error(message); };
  const hex = (bytes) => Array.from(bytes, b => b.toString(16).padStart(2, '0')).join('');
  const unhex = (s, n) => {
    assert(typeof s === 'string' && /^[0-9a-f]+$/i.test(s) && s.length % 2 === 0 && (n === undefined || s.length === n*2), 'Invalid hexadecimal field');
    return Uint8Array.from(s.match(/../g), x => parseInt(x,16));
  };
  async function hashBytes(bytes) { return hex(new Uint8Array(await crypto.subtle.digest('SHA-256', bytes))); }
  function digest(p, ethers) {
    const u = ethers.utils;
    assert(p && typeof p === 'object' && p.request && Array.isArray(p.reponseResolve), 'Invalid signed envelope');
    const request = ['url','header','method','body'].map(k => p.request[k]);
    assert(request.every(v => typeof v === 'string'), 'Invalid request encoding');
    assert(p.reponseResolve.length > 0 && p.reponseResolve.length <= 16, 'Unsupported selector count');
    const resolve = p.reponseResolve.flatMap(r => ['keyName','parseType','parsePath'].map(k => r[k]));
    assert(resolve.every(v => typeof v === 'string'), 'Invalid selector encoding');
    assert([p.data,p.attConditions,p.additionParams].every(v => typeof v === 'string'), 'Invalid signed strings');
    assert(Number.isSafeInteger(p.timestamp) && p.timestamp > 0, 'Invalid signed timestamp');
    assert(typeof p.recipient === 'string' && u.isAddress(p.recipient), 'Invalid recipient');
    const rh = u.keccak256(u.solidityPack(['string','string','string','string'],request));
    const sh = u.keccak256(u.solidityPack(resolve.map(()=>'string'),resolve));
    return u.keccak256(u.solidityPack(['address','bytes32','bytes32','string','string','uint64','string'],[p.recipient,rh,sh,p.data,p.attConditions,p.timestamp,p.additionParams]));
  }
  async function decryptFixture(p, keyHex) {
    const parsed = JSON.parse(p.data), types = Object.keys(parsed);
    assert(types.length === 1 && ['CompleteHttpResponseCiphertext','PartialHttpResponseCiphertext'].includes(types[0]), 'Unsupported ciphertext format');
    const partial = types[0].startsWith('Partial');
    const payload = JSON.parse(parsed[types[0]]);
    assert(Array.isArray(payload.packets) && payload.packets.length === 1, 'Unsupported packet count');
    const records = payload.packets[0].records;
    assert(Array.isArray(records) && records.length > 0 && records.length <= 32, 'Invalid records');
    const key = await crypto.subtle.importKey('raw',unhex(keyHex,16),'AES-CTR',false,['encrypt']);
    async function stream(nonce, id, length) {
      const ctr = new Uint8Array(16); ctr.set(nonce);
      new DataView(ctr.buffer).setUint32(12,id);
      return new Uint8Array(await crypto.subtle.encrypt({name:'AES-CTR',counter:ctr,length:32},key,new Uint8Array(length)));
    }
    let result = '';
    for (const r of records) {
      const c = unhex(r.ciphertext), nonce = unhex(r.nonce,12);
      assert(c.length <= MAX_BYTES,'Ciphertext too large');
      let counters;
      if (partial) {
        assert(Array.isArray(r.blocks) && r.blocks.length <= 4096,'Invalid partial blocks');
        const out = []; let last = -1;
        for (const block of r.blocks) {
          assert(Number.isInteger(block.id) && block.id > last && block.id < 100000 && Array.isArray(block.mask) && block.mask.length === 16 && block.mask.every(x=>x===0||x===1),'Invalid block mask');
          last=block.id;
          const bytes=await stream(nonce,block.id+2,16);
          bytes.forEach((b,i)=>{if(block.mask[i])out.push(b);});
        }
        assert(out.length===c.length,'Partial length mismatch'); counters=out;
      } else counters=await stream(nonce,2,c.length);
      const plaintext=decoder.decode(c.map((b,i)=>b^counters[i]));
      if(partial) result+=plaintext;
      else {
        assert(Array.isArray(r.json_block_positions) && r.json_block_positions.length <= 256,'Invalid JSON positions');
        const chars=Array.from(plaintext);
        for(const pos of r.json_block_positions){
          assert(Array.isArray(pos)&&pos.length===2&&pos.every(Number.isInteger)&&pos[0]>=0&&pos[1]>=pos[0]&&pos[0]<chars.length&&pos[1]<MAX_BYTES,'Invalid JSON range');
          result+=chars.slice(pos[0],pos[1]+1).join('');
        }
      }
      assert(result.length<=MAX_BYTES,'Decoded content too large');
    }
    const value=JSON.parse(result);
    const legacy=value?.data?.user?.result?.legacy, core=value?.data?.user?.result?.core;
    assert(Number.isSafeInteger(legacy?.followers_count) && typeof core?.screen_name==='string','Expected official fixture fields absent');
    return {followers:legacy.followers_count, account:core.screen_name};
  }
  function supportedSource(request) {
    return Boolean(request && Object.hasOwn(SOURCES,request.url) && request.method==='GET' && request.body==='');
  }
  async function verify(raw, ethers, now=Date.now()) {
    const checks=[]; const pass=(name, detail)=>checks.push({name,detail,pass:true});
    const report={classification:'rejected',checks,eligible:false,now};
    try {
      assert(typeof raw==='string' && enc.encode(raw).length<=MAX_BYTES,'Input exceeds 256 KiB');
      report.sha256=await hashBytes(enc.encode(raw));
      pass('Input bounds','JSON, at most 256 KiB');
      const obj=JSON.parse(raw), p=obj.public_data||obj;
      const encrypted=Boolean(obj.public_data);
      assert(Array.isArray(p.signatures)&&p.signatures.length===1&&/^0x[0-9a-f]{130}$/i.test(p.signatures[0]),'Expected one 65-byte signature');
      assert(['1b','1c'].includes(p.signatures[0].slice(-2).toLowerCase()),'Unsupported recovery ID');
      const h=digest(p,ethers); report.signedDigest=h;
      report.signer=ethers.utils.recoverAddress(h,p.signatures[0]).toLowerCase();
      report.source=p.request.url; report.timestamp=p.timestamp;
      const isFixture=Boolean(FIXTURES[report.sha256]);
      if (encrypted) {
        assert(report.signer===TEST_SIGNER,'Fixture signature does not recover the pinned test signer');
        assert(isFixture,'Encrypted inputs require a pinned official fixture. The detached key is outside the signed envelope.');
        pass('Signature','Recovered pinned Primus test signer');
        assert(new URL(p.request.url).origin==='https://x.com' && p.request.method==='GET','Fixture source mismatch');
        pass('Source binding','Exact published bundle hash and signed request');
        report.fields=await decryptFixture(p,obj.private_data?.aes_key);
        pass('Ciphertext','Decoded both required fields from signed ciphertext and pinned key');
        report.classification='official-test'; report.name=FIXTURES[report.sha256];
        report.ageMs=now-p.timestamp;
        pass('Trust domain','Historical test signer; excluded from incident policies');
        return report;
      }
      assert(report.signer===PRODUCTION_SIGNER,'Signer is outside the SDK 0.3.9 production allowlist');
      pass('Signature','Recovered the pinned SDK production signer');
      assert(supportedSource(p.request),'Exact supported service endpoint, method and empty body required');
      pass('Source binding','Exact signed HTTPS URL and method');
      assert(p.reponseResolve.length===4&&new Set(p.reponseResolve.map(x=>x.keyName)).size===4&&p.reponseResolve.every(x=>Object.hasOwn(SELECTORS,x.keyName)&&x.parseType==='json'&&SELECTORS[x.keyName]===x.parsePath),'Required signed selectors do not match');
      const conditions=JSON.parse(p.attConditions);
      assert(Array.isArray(conditions)&&conditions.length===4&&conditions.every(c=>c.op==='NONE'&&Object.values(SELECTORS).includes(c.field))&&new Set(conditions.map(c=>c.field)).size===4,'Unsupported reveal conditions');
      assert(['','{}','{"Accept":"application/json"}','{"accept":"application/json"}'].includes(p.request.header),'Unsupported signed headers');
      assert(p.recipient.toLowerCase()==='0x0000000000000000000000000000000000000000','Unexpected recipient');
      const data=JSON.parse(p.data);
      assert(data&&typeof data==='object'&&!Array.isArray(data)&&Object.keys(data).length===4&&Object.keys(SELECTORS).every(k=>typeof data[k]==='string'&&data[k].length>0&&data[k].length<=2048),'Unsupported plain field format');
      assert(['none','minor','major','critical','maintenance'].includes(data.indicator),'Unknown status indicator');
      const updated=Date.parse(data.updatedAt);
      assert(Number.isFinite(updated)&&updated<=p.timestamp+300000,'Invalid provider timestamp');
      pass('Field binding','Four signed JSON reveal selectors and typed values');
      assert(p.timestamp>=1e12&&p.timestamp<=now+300000,'Invalid/future signed timestamp');
      report.ageMs=now-p.timestamp;
      report.fields=data; report.provider=SOURCES[p.request.url];
      report.classification='production'; report.name=report.provider+' status';
      report.eligible=report.ageMs<=3600000;
      checks.push({name:'Freshness',detail:report.eligible?'Attestation within 60 minutes':'Historical production evidence; excluded by default',pass:report.eligible});
      return report;
    } catch(error) {
      checks.push({name:'Rejected',detail:error.message.slice(0,240),pass:false});
      return report;
    }
  }
  // Replay never mixes evidence domains. Missing, stale or contradictory values fail closed.
  function replay(observations, policy, asOf, mode) {
    const ids=['GitHub','DigitalOcean'], steps=[];
    for(const provider of ids){
      const pool=observations.filter(x=>x.provider===provider&&x.classification===mode&&x.observedAt<=asOf&&asOf-x.observedAt<=policy.maxAgeMinutes*60000);
      const latest=pool.sort((a,b)=>b.observedAt-a.observedAt);
      if(!latest.length){steps.push({provider,status:'unknown',reason:'No fresh eligible observation'});continue;}
      const same=latest.filter(x=>x.observedAt===latest[0].observedAt);
      const conflict=new Set(same.map(x=>x.indicator)).size>1;
      steps.push({provider,status:conflict?'conflict':latest[0].indicator,reason:conflict?'Conflicting observations for the same provider and time':'Latest eligible observation',observedAt:latest[0].observedAt});
    }
    const invalid=steps.some(x=>['unknown','conflict'].includes(x.status));
    const down=steps.some(x=>['major','critical'].includes(x.status));
    const degraded=steps.some(x=>['minor','maintenance'].includes(x.status));
    const verdict=invalid?'HOLD':down?'BLOCK':degraded&&policy.blockMinor?'BLOCK':degraded?'REVIEW':'ALLOW';
    return {policy,asOf,mode,steps,verdict};
  }
  root.EventCairn={verify,replay,digest,hashBytes,supportedSource,MAX_BYTES,FIXTURES,TEST_SIGNER,PRODUCTION_SIGNER};
})(globalThis);
