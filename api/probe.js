const { timingSafeEqual } = require('node:crypto');
const { PrimusCoreTLS } = require('@primuslabs/zktls-core-sdk');
const sources = {
  github: 'https://www.githubstatus.com/api/v2/status.json',
  digitalocean: 'https://status.digitalocean.com/api/v2/status.json',
};
const fields = [
  { keyName: 'pageId', parseType: 'json', parsePath: '$.page.id' },
  { keyName: 'updatedAt', parseType: 'json', parsePath: '$.page.updated_at' },
  { keyName: 'indicator', parseType: 'json', parsePath: '$.status.indicator' },
  { keyName: 'description', parseType: 'json', parsePath: '$.status.description' },
];
let running = false;
let initialized;
const attempted = new Set();
const dns = require('node:dns').promises;
const tls = require('node:tls');
const primusHost = 'api2.padolabs.org';
function bounded(work, milliseconds = 6000) {
  return new Promise(resolve => {
    const timer = setTimeout(() => resolve({ ok: false, error: 'TIMEOUT' }), milliseconds);
    Promise.resolve().then(work).then(
      value => { clearTimeout(timer); resolve({ ok: true, value }); },
      error => { clearTimeout(timer); resolve({ ok: false, error: String(error?.code || error?.name || 'ERROR').slice(0, 60) }); }
    );
  });
}
function checkTls() {
  return new Promise((resolve, reject) => {
    const socket = tls.connect({ host: primusHost, port: 443, servername: primusHost, rejectUnauthorized: true });
    socket.setTimeout(5000, () => socket.destroy(Object.assign(new Error('Timeout'), { code: 'TIMEOUT' })));
    socket.once('secureConnect', () => { const protocol = socket.getProtocol(); socket.end(); resolve(protocol); });
    socket.once('error', reject);
  });
}
function checkWebSocket(path) {
  return new Promise((resolve, reject) => {
    const socket = new WebSocket('wss://' + primusHost + '/' + path);
    const timer = setTimeout(() => { socket.close(); reject(Object.assign(new Error('Timeout'), { code: 'TIMEOUT' })); }, 5000);
    socket.addEventListener('open', () => { clearTimeout(timer); socket.close(); resolve('OPEN'); }, { once: true });
    socket.addEventListener('error', () => { clearTimeout(timer); reject(Object.assign(new Error('WebSocket failed'), { code: 'WEBSOCKET_ERROR' })); }, { once: true });
  });
}
async function checkConnectivity() {
  const [dnsResult, tlsResult, proxy, algorithm, algorithmProxy] = await Promise.all([
    bounded(() => dns.lookup(primusHost, { all: true })), bounded(checkTls),
    bounded(() => checkWebSocket('algoproxy')), bounded(() => checkWebSocket('algorithm')),
    bounded(() => checkWebSocket('algorithm-proxy')),
  ]);
  return { host: primusHost, runtime: process.version, region: process.env.VERCEL_REGION || null, dns: dnsResult, tls: tlsResult, websocket: { proxy, algorithm, algorithmProxy } };
}
function summarizeProofFailure(error) {
  if (error?.code !== '00104' || !error.data || typeof error.data !== 'object') return undefined;
  const content = error.data.content && typeof error.data.content === 'object' ? error.data.content : {};
  const balance = content.balanceGreaterThanBaseValue;
  let extraData = 'non_string', reportedCode;
  if (content.extraData == null || content.extraData === '') extraData = 'absent';
  else if (typeof content.extraData === 'string') {
    if (!content.extraData.trim()) extraData = 'absent';
    else try {
      const parsed = JSON.parse(content.extraData);
      extraData = 'json';
      const code = String(parsed?.errorCode ?? '');
      if (['00104','-1200010','-1002001','-1002002','-1002003','-1002004','-1002005'].includes(code)) reportedCode = code;
    } catch { extraData = 'invalid_json'; }
  }
  return { balanceCheck: balance === 'true' || balance === 'false' ? balance : 'unknown', signaturePresent: Boolean(content.signature), extraData, ...(reportedCode ? { reportedCode } : {}) };
}
async function readQuota() {
  if (!process.env.PRIMUS_APP_ID) throw new Error('Missing project');
  const response = await fetch('https://api.padolabs.org/public/app/quote?appId=' + encodeURIComponent(process.env.PRIMUS_APP_ID), { signal: AbortSignal.timeout(8000), cache: 'no-store' });
  if (!response.ok) throw new Error('Quota unavailable');
  const body = await response.json();
  if (Number(body.rc) !== 0 || !body.result) throw new Error('Quota unavailable');
  return { projectSuffix: process.env.PRIMUS_APP_ID.slice(-5), remainingQuota: body.result.remainingQuota, expiryTime: body.result.expiryTime ?? null };
}
function authorized(token) {
  const expected = process.env.PROBE_TOKEN;
  if (!expected || typeof token !== 'string') return false;
  const actualBuffer = Buffer.from(token);
  const expectedBuffer = Buffer.from(expected);
  return actualBuffer.length === expectedBuffer.length && timingSafeEqual(actualBuffer, expectedBuffer);
}
async function getSdk() {
  if (!initialized) {
    initialized = (async () => {
      const sdk = new PrimusCoreTLS();
      const result = await sdk.init(process.env.PRIMUS_APP_ID, process.env.PRIMUS_APP_SECRET, 'wasm');
      if (result !== true && JSON.parse(result).retcode !== '0') throw new Error('Initialization failed');
      return sdk;
    })();
  }
  return initialized;
}
async function handler(req, res) {
  res.setHeader('Cache-Control', 'no-store');
  if (req.method !== 'POST') return res.status(405).json({ error: 'POST required' });
  const body = typeof req.body === 'string' ? Object.fromEntries(new URLSearchParams(req.body)) : req.body;
  if (!authorized(body?.token)) return res.status(403).json({ error: 'Forbidden' });
  const operation = body.operation;
  if (operation === 'digitalocean') return res.status(410).json({ error: 'Operation disabled' });
  if (operation === 'quota') {
    try { return res.status(200).json(await readQuota()); } catch { return res.status(503).json({ error: 'Quota unavailable' }); }
  }
  if (operation === 'connectivity') return res.status(200).json(await checkConnectivity());
  if (operation !== 'health' && !Object.hasOwn(sources, operation)) return res.status(400).json({ error: 'Invalid operation' });
  if (!process.env.PRIMUS_APP_ID || !process.env.PRIMUS_APP_SECRET) return res.status(503).json({ error: 'Credentials not configured' });
  if (running) return res.status(409).json({ error: 'Busy' });
  running = true;
  try {
    if (operation === 'github') {
      const quota = await readQuota();
      if (!(Number(quota.remainingQuota) > 0)) return res.status(503).json({ error: 'No available quota' });
    }
    const sdk = await getSdk();
    if (operation === 'health') return res.status(200).json({ sdk: '0.3.9', backend: 'wasm', platform: process.platform, arch: process.arch, node: process.version, init: 'success', configured: true });
    if (attempted.has(operation)) return res.status(409).json({ error: 'Already attempted in this instance' });
    // The owner controls the token and invokes each provider once. No retries.
    // The in-memory guard is advisory in a serverless environment.
    const request = sdk.generateRequestParams({ url: sources[operation], method: 'GET', header: { Accept: 'application/json' }, body: '' }, fields);
    request.setAdditionParams('EventCairn:feasibility:v1:' + operation);
    attempted.add(operation);
    const attestation = await sdk.startAttestation(request, 120000);
    const verified = sdk.verifyAttestation(attestation);
    const modified = { ...attestation, data: attestation.data + ' ' };
    let modifiedRejected = false;
    try { modifiedRejected = !sdk.verifyAttestation(modified); } catch { modifiedRejected = true; }
    return res.status(200).json({ operation, verified, modifiedRejected, attestation });
  } catch (error) {
    const proofFailure = summarizeProofFailure(error);
    return res.status(500).json({ error: 'Probe failed', code: typeof error?.code === 'string' ? error.code.slice(0, 30) : 'UNKNOWN', ...(proofFailure ? { proofFailure } : {}) });
  } finally {
    running = false;
  }
}
module.exports = handler;
