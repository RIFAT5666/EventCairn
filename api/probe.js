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
  if (operation !== 'health' && !Object.hasOwn(sources, operation)) return res.status(400).json({ error: 'Invalid operation' });
  if (!process.env.PRIMUS_APP_ID || !process.env.PRIMUS_APP_SECRET) return res.status(503).json({ error: 'Credentials not configured' });
  if (running) return res.status(409).json({ error: 'Busy' });
  running = true;
  try {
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
    return res.status(500).json({ error: 'Probe failed', code: typeof error?.code === 'string' ? error.code.slice(0, 30) : 'UNKNOWN' });
  } finally {
    running = false;
  }
}
module.exports = handler;
