const { createHash, timingSafeEqual } = require('node:crypto');
const { PrimusCoreTLS } = require('@primuslabs/zktls-core-sdk');
const URL = 'https://status.digitalocean.com/api/v2/status.json';
const TOKEN_HASH = '8e84e679f62f0d7e0a4c3f81a4909a04cdd53be8a2d1cb336c7d76f7305cfbfb';
const FIELDS = [
  { keyName: 'pageId', parseType: 'json', parsePath: '$.page.id' },
  { keyName: 'updatedAt', parseType: 'json', parsePath: '$.page.updated_at' },
  { keyName: 'indicator', parseType: 'json', parsePath: '$.status.indicator' },
  { keyName: 'description', parseType: 'json', parsePath: '$.status.description' }
];
let submitted = false;
function authorized(token) {
  if (typeof token !== 'string' || token.length !== 64) return false;
  return timingSafeEqual(createHash('sha256').update(token).digest(), Buffer.from(TOKEN_HASH, 'hex'));
}
async function quota() {
  const id = process.env.PRIMUS_APP_ID;
  if (!id || !id.toLowerCase().endsWith('11a6d') || !process.env.PRIMUS_APP_SECRET) throw new Error('Identity mismatch');
  const response = await fetch('https://api.padolabs.org/public/app/quote?appId=' + encodeURIComponent(id), { signal: AbortSignal.timeout(8000), cache: 'no-store' });
  const result = await response.json();
  if (!response.ok || Number(result.rc) !== 0 || !Number.isFinite(Number(result.result?.remainingQuota))) throw new Error('Quota unavailable');
  return { identityMatched: true, remainingQuota: Number(result.result.remainingQuota), expiryTime: result.result.expiryTime ?? null };
}
function checkProof(sdk, proof) {
  const signatureVerified = Boolean(sdk.verifyAttestation(proof));
  const sourceBound = proof.request?.url === URL && proof.request?.method === 'GET' && FIELDS.every(f => proof.reponseResolve?.some(r => r.keyName === f.keyName && r.parseType === f.parseType && r.parsePath === f.parsePath));
  let data;
  try { data = JSON.parse(proof.data); } catch { data = null; }
  const fieldsValid = Boolean(data && typeof data.pageId === 'string' && data.pageId && typeof data.indicator === 'string' && data.indicator && typeof data.description === 'string' && data.description && typeof data.updatedAt === 'string' && Number.isFinite(Date.parse(data.updatedAt)));
  const timestamp = Number(proof.timestamp);
  const timestampMs = timestamp < 1e12 ? timestamp * 1000 : timestamp;
  const timestampValid = Number.isFinite(timestampMs) && timestampMs > 0 && timestampMs <= Date.now() + 300000;
  let tamperRejected = false;
  try { tamperRejected = !sdk.verifyAttestation({ ...proof, data: proof.data + ' ' }); } catch { tamperRejected = true; }
  return { signatureVerified, sourceBound, fieldsValid, timestampValid, tamperRejected, data };
}
module.exports = async function handler(req, res) {
  res.setHeader('Cache-Control', 'no-store');
  if (req.method !== 'POST') return res.status(405).json({ error: 'POST required' });
  const body = typeof req.body === 'string' ? Object.fromEntries(new URLSearchParams(req.body)) : req.body;
  if (!authorized(body?.token)) return res.status(403).json({ error: 'Forbidden' });
  try {
    if (body.operation === 'quota') return res.status(200).json(await quota());
    if (body.operation !== 'digitalocean' || submitted) return res.status(410).json({ error: 'Unavailable' });
    const entitlement = await quota();
    if (entitlement.remainingQuota < 1) return res.status(403).json({ error: 'No free quota' });
    const sdk = new PrimusCoreTLS();
    const init = await sdk.init(process.env.PRIMUS_APP_ID, process.env.PRIMUS_APP_SECRET, 'wasm');
    if (init !== true && JSON.parse(init).retcode !== '0') throw new Error('Initialization failed');
    const request = sdk.generateRequestParams({ url: URL, method: 'GET', header: { Accept: 'application/json' }, body: '' }, FIELDS);
    request.setAttMode({ algorithmType: 'proxytls', resultType: 'plain' });
    request.setAdditionParams('EventCairn:feasibility:v1:digitalocean-proxy');
    if (submitted) return res.status(410).json({ error: 'Unavailable' });
    submitted = true;
    const proof = await sdk.startAttestation(request, 120000);
    const checks = checkProof(sdk, proof);
    const pass = checks.signatureVerified && checks.sourceBound && checks.fieldsValid && checks.timestampValid && checks.tamperRejected && proof.additionParams === 'EventCairn:feasibility:v1:digitalocean-proxy';
    return res.status(200).json({ pass, checks, ...(checks.signatureVerified ? { proof } : {}) });
  } catch (error) {
    const content = error?.data?.content;
    return res.status(500).json({ error: 'Operation failed', code: /^\d{1,7}$/.test(String(error?.code)) ? String(error.code) : 'UNKNOWN', signaturePresent: Boolean(content?.signature), balanceCheck: ['true','false'].includes(content?.balanceGreaterThanBaseValue) ? content.balanceGreaterThanBaseValue : 'unknown' });
  }
};
