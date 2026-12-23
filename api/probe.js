const { timingSafeEqual } = require('node:crypto');
const { PrimusCoreTLS } = require('@primuslabs/zktls-core-sdk');
const url = 'https://api.coingecko.com/api/v3/simple/price?vs_currencies=usd&ids=bitcoin&names=Bitcoin&symbols=btc&include_last_updated_at=true';
const header = { 'user-agent': 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/144.0.0.0 Safari/537.36' };
const fields = [
  { keyName: 'bitcoinusd', parseType: 'json', parsePath: '$.bitcoin.usd' },
  { keyName: 'lastUpdated', parseType: 'json', parsePath: '$.bitcoin.last_updated_at' },
];
let attempted = false;
function authorized(token) {
  const expected = process.env.PROBE_TOKEN;
  if (!expected || typeof token !== 'string') return false;
  const a = Buffer.from(token), b = Buffer.from(expected);
  return a.length === b.length && timingSafeEqual(a, b);
}
async function quota() {
  const response = await fetch('https://api.padolabs.org/public/app/quote?appId=' + encodeURIComponent(process.env.PRIMUS_APP_ID), { signal: AbortSignal.timeout(8000), cache: 'no-store' });
  const data = await response.json();
  if (!response.ok || Number(data.rc) !== 0 || !data.result) throw new Error('Quota unavailable');
  return { projectSuffix: process.env.PRIMUS_APP_ID.slice(-5), remainingQuota: data.result.remainingQuota, expiryTime: data.result.expiryTime ?? null };
}
function failure(error) {
  const content = error?.data?.content;
  const balance = content?.balanceGreaterThanBaseValue;
  let extraData = 'absent';
  if (typeof content?.extraData === 'string' && content.extraData.trim()) {
    try { JSON.parse(content.extraData); extraData = 'json'; } catch { extraData = 'invalid_json'; }
  }
  return { code: /^-?[0-9]{1,7}$/.test(String(error?.code)) ? String(error.code) : 'UNKNOWN',
    balanceCheck: balance === 'true' || balance === 'false' ? balance : 'unknown',
    signaturePresent: Boolean(content?.signature), extraData };
}
async function handler(req, res) {
  res.setHeader('Cache-Control', 'no-store');
  if (req.method !== 'POST') return res.status(405).json({ error: 'POST required' });
  const body = typeof req.body === 'string' ? Object.fromEntries(new URLSearchParams(req.body)) : req.body;
  if (!authorized(body?.token)) return res.status(403).json({ error: 'Forbidden' });
  if (body.operation === 'quota') {
    try { return res.status(200).json(await quota()); } catch { return res.status(503).json({ error: 'Quota unavailable' }); }
  }
  if (body.operation !== 'coingecko' || attempted) return res.status(410).json({ error: 'Live operation unavailable' });
  if (!process.env.PRIMUS_APP_ID || !process.env.PRIMUS_APP_SECRET) return res.status(503).json({ error: 'Configuration unavailable' });
  try {
    const available = await quota();
    if (!(Number(available.remainingQuota) > 0)) return res.status(503).json({ error: 'No available quota' });
    const sdk = new PrimusCoreTLS();
    const init = await sdk.init(process.env.PRIMUS_APP_ID, process.env.PRIMUS_APP_SECRET, 'wasm');
    if (init !== true && JSON.parse(init).retcode !== '0') throw new Error('Initialization failed');
    const request = sdk.generateRequestParams({ url, method: 'GET', header, body: '' }, fields);
    request.setAttMode({ algorithmType: 'mpctls', resultType: 'plain' });
    request.setAdditionParams('EventCairn:market-feed:v1:coingecko');
    if (attempted) return res.status(410).json({ error: 'Live operation unavailable' });
    attempted = true;
    const attestation = await sdk.startAttestation(request, 120000);
    const verified = sdk.verifyAttestation(attestation);
    const bound = attestation.request?.url === url && attestation.request?.method === 'GET' &&
      fields.every(f => attestation.reponseResolve?.some(r => r.keyName === f.keyName && r.parsePath === f.parsePath && r.parseType === f.parseType));
    const values = JSON.parse(attestation.data);
    const price = Number(values.bitcoinusd), updated = Number(values.lastUpdated);
    const validFields = Number.isFinite(price) && price > 0 && Number.isSafeInteger(updated) && updated > 0;
    let tamperRejected = false;
    try { tamperRejected = !sdk.verifyAttestation({ ...attestation, data: attestation.data + ' ' }); } catch { tamperRejected = true; }
    if (!verified || !bound || !validFields || !tamperRejected) return res.status(422).json({ error: 'Verification failed', verified, bound, validFields, tamperRejected });
    return res.status(200).json({ verified, bound, validFields, tamperRejected, price, updated, attestation });
  } catch (error) {
    return res.status(500).json({ error: 'Probe failed', ...failure(error) });
  }
}
module.exports = handler;
