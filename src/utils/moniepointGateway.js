const crypto = require('crypto');

let cachedToken = null;

function baseUrl() {
  return (process.env.MONIEPOINT_BASE_URL || 'https://api.moniepoint.com').replace(/\/$/, '');
}

function cleanSecret(value) { return String(value || '').replace(/\s+/g, ''); }

async function getAccessToken() {
  const clientId = cleanSecret(process.env.MONIEPOINT_CLIENT_ID);
  const clientSecret = cleanSecret(process.env.MONIEPOINT_CLIENT_SECRET);
  if (!clientId || !clientSecret) throw new Error('Moniepoint client credentials are not configured.');
  const now = Date.now();
  if (cachedToken && cachedToken.expiresAt > now + 30000) return cachedToken.accessToken;

  const res = await fetch(`${baseUrl()}/oauth/token`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ grant_type: 'client_credentials', client_id: clientId, client_secret: clientSecret })
  });
  const text = await res.text();
  if (!res.ok) throw new Error(`Moniepoint token request failed (${res.status}): ${text.slice(0, 300)}`);
  const data = JSON.parse(text);
  const accessToken = data.access_token || data.accessToken;
  if (!accessToken) throw new Error('Moniepoint token response did not include an access token.');
  cachedToken = { accessToken, expiresAt: now + Number(data.expires_in || 3600) * 1000 };
  return accessToken;
}

async function gatewayRequest(path, options = {}) {
  const token = await getAccessToken();
  const started = Date.now();
  const res = await fetch(`${baseUrl()}${path}`, {
    method: options.method || 'GET',
    headers: {
      'Content-Type': 'application/json',
      'Authorization': `Bearer ${token}`,
      ...(options.headers || {})
    },
    body: options.body ? JSON.stringify(options.body) : undefined,
    signal: AbortSignal.timeout(options.timeoutMs || 10000)
  });
  const text = await res.text();
  let data = null;
  try { data = text ? JSON.parse(text) : null; } catch { data = { raw: text }; }
  return { ok: res.ok, status: res.status, data, latencyMs: Date.now() - started };
}

async function resolveAccount({ accountNumber, bankCode } = {}) {
  const acct = String(accountNumber || '').trim();
  if (!acct) throw new Error('Account number is required.');
  const bank = String(bankCode || process.env.MONIEPOINT_BANK_CODE || '').trim();
  return gatewayRequest('/v1/transactions/resolve-account', {
    method: 'POST',
    body: bank ? { accountNumber: acct, bankCode: bank } : { accountNumber: acct }
  });
}

async function createTransfer({ amount, reference, beneficiaryAccount, beneficiaryBank, narration, idempotencyKey }) {
  const idempotency = String(idempotencyKey || reference || crypto.randomUUID());
  const result = await gatewayRequest('/v1/transfers', {
    method: 'POST',
    headers: { 'Idempotency-Key': idempotency },
    body: {
      amount: Number(amount),
      reference: String(reference || ''),
      idempotencyKey: idempotency,
      narration: String(narration || 'Ajo contribution').slice(0, 100),
      beneficiary: {
        accountNumber: String(beneficiaryAccount || ''),
        bankCode: String(beneficiaryBank || process.env.MONIEPOINT_BANK_CODE || '').trim()
      }
    }
  });
  return result;
}

function verifyWebhookSignature({ rawBody, timestamp, signature }) {
  const secret = cleanSecret(process.env.MONIEPOINT_WEBHOOK_SECRET);
  if (!secret) throw new Error('MONIEPOINT_WEBHOOK_SECRET is not configured.');
  if (!timestamp || !signature) throw new Error('Missing webhook signature headers.');
  const ts = Number(timestamp);
  if (!Number.isFinite(ts)) throw new Error('Invalid webhook timestamp.');
  const tolerance = Number(process.env.WEBHOOK_TOLERANCE_SECONDS || 300);
  if (Math.abs(Date.now() - ts) > tolerance * 1000) throw new Error('Webhook timestamp outside allowed window.');

  const expected = crypto.createHmac('sha256', secret).update(`${timestamp}.${rawBody}`).digest('hex');
  const a = Buffer.from(expected);
  const b = Buffer.from(String(signature).replace(/^sha256=/i, ''));
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) throw new Error('Invalid webhook signature.');
  return true;
}

module.exports = {
  gatewayRequest,
  resolveAccount,
  createTransfer,
  verifyWebhookSignature,
  getAccessToken,
  baseUrl
};
