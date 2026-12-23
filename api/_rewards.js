// SLKC one-time verified reward codes — shared logic.
// Storage: Upstash Redis REST (Vercel KV). No npm dependencies; plain fetch.
// Codes are stored only as SHA-256 hashes. Plaintext is returned exactly once
// at issuance (admin) — except the referrer reward, which is derived by HMAC
// from the booking id so a notification retry can regenerate it without ever
// storing it in plaintext.
import crypto from 'node:crypto';

export const ALPHABET = 'ABCDEFGHJKMNPQRSTUVWXYZ23456789'; // no I,L,O,0,1
export const PRICES = { fresh: 15, deep: 25, elite: 45, monthly: 20 };
export const SERVICE_LABELS = { fresh: 'Fresh', deep: 'Deep', elite: 'Elite', monthly: 'Monthly' };
export const REWARD_AMOUNT = 5;
export const ADDONS = { 'Deodorize': 5, 'Fresh laces': 5, 'Rush it': 10, 'Protect spray': 8 };
export const EXPIRY_DAYS = { referral_invite: 90, quote: 60, referrer_reward: 90 };
export const TIME_SLOTS = [
  '8:00 AM','8:30 AM','9:00 AM','9:30 AM','10:00 AM','10:30 AM','11:00 AM','11:30 AM',
  '12:00 PM','12:30 PM','1:00 PM','1:30 PM','2:00 PM','2:30 PM','3:00 PM','3:30 PM',
  '4:00 PM','4:30 PM','5:00 PM','5:30 PM','6:00 PM','6:30 PM','7:00 PM',
];

export function sha256(s) {
  return crypto.createHash('sha256').update(String(s)).digest('hex');
}
export function normalizeCode(code) {
  return String(code || '').trim().toUpperCase().replace(/\s+/g, '');
}
export function normalizeName(name) {
  const clean = String(name || '').trim().replace(/[^A-Za-z ]/g, '').replace(/\s+/g, ' ');
  const first = (clean.split(' ')[0] || 'SLKC').toUpperCase().slice(0, 12);
  return first || 'SLKC';
}
export function normalizePhone(phone) {
  const digits = String(phone || '').replace(/\D/g, '');
  return digits.length === 11 && digits.startsWith('1') ? digits.slice(1) : digits;
}
export function phoneHash(phone) {
  const p = normalizePhone(phone);
  return p ? sha256('phone:' + p) : '';
}
function suffixFromBytes(bytes) {
  let out = '';
  for (let i = 0; i < 6; i++) out += ALPHABET[bytes[i] % ALPHABET.length];
  return out;
}
export function generateCode(name) {
  return normalizeName(name) + '-' + suffixFromBytes(crypto.randomBytes(6));
}
// Deterministic referrer-reward code: same booking id + secret => same code,
// so notification retries regenerate it; nothing plaintext is stored.
export function deriveReferrerCode(name, bookingId, secret) {
  const mac = crypto.createHmac('sha256', String(secret)).update('referrer:' + bookingId).digest();
  return normalizeName(name) + '-' + suffixFromBytes(mac);
}
export function codeKey(code) {
  return 'slkc:code:' + sha256(normalizeCode(code));
}
export function codeId(code) {
  return sha256(normalizeCode(code));
}

export function kvConfig(env = process.env) {
  const url = env.KV_REST_API_URL || env.UPSTASH_REDIS_REST_URL || '';
  const token = env.KV_REST_API_TOKEN || env.UPSTASH_REDIS_REST_TOKEN || '';
  return url && token ? { url: url.replace(/\/$/, ''), token } : null;
}

// Minimal Upstash REST client. fetchFn injectable for tests.
export function createRedis(env = process.env, fetchFn = fetch) {
  const cfg = kvConfig(env);
  if (!cfg) return null;
  async function cmd(...args) {
    const r = await fetchFn(cfg.url, {
      method: 'POST',
      headers: { Authorization: 'Bearer ' + cfg.token, 'Content-Type': 'application/json' },
      body: JSON.stringify(args.map(String)),
    });
    const data = await r.json().catch(() => ({}));
    if (!r.ok || data.error) throw new Error('redis_error');
    return data.result;
  }
  async function pipeline(commands) {
    const r = await fetchFn(cfg.url + '/pipeline', {
      method: 'POST',
      headers: { Authorization: 'Bearer ' + cfg.token, 'Content-Type': 'application/json' },
      body: JSON.stringify(commands.map((c) => c.map(String))),
    });
    const data = await r.json().catch(() => []);
    if (!r.ok || !Array.isArray(data)) throw new Error('redis_error');
    return data.map((d) => {
      if (d && d.error) throw new Error('redis_error');
      return d ? d.result : null;
    });
  }
  return { cmd, pipeline };
}

export function makeCodeRecord({ type, ownerName, ownerPhone, referrerName, referrerPhone, now = Date.now() }) {
  const expiresAt = now + EXPIRY_DAYS[type] * 86400000;
  return {
    type,
    amount: REWARD_AMOUNT,
    service: 'deep',
    ownerName: String(ownerName || '').slice(0, 60),
    ownerPhoneHash: phoneHash(ownerPhone),
    referrerName: String(referrerName || '').slice(0, 60),
    referrerPhoneHash: phoneHash(referrerPhone),
    status: 'active',
    createdAt: now,
    expiresAt,
  };
}

// Issue a fresh random code. Retries on the (astronomically unlikely) collision.
export async function issueCode(redis, { type, ownerName, ownerPhone, referrerName, referrerPhone }) {
  for (let attempt = 0; attempt < 5; attempt++) {
    const code = generateCode(ownerName || referrerName);
    const record = makeCodeRecord({ type, ownerName, ownerPhone, referrerName, referrerPhone });
    const ttl = Math.ceil((record.expiresAt - Date.now()) / 1000) + 86400; // keep record a day past expiry for admin visibility
    const set = await redis.cmd('SET', codeKey(code), JSON.stringify(record), 'NX', 'EX', ttl);
    if (set === 'OK') {
      await redis.cmd('ZADD', 'slkc:codes:index', record.createdAt, codeId(code));
      return { code, record };
    }
  }
  throw new Error('issue_failed');
}

export async function peekCode(redis, code) {
  const raw = await redis.cmd('GET', codeKey(code));
  if (!raw) return null;
  try { return JSON.parse(raw); } catch { return null; }
}

export function isUsable(record, now = Date.now()) {
  return !!record && record.status === 'active' && record.expiresAt > now;
}

// Rate limit: fixed window counter. Returns true if allowed.
export async function rateLimit(redis, bucket, limit, windowSec) {
  const key = 'slkc:rl:' + bucket;
  const [count] = await redis.pipeline([
    ['INCR', key],
    ['EXPIRE', key, windowSec, 'NX'],
  ]);
  return Number(count) <= limit;
}

const CONSUME_LUA = `
local idemKey = KEYS[1]
local existing = redis.call('GET', idemKey)
if existing then
  return cjson.encode({status='duplicate', bookingId=existing})
end
local codeKey = KEYS[2]
local now = tonumber(ARGV[1])
local service = ARGV[2]
local friendPhoneHash = ARGV[3]
local bookingId = ARGV[4]
local bookingJson = ARGV[5]
local referrerKey = ARGV[6]
local referrerJson = ARGV[7]
local referrerTtl = tonumber(ARGV[8])
local discount = 0
local codeType = ''
if codeKey ~= '' then
  local raw = redis.call('GET', codeKey)
  if not raw then return cjson.encode({status='invalid_code'}) end
  local rec = cjson.decode(raw)
  if rec.status ~= 'active' or tonumber(rec.expiresAt) <= now then
    return cjson.encode({status='invalid_code'})
  end
  if service ~= 'deep' then return cjson.encode({status='invalid_code'}) end
  if rec.type == 'referral_invite' and rec.referrerPhoneHash ~= '' and rec.referrerPhoneHash == friendPhoneHash then
    return cjson.encode({status='invalid_code'})
  end
  rec.status = 'redeemed'
  rec.redeemedAt = now
  rec.bookingId = bookingId
  local ttl = redis.call('TTL', codeKey)
  if ttl and ttl > 0 then
    redis.call('SET', codeKey, cjson.encode(rec), 'EX', ttl)
  else
    redis.call('SET', codeKey, cjson.encode(rec))
  end
  discount = tonumber(rec.amount) or 5
  codeType = rec.type
  if rec.type == 'referral_invite' and referrerKey ~= '' then
    redis.call('SET', referrerKey, referrerJson, 'NX', 'EX', referrerTtl)
    redis.call('ZADD', 'slkc:codes:index', now, string.sub(referrerKey, 11))
  end
end
redis.call('SET', 'slkc:booking:' .. bookingId, bookingJson, 'EX', 7776000)
redis.call('ZADD', 'slkc:bookings:index', now, bookingId)
redis.call('SET', idemKey, bookingId, 'EX', 604800)
return cjson.encode({status='ok', bookingId=bookingId, discount=discount, codeType=codeType})
`;

// Atomically: idempotency check + code consume + booking record +
// referrer-reward issuance. Referrer code plaintext is derived in JS and
// only its hash-keyed record is written; the plaintext goes to Stockton's
// notification, never to the friend's response.
export async function consumeAndBook(redis, { code, service, phone, booking, referrer }) {
  const now = Date.now();
  let referrerKey = '';
  let referrerJson = '';
  let referrerTtl = 0;
  if (referrer && referrer.code) {
    const record = makeCodeRecord({
      type: 'referrer_reward',
      ownerName: referrer.name,
      ownerPhone: referrer.phone,
      referrerName: referrer.name,
      referrerPhone: referrer.phone,
      now,
    });
    referrerKey = codeKey(referrer.code);
    if (referrer.phoneHash) { record.ownerPhoneHash = referrer.phoneHash; record.referrerPhoneHash = referrer.phoneHash; }
    referrerJson = JSON.stringify(record);
    referrerTtl = Math.ceil((record.expiresAt - now) / 1000) + 86400;
  }
  const result = await redis.cmd(
    'EVAL', CONSUME_LUA, 2,
    'slkc:idem:' + sha256(booking.idempotencyKey),
    code ? codeKey(code) : '',
    now, service, phoneHash(phone), booking.id, JSON.stringify(booking),
    referrerKey, referrerJson, referrerTtl,
  );
  return JSON.parse(result);
}

export function adminAuthorized(req, env = process.env) {
  const secret = env.REWARD_ADMIN_SECRET || '';
  if (!secret) return false;
  const given = String((req.headers && (req.headers['x-admin-secret'] || req.headers['X-Admin-Secret'])) || '');
  if (!given) return false;
  const a = crypto.createHash('sha256').update(given).digest();
  const b = crypto.createHash('sha256').update(secret).digest();
  return crypto.timingSafeEqual(a, b);
}

export function clientIp(req) {
  const fwd = String((req.headers && req.headers['x-forwarded-for']) || '');
  return (fwd.split(',')[0] || 'unknown').trim();
}

export function todayDenver(now = new Date()) {
  return new Intl.DateTimeFormat('en-CA', { timeZone: 'America/Denver' }).format(now); // YYYY-MM-DD
}

export function validateBookingInput(body) {
  const name = String(body.name || '').trim().slice(0, 80);
  const phone = normalizePhone(body.phone);
  const service = String(body.service || '').toLowerCase();
  const date = String(body.date || '');
  const time = String(body.time || '');
  if (!name) return { error: 'missing_name' };
  if (phone.length !== 10) return { error: 'invalid_phone' };
  if (!PRICES[service]) return { error: 'invalid_service' };
  if (!/^\d{4}-\d{2}-\d{2}$/.test(date)) return { error: 'invalid_date' };
  const d = new Date(date + 'T12:00:00Z');
  if (Number.isNaN(d.getTime()) || d.toISOString().slice(0, 10) !== date) return { error: 'invalid_date' };
  if (d.getUTCDay() === 0) return { error: 'sunday_closed' };
  if (date < todayDenver()) return { error: 'past_date' };
  if (!TIME_SLOTS.includes(time)) return { error: 'invalid_time' };
  const addons = Array.isArray(body.addons) ? [...new Set(body.addons.map(String))] : [];
  if (addons.some((a) => !(a in ADDONS))) return { error: 'invalid_addon' };
  const addonsTotal = addons.reduce((sum, a) => sum + ADDONS[a], 0);
  const pay = ['Cash', 'Venmo', 'Apple Pay'].includes(body.pay) ? body.pay : 'Cash';
  return {
    name,
    phone,
    service,
    date,
    time,
    code: normalizeCode(body.code),
    quote: String(body.quote || '').trim().slice(0, 1000),
    notes: String(body.notes || body.message || '').trim().slice(0, 1000),
    addons,
    addonsTotal,
    pay,
    idempotencyKey: String(body.idempotencyKey || '').slice(0, 100) || crypto.randomUUID(),
  };
}
