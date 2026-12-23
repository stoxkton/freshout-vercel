// POST /api/rewards
// Public:  {action:'check', code, service}  -> peek only, never consumes.
// Admin (header x-admin-secret): issue / list / revoke / bookings.
import {
  createRedis, issueCode, peekCode, isUsable, rateLimit, adminAuthorized,
  clientIp, sha256, normalizeCode, REWARD_AMOUNT, deriveReferrerCode, codeKey,
} from './_rewards.js';

export default async function handler(req, res) {
  if (req.method !== 'POST') return res.status(405).json({ ok: false });
  const body = req.body || {};
  const action = String(body.action || '');
  const redis = createRedis();
  if (!redis) return res.status(503).json({ ok: false, error: 'rewards_unavailable' });

  try {
    if (action === 'check') {
      const allowed = await rateLimit(redis, 'check:' + sha256(clientIp(req)).slice(0, 16), 20, 60);
      if (!allowed) return res.status(429).json({ ok: false, valid: false, message: 'Too many tries — wait a minute.' });
      const service = String(body.service || '').toLowerCase();
      if (service && service !== 'deep') {
        return res.status(200).json({ ok: true, valid: false, message: 'Reward codes are for Deep cleans only.' });
      }
      const record = await peekCode(redis, normalizeCode(body.code));
      if (!isUsable(record)) {
        // Generic on purpose: not-found / expired / already used look the same.
        return res.status(200).json({ ok: true, valid: false, message: "That code isn't valid." });
      }
      return res.status(200).json({
        ok: true,
        valid: true,
        amount: REWARD_AMOUNT,
        message: '$5 off your Deep clean — code is used when you book.',
      });
    }

    // Everything below is admin-only.
    if (!adminAuthorized(req)) return res.status(401).json({ ok: false, error: 'unauthorized' });

    if (action === 'issue') {
      const type = String(body.type || '');
      if (type !== 'referral_invite' && type !== 'quote') {
        return res.status(400).json({ ok: false, error: 'invalid_type' });
      }
      const name = String(body.name || '').trim();
      if (!name) return res.status(400).json({ ok: false, error: 'missing_name' });
      const { code, record } = await issueCode(redis, {
        type,
        ownerName: name,
        ownerPhone: body.phone,
        referrerName: type === 'referral_invite' ? name : '',
        referrerPhone: type === 'referral_invite' ? body.phone : '',
      });
      return res.status(200).json({ ok: true, code, type, expiresAt: record.expiresAt });
    }

    if (action === 'list') {
      const ids = await redis.cmd('ZRANGE', 'slkc:codes:index', 0, 99, 'REV');
      const codes = [];
      for (const id of ids || []) {
        const raw = await redis.cmd('GET', 'slkc:code:' + id);
        if (!raw) continue;
        const r = JSON.parse(raw);
        codes.push({
          id, type: r.type, status: r.status, ownerName: r.ownerName,
          referrerName: r.referrerName, createdAt: r.createdAt,
          expiresAt: r.expiresAt, redeemedAt: r.redeemedAt || null,
        });
      }
      return res.status(200).json({ ok: true, codes });
    }

    if (action === 'revoke') {
      const id = String(body.id || '');
      if (!/^[a-f0-9]{64}$/.test(id)) return res.status(400).json({ ok: false, error: 'invalid_id' });
      const raw = await redis.cmd('GET', 'slkc:code:' + id);
      if (!raw) return res.status(404).json({ ok: false, error: 'not_found' });
      const r = JSON.parse(raw);
      if (r.status === 'active') {
        r.status = 'revoked';
        const ttl = await redis.cmd('TTL', 'slkc:code:' + id);
        if (ttl > 0) await redis.cmd('SET', 'slkc:code:' + id, JSON.stringify(r), 'EX', ttl);
        else await redis.cmd('SET', 'slkc:code:' + id, JSON.stringify(r));
      }
      return res.status(200).json({ ok: true, status: r.status });
    }

    if (action === 'bookings') {
      const ids = await redis.cmd('ZRANGE', 'slkc:bookings:index', 0, 49, 'REV');
      const bookings = [];
      for (const id of ids || []) {
        const raw = await redis.cmd('GET', 'slkc:booking:' + id);
        if (raw) bookings.push(JSON.parse(raw));
      }
      return res.status(200).json({ ok: true, bookings });
    }

    if (action === 'cancel_booking') {
      const bookingId = String(body.bookingId || '');
      const reason = body.reason === 'no_show' ? 'no_show' : 'cancelled';
      if (!/^BK-[A-F0-9]{8}$/.test(bookingId)) return res.status(400).json({ ok: false, error: 'invalid_booking' });
      const raw = await redis.cmd('GET', 'slkc:booking:' + bookingId);
      if (!raw) return res.status(404).json({ ok: false, error: 'not_found' });
      const booking = JSON.parse(raw);
      if (booking.status === 'cancelled' || booking.status === 'no_show') {
        return res.status(200).json({ ok: true, bookingId, status: booking.status, referrerRevoked: !!booking.referrerRevoked, referrerAlreadyRedeemed: !!booking.referrerAlreadyRedeemed, duplicate: true });
      }
      booking.status = reason;
      booking.cancelledAt = Date.now();
      let referrerRevoked = false;
      let referrerAlreadyRedeemed = false;
      if (booking.codeType === 'referral_invite' && booking.referrerName) {
        const secret = process.env.REWARD_CODE_SECRET || process.env.REWARD_ADMIN_SECRET || '';
        if (secret) {
          const referrerCode = deriveReferrerCode(booking.referrerName, bookingId, secret);
          const key = codeKey(referrerCode);
          const recRaw = await redis.cmd('GET', key);
          if (recRaw) {
            const rec = JSON.parse(recRaw);
            if (rec.status === 'active') {
              rec.status = 'revoked';
              rec.revokedReason = 'friend_' + reason;
              const ttl = await redis.cmd('TTL', key);
              if (ttl > 0) await redis.cmd('SET', key, JSON.stringify(rec), 'EX', ttl);
              else await redis.cmd('SET', key, JSON.stringify(rec));
              referrerRevoked = true;
            } else if (rec.status === 'redeemed') {
              referrerAlreadyRedeemed = true;
            }
          }
        }
      }
      booking.referrerRevoked = referrerRevoked;
      booking.referrerAlreadyRedeemed = referrerAlreadyRedeemed;
      await redis.cmd('SET', 'slkc:booking:' + bookingId, JSON.stringify(booking), 'EX', 7776000);
      return res.status(200).json({ ok: true, bookingId, status: reason, referrerRevoked, referrerAlreadyRedeemed });
    }

    return res.status(400).json({ ok: false, error: 'unknown_action' });
  } catch (e) {
    return res.status(502).json({ ok: false, error: 'server_error' });
  }
}
