// POST /api/book
// Structured booking: {name, phone, service, date, time, code, quote, notes, idempotencyKey}
// Server recomputes price, atomically consumes a one-time reward code (Deep
// only), stores the booking, then notifies Stockton via ntfy. A referral
// invite consumed here earns the referrer their own one-time code, which is
// included ONLY in Stockton's notification so he can text it to the referrer.
// Legacy {title, message} still forwards (old clients), with no discount.
import crypto from 'node:crypto';
import {
  createRedis, validateBookingInput, consumeAndBook, peekCode, isUsable,
  deriveReferrerCode, PRICES, SERVICE_LABELS, REWARD_AMOUNT,
} from './_rewards.js';

async function notify(title, message) {
  const topic = process.env.NTFY_TOPIC;
  if (!topic) return false;
  try {
    const r = await fetch('https://ntfy.sh/' + topic, {
      method: 'POST',
      headers: { Title: title, Priority: 'high', Tags: 'shoe' },
      body: String(message).slice(0, 3500),
    });
    return r.ok;
  } catch {
    return false;
  }
}

function prettyDate(date) {
  return new Date(date + 'T12:00:00Z').toLocaleDateString('en-US', {
    weekday: 'short', month: 'short', day: 'numeric', timeZone: 'UTC',
  });
}

export default async function handler(req, res) {
  if (req.method !== 'POST') return res.status(405).json({ ok: false });
  const body = req.body || {};

  // Legacy path: pre-structured clients. No code, no discount.
  if (!body.service && body.message) {
    const ok = await notify(body.title || 'New SLKC booking', body.message);
    return res.status(ok ? 200 : 502).json({ ok });
  }

  const input = validateBookingInput(body);
  if (input.error) return res.status(400).json({ ok: false, error: input.error });

  const redis = createRedis();
  const bookingId = 'BK-' + crypto.randomBytes(4).toString('hex').toUpperCase();
  const basePrice = PRICES[input.service] + input.addonsTotal;

  // No KV yet (or KV down at config level): bookings without a code still go
  // through by notification so the site never breaks; a code cannot be
  // honored without the store, so say so instead of faking a discount.
  if (!redis) {
    if (input.code) return res.status(503).json({ ok: false, error: 'rewards_unavailable' });
    const message = [
      `${input.name} — ${SERVICE_LABELS[input.service]} $${basePrice}`,
      `${prettyDate(input.date)} at ${input.time}`,
      `Phone: ${input.phone}`,
      input.addons.length ? `Add-ons: ${input.addons.join(', ')}` : '',
      `Paying: ${input.pay}`,
      input.quote ? `Quote: "${input.quote}"` : '',
    ].filter(Boolean).join('\n');
    const ok = await notify('New SLKC booking', message);
    return ok
      ? res.status(200).json({ ok: true, bookingId, total: basePrice, discount: 0 })
      : res.status(502).json({ ok: false, error: 'notify_failed' });
  }

  try {
    // Peek first only to learn referrer details for deriving their reward
    // code. The Lua consume re-validates everything atomically; a peek race
    // can never double-spend.
    let referrer = null;
    if (input.code) {
      const record = await peekCode(redis, input.code);
      if (isUsable(record) && record.type === 'referral_invite') {
        const secret = process.env.REWARD_CODE_SECRET || process.env.REWARD_ADMIN_SECRET || '';
        if (!secret) return res.status(503).json({ ok: false, error: 'rewards_unavailable' });
        referrer = {
          name: record.referrerName || record.ownerName,
          phone: '',
          phoneHash: record.referrerPhoneHash || record.ownerPhoneHash || '',
          code: deriveReferrerCode(record.referrerName || record.ownerName, bookingId, secret),
        };
      }
    }

    const booking = {
      id: bookingId,
      idempotencyKey: input.idempotencyKey,
      name: input.name,
      phone: input.phone,
      service: input.service,
      date: input.date,
      time: input.time,
      basePrice,
      addons: input.addons,
      pay: input.pay,
      discount: input.code ? REWARD_AMOUNT : 0,
      total: basePrice - (input.code ? REWARD_AMOUNT : 0),
      codeUsed: input.code || null,
      referrerName: referrer ? referrer.name : null,
      quote: input.quote,
      notes: input.notes,
      createdAt: Date.now(),
    };

    const result = await consumeAndBook(redis, {
      code: input.code, service: input.service, phone: input.phone, booking, referrer,
    });

    if (result.status === 'invalid_code') {
      return res.status(200).json({ ok: false, error: 'invalid_code', message: "That code isn't valid." });
    }

    const discount = result.status === 'duplicate' ? null : (result.discount || 0);
    const total = discount === null ? null : basePrice - discount;

    if (result.status === 'duplicate') {
      // Same idempotency key retried: booking already stored and code already
      // consumed exactly once. Re-notify so a lost first notification heals.
      const raw = await redis.cmd('GET', 'slkc:booking:' + result.bookingId);
      const prev = raw ? JSON.parse(raw) : booking;
      const prevTotal = prev.total != null ? prev.total : basePrice;
      await notify('SLKC booking (retry)', `${prev.name} — ${SERVICE_LABELS[prev.service]} $${prevTotal}\n${prettyDate(prev.date)} at ${prev.time}\nPhone: ${prev.phone}\nBooking ${prev.id} (duplicate submit, already recorded)`);
      return res.status(200).json({ ok: true, bookingId: result.bookingId, total: prevTotal, discount: prev.discount || 0, duplicate: true });
    }

    // Persist final total on the booking record for admin/duplicate reads.
    booking.discount = discount;
    booking.total = total;
    booking.codeType = result.codeType || null;
    await redis.cmd('SET', 'slkc:booking:' + bookingId, JSON.stringify(booking), 'EX', 7776000);

    const lines = [
      `${input.name} — ${SERVICE_LABELS[input.service]} $${total}` + (discount ? ` (was $${basePrice}, -$${REWARD_AMOUNT} code)` : ''),
      `${prettyDate(input.date)} at ${input.time}`,
      `Phone: ${input.phone}`,
      `Booking ${bookingId}`,
    ];
    if (input.code) lines.push(`Code used: ${input.code} (${result.codeType || 'reward'}) — now redeemed, can't reuse.`);
    if (result.codeType === 'referral_invite' && referrer) {
      lines.push(`Referrer ${referrer.name} earned their $5 Deep code: ${referrer.code} — text it to them.`);
    }
    if (input.quote) lines.push(`Quote: "${input.quote}" — approve in admin to issue their quote code.`);
    if (input.addons.length) lines.push(`Add-ons: ${input.addons.join(', ')}`);
    lines.push(`Paying: ${input.pay}`);

    const notified = await notify('New SLKC booking', lines.join('\n'));
    // Booking is stored and code consumed even if ntfy hiccups; don't roll
    // back (that would resurrect a spent code). Warn so customer knows
    // Stockton will confirm by text.
    return res.status(200).json({
      ok: true, bookingId, total, discount,
      ...(notified ? {} : { warning: 'notification_delayed' }),
    });
  } catch (e) {
    return res.status(502).json({ ok: false, error: 'server_error' });
  }
}
