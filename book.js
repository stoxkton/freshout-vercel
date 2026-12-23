export default async function handler(req, res) {
  if (req.method !== 'POST') return res.status(405).json({ ok: false });
  const { title, message } = req.body || {};
  if (!message) return res.status(400).json({ ok: false });
  try {
    const r = await fetch('https://ntfy.sh/' + process.env.NTFY_TOPIC + '', {
      method: 'POST',
      headers: { Title: title || 'New FreshOut booking', Priority: 'high', Tags: 'shoe' },
      body: String(message).slice(0, 3500),
    });
    return res.status(r.ok ? 200 : 502).json({ ok: r.ok });
  } catch (e) {
    return res.status(502).json({ ok: false });
  }
}
