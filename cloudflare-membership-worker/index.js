// Membership Worker — Cloudflare Workers + D1 + Resend
//
// Endpoints:
//   POST /subscribe       — Public: submit a membership application
//   GET  /approve?token=  — Admin one-click link: approve a pending member
//   GET  /reject?token=   — Admin one-click link: reject a pending member
//   POST /newsletter      — Send to approved members (requires NEWSLETTER_SECRET or admin auth)
//   GET  /admin/members   — Admin: list members (section-filtered for section_editor)
//   POST /admin/approve   — Admin: approve a member by id
//   POST /admin/reject    — Admin: reject a member by id
//   POST /admin/renew     — Admin: extend membership by 1 year
//   POST /admin/remind    — Admin: send expiry reminder emails (cron-style)
//
// Admin user management (/admin/admins) is handled by the separate cms-admin worker.
//
// Required env vars (set in Cloudflare dashboard — never in wrangler.toml):
//   RESEND_API_KEY       (secret)  Resend API key
//   NEWSLETTER_SECRET    (secret)  Fallback secret for curl/CI newsletter sends
//
// Plain vars (wrangler.toml):
//   ADMIN_EMAIL, FROM_EMAIL, SITE_URL, WORKER_URL, ADMIN_URL, MAX_NEWSLETTER_RECIPIENTS
//
// D1 binding: DB (shared cms database)

// ---------------------------------------------------------------------------
// Utilities
// ---------------------------------------------------------------------------

async function safeEqual(a, b) {
  const enc = new TextEncoder();
  const key = await crypto.subtle.importKey(
    'raw', enc.encode('cmp'),
    { name: 'HMAC', hash: 'SHA-256' },
    false, ['sign']
  );
  const [ha, hb] = await Promise.all([
    crypto.subtle.sign('HMAC', key, enc.encode(String(a))),
    crypto.subtle.sign('HMAC', key, enc.encode(String(b))),
  ]);
  const ua = new Uint8Array(ha);
  const ub = new Uint8Array(hb);
  if (ua.length !== ub.length) return false;
  let diff = 0;
  for (let i = 0; i < ua.length; i++) diff |= ua[i] ^ ub[i];
  return diff === 0;
}

function escapeHtml(str) {
  return String(str)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function oneYearFrom(isoDate) {
  const d = new Date(isoDate);
  d.setFullYear(d.getFullYear() + 1);
  return d.toISOString();
}

function corsHeaders(env) {
  return {
    'Access-Control-Allow-Origin': env.SITE_URL,
    'Access-Control-Allow-Methods': 'POST, OPTIONS',
    'Access-Control-Allow-Headers': 'Content-Type',
  };
}

function jsonOk(data, env) {
  return new Response(JSON.stringify(data), {
    headers: { 'Content-Type': 'application/json', ...corsHeaders(env) },
  });
}

function jsonErr(message, status, env) {
  return new Response(JSON.stringify({ error: message }), {
    status,
    headers: { 'Content-Type': 'application/json', ...corsHeaders(env) },
  });
}

function adminCorsHeaders(env, request) {
  const origin  = (request && request.headers.get('Origin')) || '';
  const allowed = [env.ADMIN_URL, 'http://localhost:5173'];
  const allowedOrigin = allowed.includes(origin) ? origin : env.ADMIN_URL;
  return {
    'Access-Control-Allow-Origin': allowedOrigin,
    'Access-Control-Allow-Methods': 'GET, POST, PUT, DELETE, OPTIONS',
    'Access-Control-Allow-Headers': 'Content-Type, Authorization',
  };
}

function adminJsonErr(message, status, env, request) {
  return new Response(JSON.stringify({ error: message }), {
    status,
    headers: { 'Content-Type': 'application/json', ...adminCorsHeaders(env, request) },
  });
}

function htmlPage(title, body) {
  return new Response(
    `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width,initial-scale=1">
  <title>${title}</title>
  <style>
    body { font-family: system-ui, sans-serif; display: flex; align-items: center;
           justify-content: center; min-height: 100vh; margin: 0; background: #f5f5f5; }
    .card { background: #fff; border-radius: 8px; padding: 2.5rem 2rem;
            max-width: 420px; width: 90%; text-align: center;
            box-shadow: 0 2px 12px rgba(0,0,0,.1); }
    h1 { margin: 0 0 1rem; font-size: 1.4rem; }
  </style>
</head>
<body>
  <div class="card">
    <h1>${title}</h1>
    ${body}
  </div>
</body>
</html>`,
    { headers: { 'Content-Type': 'text/html;charset=UTF-8' } }
  );
}

async function lookupPincodeLocation(pincode) {
  try {
    const res = await fetch(`https://api.postalpincode.in/pincode/${encodeURIComponent(pincode)}`, {
      signal: AbortSignal.timeout(5000),
    });
    if (!res.ok) return null;
    const data = await res.json();
    if (data[0] && data[0].Status === 'Success' && data[0].PostOffice && data[0].PostOffice.length) {
      const po = data[0].PostOffice[0];
      return { city: po.District || po.Name || '', state: po.State || '' };
    }
  } catch {
    // API unreachable or timed out
  }
  return null;
}

async function sendEmail(env, { to, subject, html }) {
  for (let attempt = 1; attempt <= 2; attempt++) {
    const res = await fetch('https://api.resend.com/emails', {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${env.RESEND_API_KEY}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ from: env.FROM_EMAIL, to, subject, html }),
    });
    if (res.ok) return;
    const errText = await res.text();
    console.error(`Resend error ${res.status} (attempt ${attempt}):`, errText);
    if (attempt < 2) await new Promise(r => setTimeout(r, 500));
  }
}

// ---------------------------------------------------------------------------
// Admin auth — shared admins table in cms D1 database
// ---------------------------------------------------------------------------

async function validateAdminToken(ghToken, env) {
  const enc     = new TextEncoder();
  const hashBuf = await crypto.subtle.digest('SHA-256', enc.encode(ghToken));
  const hashHex = Array.from(new Uint8Array(hashBuf)).map(b => b.toString(16).padStart(2, '0')).join('');
  const cacheKey = new Request(`https://internal-admin-auth-cache/${hashHex}`);
  const cache    = caches.default;
  const cached   = await cache.match(cacheKey);
  if (cached) {
    const text = await cached.text();
    if (text === 'none') return null;
    try { return JSON.parse(text); } catch { return null; }
  }

  async function storeResult(result) {
    await cache.put(cacheKey, new Response(result ? JSON.stringify(result) : 'none', {
      headers: { 'Cache-Control': 'public, max-age=300' },
    }));
    return result;
  }

  try {
    const userRes = await fetch('https://api.github.com/user', {
      headers: {
        Authorization: `token ${ghToken}`,
        'User-Agent': 'cms-membership-worker',
        Accept: 'application/vnd.github+json',
      },
    });
    if (!userRes.ok) return storeResult(null);
    const { login } = await userRes.json();
    if (!login) return storeResult(null);

    const row = await env.DB.prepare(
      `SELECT role, section FROM admins WHERE github_login = ?`
    ).bind(login).first();

    return storeResult(row ? { role: row.role, section: row.section || null } : null);
  } catch {
    return null;
  }
}

async function requireAdmin(request, env) {
  const authHeader = request.headers.get('Authorization') || '';
  if (authHeader.startsWith('token ') || authHeader.startsWith('Bearer ')) {
    const ghToken = authHeader.replace(/^(token|Bearer)\s+/, '');
    return validateAdminToken(ghToken, env);
  }
  return null;
}

// ---------------------------------------------------------------------------
// POST /subscribe — public membership application
// ---------------------------------------------------------------------------

async function handleSubscribe(request, env) {
  const contentLength = parseInt(request.headers.get('content-length') || '0', 10);
  if (contentLength > 4096) return jsonErr('Request body too large.', 413, env);

  let body;
  try {
    body = await request.json();
  } catch {
    return jsonErr('Invalid request body.', 400, env);
  }

  const name       = String(body.name       || '').trim().slice(0, 100);
  const email      = String(body.email      || '').trim().toLowerCase().slice(0, 254);
  const occupation = String(body.occupation || '').trim().slice(0, 100);
  const city       = String(body.city       || '').trim().slice(0, 100);
  const state      = String(body.state      || '').trim().slice(0, 100);
  const pincode    = String(body.pincode    || '').trim().slice(0, 10);
  const phone      = String(body.phone      || '').trim().slice(0, 20);
  const honeypot   = String(body.website    || '').trim();

  // Silently discard bot submissions (honeypot field)
  if (honeypot) return jsonOk({ ok: true }, env);

  const emailRegex   = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
  const pincodeRegex = /^[1-9][0-9]{5}$/;
  const phoneRegex   = /^\+?[0-9]{10,13}$/;

  if (!name || !email || !emailRegex.test(email)) {
    return jsonErr('Name and a valid email are required.', 400, env);
  }
  if (!pincode || !pincodeRegex.test(pincode)) {
    return jsonErr('A valid 6-digit pincode is required.', 400, env);
  }
  if (phone && !phoneRegex.test(phone.replace(/\s/g, ''))) {
    return jsonErr('Phone number must be 10–13 digits.', 400, env);
  }

  // State is always authoritative from pincode API; city uses submitted value with API as fallback
  const apiLocation   = await lookupPincodeLocation(pincode);
  const resolvedState = apiLocation?.state || state;
  const resolvedCity  = city || apiLocation?.city || '';

  if (!resolvedCity)  return jsonErr('City is required.', 400, env);
  if (!resolvedState) return jsonErr('State could not be determined from pincode. Please try again.', 400, env);

  const token     = crypto.randomUUID();
  const createdAt = new Date().toISOString();

  try {
    await env.DB.prepare(
      `INSERT INTO members (name, email, status, token, created_at, occupation, city, state, pincode, phone)
       VALUES (?, ?, 'pending', ?, ?, ?, ?, ?, ?, ?)`
    ).bind(name, email, token, createdAt, occupation, resolvedCity, resolvedState, pincode, phone || null).run();
  } catch (e) {
    if (e.message.includes('UNIQUE constraint failed')) {
      return jsonErr('This email is already registered.', 409, env);
    }
    console.error('DB insert error:', e);
    return jsonErr('Could not save your request. Please try again.', 500, env);
  }

  const approveUrl = `${env.WORKER_URL}/approve?token=${token}`;
  const rejectUrl  = `${env.WORKER_URL}/reject?token=${token}`;

  await sendEmail(env, {
    to: env.ADMIN_EMAIL,
    subject: `New membership request from ${escapeHtml(name)}`,
    html: `
      <p><strong>${escapeHtml(name)}</strong> (<a href="mailto:${escapeHtml(email)}">${escapeHtml(email)}</a>) has requested membership.</p>
      <table style="border-collapse:collapse;font-size:0.9rem;margin:0.75rem 0">
        ${occupation ? `<tr><td style="padding:3px 12px 3px 0;color:#666">Occupation</td><td>${escapeHtml(occupation)}</td></tr>` : ''}
        <tr><td style="padding:3px 12px 3px 0;color:#666">Location</td><td>${escapeHtml(resolvedCity)}, ${escapeHtml(resolvedState)} – ${escapeHtml(pincode)}</td></tr>
        ${phone ? `<tr><td style="padding:3px 12px 3px 0;color:#666">Phone</td><td>${escapeHtml(phone)}</td></tr>` : ''}
      </table>
      <p style="margin-top:1.5rem">
        <a href="${approveUrl}"
           style="background:#16a34a;color:#fff;padding:10px 22px;border-radius:5px;
                  text-decoration:none;margin-right:12px;display:inline-block;font-weight:600">
          ✓ Approve
        </a>
        <a href="${rejectUrl}"
           style="background:#dc2626;color:#fff;padding:10px 22px;border-radius:5px;
                  text-decoration:none;display:inline-block;font-weight:600">
          ✗ Reject
        </a>
      </p>
      <p style="color:#999;font-size:.8rem">Submitted: ${createdAt}</p>
    `,
  });

  return jsonOk({ ok: true }, env);
}

// ---------------------------------------------------------------------------
// GET /approve?token= — one-click approval link
// ---------------------------------------------------------------------------

async function handleApprove(url, env) {
  const token = url.searchParams.get('token') || '';
  if (!token) return htmlPage('Invalid Link', '<p>This approval link is not valid.</p>');

  const row = await env.DB.prepare(
    `SELECT id, name, email, status, created_at FROM members WHERE token = ?`
  ).bind(token).first();

  if (!row) return htmlPage('Not Found', '<p>This link has expired or is invalid.</p>');
  const tokenAgeDays = (Date.now() - new Date(row.created_at).getTime()) / 86_400_000;
  if (tokenAgeDays > 30) {
    return htmlPage('Link Expired', '<p>This approval link has expired (older than 30 days). Ask the applicant to re-submit.</p>');
  }
  if (row.status === 'approved') {
    return htmlPage('Already Approved', `<p><strong>${escapeHtml(row.name)}</strong> is already a member.</p>`);
  }

  const approvedAt = new Date().toISOString();
  const expiresAt  = oneYearFrom(approvedAt);
  await env.DB.prepare(
    `UPDATE members SET status = 'approved', approved_at = ?, expires_at = ? WHERE token = ?`
  ).bind(approvedAt, expiresAt, token).run();

  await sendEmail(env, {
    to: row.email,
    subject: 'Your membership has been approved!',
    html: `
      <p>Hi <strong>${escapeHtml(row.name)}</strong>,</p>
      <p>Your membership request has been approved. Welcome aboard!</p>
      <p>Your membership is valid until <strong>${expiresAt.slice(0, 10)}</strong>.</p>
      <p>You will now receive newsletters and updates from us.</p>
    `,
  });

  return htmlPage(
    'Approved ✓',
    `<p><strong>${escapeHtml(row.name)}</strong> has been approved and notified by email.</p>`
  );
}

// ---------------------------------------------------------------------------
// GET /reject?token= — one-click rejection link
// ---------------------------------------------------------------------------

async function handleReject(url, env) {
  const token = url.searchParams.get('token') || '';
  if (!token) return htmlPage('Invalid Link', '<p>This link is not valid.</p>');

  const row = await env.DB.prepare(
    `SELECT id, name, status FROM members WHERE token = ?`
  ).bind(token).first();

  if (!row) return htmlPage('Not Found', '<p>This link has expired or is invalid.</p>');
  if (row.status === 'rejected') {
    return htmlPage('Already Rejected', `<p><strong>${escapeHtml(row.name)}</strong> has already been rejected.</p>`);
  }

  await env.DB.prepare(`UPDATE members SET status = 'rejected' WHERE token = ?`).bind(token).run();

  return htmlPage(
    'Rejected',
    `<p>Membership request from <strong>${escapeHtml(row.name)}</strong> has been rejected.</p>`
  );
}

// ---------------------------------------------------------------------------
// POST /newsletter — send to approved members (dormant until NewsletterPage added)
// ---------------------------------------------------------------------------

async function handleNewsletter(request, env) {
  const authHeader   = request.headers.get('Authorization') || '';
  const secretHeader = request.headers.get('X-Newsletter-Secret') || '';
  const isGitHub     = authHeader.startsWith('token ') || authHeader.startsWith('Bearer ');
  const isSecret     = !isGitHub && env.NEWSLETTER_SECRET &&
    await safeEqual(secretHeader, env.NEWSLETTER_SECRET);

  if (!isGitHub && !isSecret) {
    return new Response('Unauthorized', { status: 401 });
  }
  if (isGitHub && !await requireAdmin(request, env)) {
    return new Response('Unauthorized', { status: 401 });
  }

  const contentLength = parseInt(request.headers.get('content-length') || '0', 10);
  if (contentLength > 512 * 1024) return new Response('Request body too large.', { status: 413 });

  let body;
  try { body = await request.json(); } catch {
    return new Response('Invalid JSON', { status: 400 });
  }

  const { subject, html } = body;
  if (!subject || !html) {
    return new Response(
      JSON.stringify({ error: 'subject and html are required' }),
      { status: 400, headers: { 'Content-Type': 'application/json' } }
    );
  }

  const MAX_RECIPIENTS = parseInt(env.MAX_NEWSLETTER_RECIPIENTS || '500', 10);
  const { results } = await env.DB.prepare(
    `SELECT name, email FROM members WHERE status = 'approved' AND (expires_at IS NULL OR expires_at > datetime('now')) LIMIT ?`
  ).bind(MAX_RECIPIENTS + 1).all();

  if (!results.length) {
    return new Response(JSON.stringify({ sent: 0, total: 0 }), { headers: { 'Content-Type': 'application/json' } });
  }
  if (results.length > MAX_RECIPIENTS) {
    return new Response(
      JSON.stringify({ error: `Approved member count exceeds MAX_NEWSLETTER_RECIPIENTS (${MAX_RECIPIENTS}).` }),
      { status: 400, headers: { 'Content-Type': 'application/json' } }
    );
  }

  const BATCH = 100;
  let sent = 0;
  for (let i = 0; i < results.length; i += BATCH) {
    const emails = results.slice(i, i + BATCH).map(m => ({
      from: env.FROM_EMAIL,
      to: m.email,
      subject,
      html: html.replace(/\{\{name\}\}/g, m.name),
    }));
    const res = await fetch('https://api.resend.com/emails/batch', {
      method: 'POST',
      headers: { Authorization: `Bearer ${env.RESEND_API_KEY}`, 'Content-Type': 'application/json' },
      body: JSON.stringify(emails),
    });
    if (res.ok) {
      sent += emails.length;
    } else {
      console.error(`Resend batch error ${res.status}:`, await res.text());
    }
  }

  return new Response(JSON.stringify({ sent, total: results.length }), { headers: { 'Content-Type': 'application/json' } });
}

// ---------------------------------------------------------------------------
// GET /admin/members — list members (section-filtered for section_editor)
// ---------------------------------------------------------------------------

async function handleAdminMembers(request, env) {
  const admin = await requireAdmin(request, env);
  if (!admin) return adminJsonErr('Unauthorized', 401, env, request);

  let query  = `SELECT id, name, email, status, created_at, approved_at, expires_at,
                       occupation, city, state, pincode, phone
                FROM members`;
  const params = [];

  if (admin.role === 'section_editor' && admin.section) {
    query += ` WHERE state = ?`;
    params.push(admin.section);
  }
  query += ` ORDER BY created_at DESC`;

  const { results } = await env.DB.prepare(query).bind(...params).all();
  return new Response(JSON.stringify(results), {
    headers: { 'Content-Type': 'application/json', ...adminCorsHeaders(env, request) },
  });
}

// ---------------------------------------------------------------------------
// POST /admin/approve   body: { id }
// ---------------------------------------------------------------------------

async function handleAdminApprove(request, env) {
  const admin = await requireAdmin(request, env);
  if (!admin) return adminJsonErr('Unauthorized', 401, env, request);

  let body;
  try { body = await request.json(); } catch {
    return adminJsonErr('Invalid JSON', 400, env, request);
  }
  const id = parseInt(body.id, 10);
  if (!id) return adminJsonErr('id is required', 400, env, request);

  const row = await env.DB.prepare(
    `SELECT id, name, email, status, state FROM members WHERE id = ?`
  ).bind(id).first();

  if (!row) return adminJsonErr('Member not found', 404, env, request);

  if (admin.role === 'section_editor' && admin.section && row.state !== admin.section) {
    return adminJsonErr('You can only manage members in your section.', 403, env, request);
  }
  if (row.status === 'approved') {
    return new Response(JSON.stringify({ ok: true, already: true }), {
      headers: { 'Content-Type': 'application/json', ...adminCorsHeaders(env, request) },
    });
  }

  const approvedAt = new Date().toISOString();
  const expiresAt  = oneYearFrom(approvedAt);
  await env.DB.prepare(
    `UPDATE members SET status = 'approved', approved_at = ?, expires_at = ? WHERE id = ?`
  ).bind(approvedAt, expiresAt, id).run();

  await sendEmail(env, {
    to: row.email,
    subject: 'Your membership has been approved!',
    html: `
      <p>Hi <strong>${escapeHtml(row.name)}</strong>,</p>
      <p>Your membership request has been approved. Welcome aboard!</p>
      <p>Your membership is valid until <strong>${expiresAt.slice(0, 10)}</strong>.</p>
      <p>You will now receive newsletters and updates from us.</p>
    `,
  });

  return new Response(JSON.stringify({ ok: true, expires_at: expiresAt }), {
    headers: { 'Content-Type': 'application/json', ...adminCorsHeaders(env, request) },
  });
}

// ---------------------------------------------------------------------------
// POST /admin/reject   body: { id }
// ---------------------------------------------------------------------------

async function handleAdminReject(request, env) {
  const admin = await requireAdmin(request, env);
  if (!admin) return adminJsonErr('Unauthorized', 401, env, request);

  let body;
  try { body = await request.json(); } catch {
    return adminJsonErr('Invalid JSON', 400, env, request);
  }
  const id = parseInt(body.id, 10);
  if (!id) return adminJsonErr('id is required', 400, env, request);

  const row = await env.DB.prepare(
    `SELECT id, name, status, state FROM members WHERE id = ?`
  ).bind(id).first();

  if (!row) return adminJsonErr('Member not found', 404, env, request);

  if (admin.role === 'section_editor' && admin.section && row.state !== admin.section) {
    return adminJsonErr('You can only manage members in your section.', 403, env, request);
  }
  if (row.status === 'rejected') {
    return new Response(JSON.stringify({ ok: true, already: true }), {
      headers: { 'Content-Type': 'application/json', ...adminCorsHeaders(env, request) },
    });
  }

  await env.DB.prepare(`UPDATE members SET status = 'rejected' WHERE id = ?`).bind(id).run();

  return new Response(JSON.stringify({ ok: true }), {
    headers: { 'Content-Type': 'application/json', ...adminCorsHeaders(env, request) },
  });
}

// ---------------------------------------------------------------------------
// POST /admin/renew   body: { id }
// ---------------------------------------------------------------------------

async function handleAdminRenew(request, env) {
  const admin = await requireAdmin(request, env);
  if (!admin) return adminJsonErr('Unauthorized', 401, env, request);

  let body;
  try { body = await request.json(); } catch {
    return adminJsonErr('Invalid JSON', 400, env, request);
  }
  const id = parseInt(body.id, 10);
  if (!id) return adminJsonErr('id is required', 400, env, request);

  const row = await env.DB.prepare(
    `SELECT id, name, email, status, state FROM members WHERE id = ?`
  ).bind(id).first();

  if (!row) return adminJsonErr('Member not found', 404, env, request);

  if (admin.role === 'section_editor' && admin.section && row.state !== admin.section) {
    return adminJsonErr('You can only manage members in your section.', 403, env, request);
  }
  if (row.status !== 'approved') {
    return adminJsonErr('Member is not approved', 400, env, request);
  }

  const newExpiry = oneYearFrom(new Date().toISOString());
  await env.DB.prepare(`UPDATE members SET expires_at = ? WHERE id = ?`).bind(newExpiry, id).run();

  return new Response(JSON.stringify({ ok: true, expires_at: newExpiry }), {
    headers: { 'Content-Type': 'application/json', ...adminCorsHeaders(env, request) },
  });
}

// ---------------------------------------------------------------------------
// POST /admin/remind — expiry reminder ladder (cron-style)
// ---------------------------------------------------------------------------

function reminderEmailHtml(member, daysLeft, reminderNum, env) {
  const expired  = daysLeft <= 0;
  const renewUrl = `${env.WORKER_URL}/renew-request?email=${encodeURIComponent(member.email)}`;
  const urgency  = reminderNum === 3 ? '#dc2626' : reminderNum === 2 ? '#d97706' : '#2563eb';
  const heading  = expired
    ? `Your membership has expired`
    : `Your membership expires in ${daysLeft} day${daysLeft === 1 ? '' : 's'}`;
  const bodyHtml = expired
    ? `<p>Your membership expired on <strong>${new Date(member.expires_at).toLocaleDateString('en-IN', { day: '2-digit', month: 'long', year: 'numeric' })}</strong>.</p>
       <p>Renew now to continue enjoying member benefits.</p>`
    : `<p>Your membership is set to expire on <strong>${new Date(member.expires_at).toLocaleDateString('en-IN', { day: '2-digit', month: 'long', year: 'numeric' })}</strong>.</p>
       <p>Please renew before it expires to avoid any interruption.</p>`;

  return `
    <div style="font-family:system-ui,sans-serif;max-width:520px;margin:0 auto;padding:2rem 1.5rem">
      <h2 style="color:${urgency};margin:0 0 1rem">${heading}</h2>
      <p>Dear ${escapeHtml(member.name)},</p>
      ${bodyHtml}
      <p style="margin-top:1.5rem">
        <a href="${renewUrl}"
           style="background:${urgency};color:#fff;padding:10px 24px;border-radius:5px;
                  text-decoration:none;display:inline-block;font-weight:600">
          Renew Membership
        </a>
      </p>
      <p style="color:#999;font-size:.8rem;margin-top:2rem">
        This is reminder ${reminderNum} of 3.
        If you have already renewed, please ignore this email.
      </p>
    </div>`;
}

async function handleAdminRemind(request, env) {
  const admin = await requireAdmin(request, env);
  if (!admin) return adminJsonErr('Unauthorized', 401, env, request);

  const now = new Date();
  const { results } = await env.DB.prepare(
    `SELECT id, name, email, expires_at, reminders_sent
     FROM members
     WHERE status = 'approved' AND expires_at IS NOT NULL AND reminders_sent < 3`
  ).all();

  let sent = 0;
  let skipped = 0;
  for (const m of results) {
    const daysLeft = Math.ceil((new Date(m.expires_at) - now) / 86_400_000);

    let nextReminder = null;
    if      (m.reminders_sent === 0 && daysLeft <= 30) nextReminder = 1;
    else if (m.reminders_sent === 1 && daysLeft <= 7)  nextReminder = 2;
    else if (m.reminders_sent === 2 && daysLeft <= 0)  nextReminder = 3;

    if (!nextReminder) { skipped++; continue; }

    const subject = daysLeft <= 0
      ? `Your membership has expired`
      : `Membership reminder: expires in ${daysLeft} day${daysLeft === 1 ? '' : 's'}`;

    try {
      await sendEmail(env, { to: m.email, subject, html: reminderEmailHtml(m, daysLeft, nextReminder, env) });
      await env.DB.prepare(`UPDATE members SET reminders_sent = ? WHERE id = ?`).bind(nextReminder, m.id).run();
      sent++;
    } catch (e) {
      console.error(`Reminder ${nextReminder} failed for member ${m.id}:`, e);
    }
  }

  return new Response(JSON.stringify({ ok: true, sent, skipped }), {
    headers: { 'Content-Type': 'application/json', ...adminCorsHeaders(env, request) },
  });
}

// ---------------------------------------------------------------------------
// Router
// ---------------------------------------------------------------------------

export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    if (request.method === 'OPTIONS') {
      const isAdmin = url.pathname.startsWith('/admin/');
      return new Response(null, {
        status: 204,
        headers: isAdmin ? adminCorsHeaders(env, request) : corsHeaders(env),
      });
    }

    switch (`${request.method} ${url.pathname}`) {
      case 'POST /subscribe':      return handleSubscribe(request, env);
      case 'GET /approve':         return handleApprove(url, env);
      case 'GET /reject':          return handleReject(url, env);
      case 'POST /newsletter':     return handleNewsletter(request, env);
      case 'GET /admin/members':   return handleAdminMembers(request, env);
      case 'POST /admin/approve':  return handleAdminApprove(request, env);
      case 'POST /admin/reject':   return handleAdminReject(request, env);
      case 'POST /admin/renew':    return handleAdminRenew(request, env);
      case 'POST /admin/remind':   return handleAdminRemind(request, env);
      default:                     return new Response('Not found', { status: 404 });
    }
  },
};
