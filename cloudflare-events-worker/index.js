// Events Registration Worker — Cloudflare Workers + D1 + Resend
//
// Public endpoints (CORS: SITE_URL):
//   POST /register                        — Submit a registration for an event
//
// Admin endpoints (CORS: ADMIN_URL, requires GitHub OAuth token):
//   GET  /admin/events                    — Distinct events with registration counts
//   GET  /admin/registrations[?event=slug] — All registrations, optionally filtered by event
//   POST /admin/confirm   { id }          — Confirm a registration (sends email to registrant)
//   POST /admin/cancel    { id }          — Cancel a registration
//
// Admin user management (/admin/admins) is handled by the separate cms-admin worker.
//
// Improvements over reference:
//   - Registrations store state, event_date, event_location for section isolation and emails
//   - section_editor role: GET /admin/events and /admin/registrations filtered to their section
//   - POST /admin/confirm and /cancel: cross-section 403 guard
//   - POST /admin/confirm: sends confirmation email to registrant via Resend
//
// Required env vars (Cloudflare dashboard):
//   RESEND_API_KEY   (secret)
//
// Plain vars (wrangler.toml):
//   SITE_URL, ADMIN_URL, FROM_EMAIL
//
// D1 binding: DB (shared cms database)

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

function corsHeaders(origin, env) {
  const allowed = [env.SITE_URL, env.ADMIN_URL, 'http://localhost:5173', 'http://localhost:4173'].filter(Boolean);
  const allow = allowed.includes(origin) ? origin : (allowed[0] ?? '*');
  return {
    'Access-Control-Allow-Origin': allow,
    'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
    'Access-Control-Allow-Headers': 'Content-Type, Authorization',
  };
}

function jsonOk(data, origin, env) {
  return new Response(JSON.stringify(data), {
    headers: { 'Content-Type': 'application/json', ...corsHeaders(origin, env) },
  });
}

function jsonErr(msg, status, origin, env) {
  return new Response(JSON.stringify({ error: msg }), {
    status,
    headers: { 'Content-Type': 'application/json', ...corsHeaders(origin, env) },
  });
}

function escapeHtml(str) {
  return String(str ?? '')
    .replace(/&/g, '&amp;').replace(/</g, '&lt;')
    .replace(/>/g, '&gt;').replace(/"/g, '&quot;').replace(/'/g, '&#39;');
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
    console.error(`Resend error ${res.status} (attempt ${attempt}):`, await res.text());
    if (attempt < 2) await new Promise(r => setTimeout(r, 500));
  }
}

// ---------------------------------------------------------------------------
// Admin auth — shared admins table (same pattern as all other cms workers)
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
        'User-Agent': 'cms-events-worker',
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
// Main fetch handler
// ---------------------------------------------------------------------------

export default {
  async fetch(request, env) {
    const origin = request.headers.get('Origin') ?? '';
    const url    = new URL(request.url);
    const path   = url.pathname;

    // Pre-flight
    if (request.method === 'OPTIONS') {
      return new Response(null, { status: 204, headers: corsHeaders(origin, env) });
    }

    // ── Public: POST /register ──────────────────────────────────────────────
    if (path === '/register' && request.method === 'POST') {
      let body;
      try { body = await request.json(); } catch {
        return jsonErr('Invalid JSON', 400, origin, env);
      }

      const {
        event_slug, event_title, event_date, event_location, state,
        name, email, phone, participants, notes,
      } = body;

      if (!event_slug || !event_title || !name || !email) {
        return jsonErr('event_slug, event_title, name and email are required', 400, origin, env);
      }
      if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
        return jsonErr('Invalid email address', 400, origin, env);
      }

      const count = Math.max(1, Math.min(10, parseInt(participants) || 1));

      // Duplicate check — same email + event (excluding cancelled)
      const existing = await env.DB
        .prepare(`SELECT id FROM event_registrations WHERE event_slug = ? AND email = ? AND status != 'cancelled'`)
        .bind(event_slug.trim(), email.toLowerCase().trim())
        .first();

      if (existing) {
        return jsonErr('You are already registered for this event.', 409, origin, env);
      }

      await env.DB.prepare(`
        INSERT INTO event_registrations
          (event_slug, event_title, event_date, event_location, state,
           name, email, phone, participants, notes, status, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending', ?)
      `).bind(
        event_slug.trim(),
        event_title.trim(),
        event_date   ? String(event_date).trim()   : null,
        event_location ? event_location.trim() : null,
        state        ? String(state).trim().toLowerCase() : null,
        name.trim(),
        email.toLowerCase().trim(),
        phone  ? phone.trim()  : null,
        count,
        notes  ? notes.trim()  : null,
        new Date().toISOString(),
      ).run();

      return jsonOk({ success: true, message: 'Registration received! We will confirm shortly.' }, origin, env);
    }

    // ── Admin routes — require GitHub OAuth ─────────────────────────────────
    if (path.startsWith('/admin/')) {
      const admin = await requireAdmin(request, env);
      if (!admin) return jsonErr('Unauthorized', 401, origin, env);

      // GET /admin/events — event summaries with registration counts
      if (path === '/admin/events' && request.method === 'GET') {
        let query = `
          SELECT event_slug, event_title,
                 COUNT(*) AS total,
                 SUM(participants) AS total_participants,
                 SUM(CASE WHEN status = 'confirmed' THEN 1 ELSE 0 END) AS confirmed,
                 SUM(CASE WHEN status = 'pending'   THEN 1 ELSE 0 END) AS pending,
                 SUM(CASE WHEN status = 'cancelled' THEN 1 ELSE 0 END) AS cancelled
          FROM event_registrations`;
        const params = [];
        if (admin.role === 'section_editor' && admin.section) {
          query += ` WHERE state = ?`;
          params.push(admin.section.toLowerCase());
        }
        query += ` GROUP BY event_slug ORDER BY MAX(created_at) DESC`;

        const { results } = await env.DB.prepare(query).bind(...params).all();
        return jsonOk(results, origin, env);
      }

      // GET /admin/registrations[?event=slug]
      if (path === '/admin/registrations' && request.method === 'GET') {
        const eventSlug = url.searchParams.get('event');
        const conditions = [];
        const params     = [];

        if (eventSlug) {
          conditions.push(`event_slug = ?`);
          params.push(eventSlug);
        }
        if (admin.role === 'section_editor' && admin.section) {
          conditions.push(`state = ?`);
          params.push(admin.section.toLowerCase());
        }

        const where = conditions.length ? `WHERE ${conditions.join(' AND ')}` : '';
        const { results } = await env.DB
          .prepare(`SELECT * FROM event_registrations ${where} ORDER BY created_at DESC`)
          .bind(...params)
          .all();
        return jsonOk(results, origin, env);
      }

      // POST /admin/confirm — confirms registration and emails registrant
      if (path === '/admin/confirm' && request.method === 'POST') {
        let body;
        try { body = await request.json(); } catch {
          return jsonErr('Invalid JSON', 400, origin, env);
        }
        const id = parseInt(body.id, 10);
        if (!id) return jsonErr('id required', 400, origin, env);

        const row = await env.DB
          .prepare(`SELECT * FROM event_registrations WHERE id = ?`)
          .bind(id).first();

        if (!row) return jsonErr('Registration not found', 404, origin, env);

        if (admin.role === 'section_editor' && admin.section && row.state !== admin.section.toLowerCase()) {
          return jsonErr('You can only manage registrations in your section.', 403, origin, env);
        }

        await env.DB
          .prepare(`UPDATE event_registrations SET status = 'confirmed' WHERE id = ?`)
          .bind(id).run();

        // Send confirmation email to registrant
        if (env.RESEND_API_KEY && env.FROM_EMAIL) {
          const dateStr  = row.event_date
            ? new Date(row.event_date).toLocaleString('en-IN', { dateStyle: 'long', timeStyle: 'short' })
            : '';
          const locStr   = row.event_location ? escapeHtml(row.event_location) : '';
          const metaRows = [
            dateStr ? `<tr><td style="padding:3px 12px 3px 0;color:#666">Date</td><td>${dateStr}</td></tr>` : '',
            locStr  ? `<tr><td style="padding:3px 12px 3px 0;color:#666">Location</td><td>${locStr}</td></tr>` : '',
            `<tr><td style="padding:3px 12px 3px 0;color:#666">Participants</td><td>${row.participants}</td></tr>`,
          ].join('');

          await sendEmail(env, {
            to: row.email,
            subject: `Your registration for "${escapeHtml(row.event_title)}" is confirmed!`,
            html: `
              <p>Hi <strong>${escapeHtml(row.name)}</strong>,</p>
              <p>Your registration for <strong>${escapeHtml(row.event_title)}</strong> has been confirmed.</p>
              ${metaRows ? `<table style="border-collapse:collapse;font-size:0.9rem;margin:0.75rem 0">${metaRows}</table>` : ''}
              <p>We look forward to seeing you there!</p>
            `,
          });
        }

        return jsonOk({ success: true }, origin, env);
      }

      // POST /admin/cancel
      if (path === '/admin/cancel' && request.method === 'POST') {
        let body;
        try { body = await request.json(); } catch {
          return jsonErr('Invalid JSON', 400, origin, env);
        }
        const id = parseInt(body.id, 10);
        if (!id) return jsonErr('id required', 400, origin, env);

        const row = await env.DB
          .prepare(`SELECT state FROM event_registrations WHERE id = ?`)
          .bind(id).first();

        if (!row) return jsonErr('Registration not found', 404, origin, env);

        if (admin.role === 'section_editor' && admin.section && row.state !== admin.section.toLowerCase()) {
          return jsonErr('You can only manage registrations in your section.', 403, origin, env);
        }

        await env.DB
          .prepare(`UPDATE event_registrations SET status = 'cancelled' WHERE id = ?`)
          .bind(id).run();

        return jsonOk({ success: true }, origin, env);
      }

      return jsonErr('Not found', 404, origin, env);
    }

    return jsonErr('Not found', 404, origin, env);
  },
};
