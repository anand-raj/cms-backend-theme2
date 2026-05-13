-- CMS database schema — all tables for the shared cms D1 database
-- Used by: cloudflare-admin-worker, cloudflare-media-worker, cloudflare-membership-worker, cloudflare-events-worker
--
-- Apply with:
--   NODE_TLS_REJECT_UNAUTHORIZED=0 npx wrangler d1 execute cms --remote --file=schema.sql

-- ── Admins ─────────────────────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS admins (
  id           INTEGER PRIMARY KEY AUTOINCREMENT,
  github_login TEXT    NOT NULL UNIQUE,
  role         TEXT    NOT NULL DEFAULT 'moderator', -- owner | moderator | section_editor
  section      TEXT,                                 -- state/section for section_editor role
  added_at     TEXT    NOT NULL
);

-- ── Members ────────────────────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS members (
  id             INTEGER PRIMARY KEY AUTOINCREMENT,
  name           TEXT    NOT NULL,
  email          TEXT    NOT NULL UNIQUE,
  status         TEXT    NOT NULL DEFAULT 'pending',  -- pending | approved | rejected
  token          TEXT    NOT NULL UNIQUE,
  created_at     TEXT    NOT NULL,
  approved_at    TEXT,
  expires_at     TEXT,   -- approved_at + 1 year, NULL until approved
  occupation     TEXT,
  city           TEXT,
  state          TEXT,   -- authoritative from India Post pincode API
  pincode        TEXT,
  phone          TEXT,
  reminders_sent INTEGER NOT NULL DEFAULT 0  -- 0=none, 1=30-day, 2=7-day, 3=expiry
);

-- ── Event Registrations ────────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS event_registrations (
  id             INTEGER PRIMARY KEY AUTOINCREMENT,
  event_slug     TEXT    NOT NULL,
  event_title    TEXT    NOT NULL,
  event_date     TEXT,           -- ISO string, stored for confirmation emails
  event_location TEXT,           -- stored for confirmation emails
  state          TEXT,           -- state/section the event belongs to (e.g. "karnataka")
  name           TEXT    NOT NULL,
  email          TEXT    NOT NULL,
  phone          TEXT,
  participants   INTEGER NOT NULL DEFAULT 1,
  notes          TEXT,
  status         TEXT    NOT NULL DEFAULT 'pending',  -- pending | confirmed | cancelled
  created_at     TEXT    NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_event_slug ON event_registrations(event_slug);
CREATE INDEX IF NOT EXISTS idx_er_email   ON event_registrations(email);
CREATE INDEX IF NOT EXISTS idx_er_status  ON event_registrations(status);
CREATE INDEX IF NOT EXISTS idx_er_state   ON event_registrations(state);
