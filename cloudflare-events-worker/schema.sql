-- Event registrations table — applied to the shared cms D1 database
-- Run: npx wrangler d1 execute cms --remote --file=schema.sql

CREATE TABLE IF NOT EXISTS event_registrations (
  id             INTEGER PRIMARY KEY AUTOINCREMENT,
  event_slug     TEXT    NOT NULL,
  event_title    TEXT    NOT NULL,
  event_date     TEXT,           -- ISO string from event frontmatter, for confirmation emails
  event_location TEXT,           -- location from event frontmatter, for confirmation emails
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
