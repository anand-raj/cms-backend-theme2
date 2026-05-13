-- Members table — applied to the shared cms D1 database
-- Run: npx wrangler d1 execute cms --remote --file=schema.sql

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
