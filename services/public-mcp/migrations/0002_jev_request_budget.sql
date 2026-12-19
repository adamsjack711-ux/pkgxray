-- Count only daily paid-request reservations. No source, identity, IP or key.
CREATE TABLE IF NOT EXISTS jev_request_budget (
  day TEXT PRIMARY KEY,
  reserved INTEGER NOT NULL DEFAULT 0 CHECK (reserved >= 0)
);
