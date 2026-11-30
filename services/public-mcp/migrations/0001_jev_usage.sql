-- Aggregate counters only: no source, file names, package labels, IPs or keys.
CREATE TABLE IF NOT EXISTS jev_usage_daily (
  day TEXT NOT NULL,
  model TEXT NOT NULL,
  reviews INTEGER NOT NULL DEFAULT 0,
  completed INTEGER NOT NULL DEFAULT 0,
  unavailable INTEGER NOT NULL DEFAULT 0,
  api_requests INTEGER NOT NULL DEFAULT 0,
  input_tokens INTEGER NOT NULL DEFAULT 0,
  output_tokens INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (day, model)
);
