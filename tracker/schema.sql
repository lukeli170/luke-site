CREATE TABLE IF NOT EXISTS events (
  ts INTEGER NOT NULL, vid TEXT, sid TEXT, type TEXT, page TEXT, data TEXT,
  ip TEXT, ua TEXT, place TEXT, org TEXT
);
CREATE INDEX IF NOT EXISTS events_ts ON events (ts);
