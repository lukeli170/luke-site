CREATE TABLE IF NOT EXISTS events (
  ts INTEGER NOT NULL, vid TEXT, sid TEXT, type TEXT, page TEXT, data TEXT,
  ip TEXT, ua TEXT, place TEXT, org TEXT
);
CREATE INDEX IF NOT EXISTS events_ts ON events (ts);
CREATE INDEX IF NOT EXISTS events_vid ON events (vid);
CREATE INDEX IF NOT EXISTS events_ip ON events (ip);
-- Per-IP lookups filled in the background on a visitor's first view: the IP's own timezone, the RDAP registrant of its block, its reverse DNS name.
CREATE TABLE IF NOT EXISTS ips (ip TEXT PRIMARY KEY, tz TEXT, net TEXT, host TEXT);
-- Extended IP intelligence JSON (company name/domain/type, ASN type, VPN/proxy/cloud/bot flags, CIDR, RDAP abuse domain).
CREATE TABLE IF NOT EXISTS ip_meta (ip TEXT PRIMARY KEY, data TEXT);
