package store

// A revision prevents a late probe from resurrecting deleted or edited checks.
const watchSchema = `
CREATE TABLE IF NOT EXISTS watches (
 id INTEGER PRIMARY KEY AUTOINCREMENT, config TEXT NOT NULL, revision INTEGER NOT NULL DEFAULT 1,
 checked INTEGER NOT NULL DEFAULT 0, state TEXT NOT NULL DEFAULT 'unknown',
 streak INTEGER NOT NULL DEFAULT 0, detail TEXT NOT NULL DEFAULT '', latency INTEGER NOT NULL DEFAULT 0,
 code INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS watch_hours (
 watch_id INTEGER NOT NULL, hour INTEGER NOT NULL, good INTEGER NOT NULL DEFAULT 0,
 bad INTEGER NOT NULL DEFAULT 0, uncertain INTEGER NOT NULL DEFAULT 0, elapsed INTEGER NOT NULL DEFAULT 0,
 PRIMARY KEY(watch_id,hour)
);
CREATE TABLE IF NOT EXISTS watch_incidents (
 id INTEGER PRIMARY KEY AUTOINCREMENT, kind TEXT NOT NULL, target INTEGER NOT NULL,
 name TEXT NOT NULL, started INTEGER NOT NULL, ended INTEGER NOT NULL DEFAULT 0,
 detail TEXT NOT NULL, resolution TEXT NOT NULL DEFAULT ''
);
CREATE UNIQUE INDEX IF NOT EXISTS watch_incident_active ON watch_incidents(kind,target) WHERE ended=0;
`
