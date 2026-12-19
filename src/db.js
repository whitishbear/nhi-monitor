// One SQLite file (node:sqlite, built into Node 22.13+): discovery snapshots,
// findings and their life cycle, machine sign-in events, the addresses each
// identity signs in from, and the hash-chained audit log.
// Secret values are never written here.
import { mkdirSync } from 'node:fs';
import { dirname } from 'node:path';
import { DatabaseSync } from 'node:sqlite';

export function openDb(path) {
  if (path !== ':memory:') mkdirSync(dirname(path), { recursive: true });
  const db = new DatabaseSync(path);
  db.exec(`
    PRAGMA journal_mode = WAL;

    CREATE TABLE IF NOT EXISTS snapshots (
      id        INTEGER PRIMARY KEY,
      taken_at  TEXT NOT NULL,
      data      TEXT NOT NULL            -- JSON: NHIs, scan results, errors
    );

    CREATE TABLE IF NOT EXISTS settings (
      key   TEXT PRIMARY KEY,
      value TEXT NOT NULL
    );

    -- One row per problem. fingerprint = check|nhi|detail, so the same
    -- problem keeps one row (and one alert) however often it is seen.
    CREATE TABLE IF NOT EXISTS findings (
      fingerprint  TEXT PRIMARY KEY,
      check_id     TEXT NOT NULL,
      nhi_id       TEXT NOT NULL,
      severity     TEXT NOT NULL,       -- low | medium | high | critical
      message      TEXT NOT NULL,
      fix          TEXT NOT NULL,
      evidence     TEXT NOT NULL,       -- JSON
      status       TEXT NOT NULL,       -- open | accepted | resolved
      accepted     TEXT,                -- JSON: the accepted risk from the inventory
      first_seen   TEXT NOT NULL,
      last_seen    TEXT NOT NULL,
      resolved_at  TEXT,
      alerted_at   TEXT
    );

    -- Machine sign-ins (CLIENT_LOGIN) and failed ones (CLIENT_LOGIN_ERROR).
    CREATE TABLE IF NOT EXISTS client_events (
      id         TEXT PRIMARY KEY,
      at         TEXT NOT NULL,
      type       TEXT NOT NULL,
      client_id  TEXT NOT NULL,
      ip         TEXT,
      error      TEXT,
      grant_type TEXT
    );
    CREATE INDEX IF NOT EXISTS client_events_client ON client_events (client_id, at);

    CREATE TABLE IF NOT EXISTS seen_ips (
      nhi_id      TEXT NOT NULL,
      ip          TEXT NOT NULL,
      first_seen  TEXT NOT NULL,
      last_seen   TEXT NOT NULL,
      count       INTEGER NOT NULL,
      learned     INTEGER NOT NULL,     -- 1 = seen during the learning window
      PRIMARY KEY (nhi_id, ip)
    );

    CREATE TABLE IF NOT EXISTS audit (
      seq        INTEGER PRIMARY KEY,
      at         TEXT NOT NULL,
      actor      TEXT NOT NULL,
      action     TEXT NOT NULL,
      data       TEXT NOT NULL,
      prev_hash  TEXT NOT NULL,
      hash       TEXT NOT NULL
    );
  `);
  return db;
}

export const getSetting = (db, key) => db.prepare('SELECT value FROM settings WHERE key = ?').get(key)?.value ?? null;
export const setSetting = (db, key, value) =>
  db.prepare('INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value').run(key, String(value));

export function tx(db, fn) {
  db.exec('BEGIN IMMEDIATE');
  try {
    const out = fn();
    db.exec('COMMIT');
    return out;
  } catch (err) {
    db.exec('ROLLBACK');
    throw err;
  }
}

export function latestSnapshot(db) {
  const row = db.prepare('SELECT id, taken_at, data FROM snapshots ORDER BY id DESC LIMIT 1').get();
  return row ? { id: row.id, takenAt: row.taken_at, ...JSON.parse(row.data) } : null;
}
