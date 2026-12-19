// Continuous part: every WATCH_SECONDS, read new machine sign-ins
// (CLIENT_LOGIN) and failed ones (CLIENT_LOGIN_ERROR) from Keycloak, record
// the address each identity used, and run the two event checks right away.
// A stolen secret used from a new address alerts within a minute.
import { audit } from './audit.js';
import { CHECKS, runChecks } from './checks/index.js';
import { getSetting, latestSnapshot, setSetting, tx } from './db.js';
import { reconcile } from './findings.js';
import { readHr } from './hr.js';
import { sendAlerts } from './alert.js';
import { DAY } from './checks/util.js';

export function ingestEvents(db, cfg, events) {
  const learnMs = cfg.policy.learnDays * DAY;
  let added = 0;
  tx(db, () => {
    for (const e of events) {
      const r = db.prepare('INSERT OR IGNORE INTO client_events (id, at, type, client_id, ip, error, grant_type) VALUES (?, ?, ?, ?, ?, ?, ?)')
        .run(e.id, e.at, e.type, e.clientId, e.ip, e.error, e.grantType);
      if (!r.changes) continue;
      added++;
      if (e.type !== 'CLIENT_LOGIN' || !e.ip) continue;
      const nhiId = `keycloak:${e.clientId}`;
      const startKey = `learn_start:${nhiId}`;
      let start = getSetting(db, startKey);
      if (!start) { start = e.at; setSetting(db, startKey, start); }
      const learned = Date.parse(e.at) - Date.parse(start) < learnMs ? 1 : 0;
      db.prepare(`INSERT INTO seen_ips (nhi_id, ip, first_seen, last_seen, count, learned) VALUES (?, ?, ?, ?, 1, ?)
        ON CONFLICT (nhi_id, ip) DO UPDATE SET last_seen = excluded.last_seen, count = count + 1`).run(nhiId, e.ip, e.at, e.at, learned);
    }
    const last = events.at(-1);
    if (last) setSetting(db, 'events_cursor', last.time);
  });
  return added;
}

/** New events since the cursor; the first run looks back one day. */
export async function pullEvents(db, keycloak, now = new Date()) {
  const cursor = Number(getSetting(db, 'events_cursor') ?? now.getTime() - DAY);
  return keycloak.clientEvents(cursor);
}

export function eventContext(db, cfg, now) {
  const snap = latestSnapshot(db);
  return {
    cfg, db, now, policy: cfg.policy,
    inventory: new Map(cfg.inventory.nhis.map((e) => [e.id, e])),
    hr: readHr(cfg.hrCsv),
    nhis: snap?.nhis ?? [],
  };
}

export async function watchOnce(db, cfg, send, keycloak, { now = new Date(), fetchImpl } = {}) {
  const events = await pullEvents(db, keycloak, now);
  const added = ingestEvents(db, cfg, events);
  const ctx = eventContext(db, cfg, now);
  const eventChecks = CHECKS.filter((c) => c.events);
  const found = runChecks(ctx, eventChecks);
  const { opened, resolved } = reconcile(db, ctx.inventory, found, {
    now, actor: 'watch', scope: { checks: new Set(eventChecks.map((c) => c.id)), sources: new Set(['keycloak']) },
  });
  const alerts = await sendAlerts(db, cfg, send, opened, { now, fetchImpl });
  if (opened.length || resolved.length) audit(db, 'watch', 'watch.run', { events: added, opened: opened.length, resolved: resolved.length }, now.toISOString());
  return { events: added, opened, resolved, alerts };
}
