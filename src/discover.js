// One full run: ask every source for its machine identities, read the new
// sign-in events, scan the repos for secrets, run every check, update the
// findings and send alerts for new ones. Changes nothing anywhere.
import { audit } from './audit.js';
import { CHECKS, runChecks } from './checks/index.js';
import { getSetting, setSetting } from './db.js';
import { reconcile } from './findings.js';
import { readHr } from './hr.js';
import { sendAlerts } from './alert.js';
import { scanRepos } from './scan/repos.js';
import { connectorsFor } from './sources.js';
import { ingestEvents, pullEvents } from './watch.js';

export async function discover(db, cfg, send, { now = new Date(), actor = 'monitor', scan: wantScan = true, hrCsv, connectors, fetchImpl = fetch } = {}) {
  const scan = wantScan && cfg.scanRoots.length > 0;
  const at = now.toISOString();
  const nhis = [];
  const errors = [];
  const sources = new Set();
  let liveSecrets = new Map();
  const evidence = {};
  let events = 0;

  for (const c of connectors ?? connectorsFor(cfg, fetchImpl)) {
    try {
      const r = await c.discover();
      nhis.push(...r.nhis);
      if (r.secrets.size) liveSecrets = new Map([...liveSecrets, ...r.secrets]);
      if (Object.keys(r.evidence).length) evidence[c.source] = r.evidence;
      sources.add(c.source);
      if (c.clientEvents) events = ingestEvents(db, cfg, await pullEvents(db, c, now));
    } catch (err) {
      errors.push({ source: c.source, error: err.message });
    }
  }

  if (!getSetting(db, 'first_discovery')) setSetting(db, 'first_discovery', at);
  let scanResult = null;
  if (scan) {
    scanResult = scanRepos({ roots: cfg.scanRoots, inventory: cfg.inventory, liveSecrets });
    for (const e of scanResult.errors) errors.push({ source: `scan ${e.repo}`, error: e.error });
    sources.add('scan');
  }
  liveSecrets.clear();

  const snapshot = { takenAt: at, sources: [...sources], nhis, scan: scanResult, evidence, errors };
  const { lastInsertRowid } = db.prepare('INSERT INTO snapshots (taken_at, data) VALUES (?, ?)').run(at, JSON.stringify(snapshot));

  const ctx = {
    cfg, db, now, policy: cfg.policy, nhis, scan: scanResult,
    inventory: new Map(cfg.inventory.nhis.map((e) => [e.id, e])),
    hr: readHr(hrCsv ?? cfg.hrCsv),
    evidenceSince: cfg.evidenceSince || getSetting(db, 'first_discovery'),
  };
  const ran = CHECKS.filter((c) => (c.scan ? scan : true) && (c.events ? sources.has('keycloak') : true));
  const found = runChecks(ctx, ran);
  const { opened, resolved } = reconcile(db, ctx.inventory, found, {
    now, actor, scope: { checks: new Set(ran.map((c) => c.id)), sources },
  });
  const alerts = await sendAlerts(db, cfg, send, opened, { now, fetchImpl });
  audit(db, actor, 'discover.run', {
    snapshot: Number(lastInsertRowid), sources: [...sources], nhis: nhis.length, events, errors: errors.length,
    found: found.length, opened: opened.length, resolved: resolved.length,
  }, at);
  return { snapshotId: Number(lastInsertRowid), ...snapshot, events, found, opened, resolved, alerts };
}
