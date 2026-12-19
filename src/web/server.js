// The dashboard (port 3008, localhost only) and the continuous loop:
//   every WATCH_SECONDS     read new machine sign-ins, check addresses and
//                           failed sign-ins, alert at once
//   every DISCOVER_MINUTES  full discovery + repo scan + every check
// Read only: rotate and disable stay in the CLI, after a typed yes.
import { readFileSync } from 'node:fs';
import express from 'express';
import { verifyAudit } from '../audit.js';
import { loadConfig } from '../config.js';
import { keycloakConnector } from '../connectors/keycloak.js';
import { latestSnapshot, openDb } from '../db.js';
import { discover } from '../discover.js';
import { openFindings } from '../findings.js';
import { inventoryRows } from '../inventory-view.js';
import { mailer } from '../mail.js';
import { watchOnce } from '../watch.js';
import { activityPage, findingsPage, forbiddenPage, inventoryPage, nhiPage } from './pages.js';

const CSS = readFileSync(new URL('./style.css', import.meta.url), 'utf8');
const LOOPBACK = new Set(['127.0.0.1', '::1', '::ffff:127.0.0.1']);
// Through the tunnel, cloudflared connects from the Docker network and adds
// cf-connecting-ip: never treat that as local.
export const isLocal = (req) => LOOPBACK.has(req.socket.remoteAddress) && !req.headers['cf-connecting-ip'];

export function createApp({ cfg, db, now = () => new Date() }) {
  const app = express();
  app.disable('x-powered-by');
  app.use((req, res, next) => {
    res.set({
      'content-security-policy': "default-src 'none'; style-src 'self'; frame-ancestors 'none'; base-uri 'none'",
      'x-content-type-options': 'nosniff',
      'referrer-policy': 'no-referrer',
      'cache-control': 'no-store',
    });
    next();
  });
  app.get('/healthz', (_req, res) => res.json({ ok: true }));
  app.get('/style.css', (_req, res) => res.type('css').send(CSS));
  app.use((req, res, next) => (cfg.dashboardPublic || isLocal(req) ? next() : res.status(403).send(forbiddenPage())));

  app.get('/', (_req, res) => {
    const { snap, rows } = inventoryRows(db, cfg, now());
    const summary = db.prepare("SELECT severity, COUNT(*) AS n FROM findings WHERE status = 'open' GROUP BY severity ORDER BY CASE severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 ELSE 3 END").all();
    res.send(inventoryPage({ snap, rows, summary }));
  });
  app.get('/findings', (_req, res) => res.send(findingsPage({
    open: openFindings(db),
    accepted: db.prepare("SELECT * FROM findings WHERE status = 'accepted' ORDER BY nhi_id").all(),
    resolved: db.prepare("SELECT * FROM findings WHERE status = 'resolved' ORDER BY resolved_at DESC LIMIT 50").all(),
  })));
  app.get('/nhi/:id', (req, res) => {
    const id = req.params.id;
    const snap = latestSnapshot(db);
    res.send(nhiPage({
      nhi: snap?.nhis.find((n) => n.id === id),
      entry: cfg.inventory.nhis.find((e) => e.id === id),
      findings: db.prepare("SELECT * FROM findings WHERE nhi_id = ? ORDER BY status = 'resolved', last_seen DESC").all(id),
      ips: db.prepare('SELECT * FROM seen_ips WHERE nhi_id = ? ORDER BY last_seen DESC').all(id),
      events: id.startsWith('keycloak:') ? db.prepare('SELECT * FROM client_events WHERE client_id = ? ORDER BY at DESC LIMIT 20').all(id.slice(9)) : [],
    }));
  });
  app.get('/activity', (_req, res) => res.send(activityPage({
    audit: db.prepare('SELECT * FROM audit ORDER BY seq DESC LIMIT 200').all(),
    chain: verifyAudit(db),
  })));
  return app;
}

/** The two loops. Each run waits for the previous one to finish. */
export function startLoops({ cfg, db, send, log = console.log }) {
  const kc = cfg.keycloak.clientSecret ? keycloakConnector(cfg.keycloak, cfg.policy) : null;
  let busy = false;
  const guard = (name, fn) => async () => {
    if (busy) return;
    busy = true;
    try { await fn(); } catch (err) { log(`${name} failed: ${err.message}`); } finally { busy = false; }
  };
  const runDiscover = guard('discover', async () => {
    const r = await discover(db, cfg, send, { actor: 'schedule' });
    log(`discover: ${r.nhis.length} identities, ${r.opened.length} new findings, ${r.resolved.length} resolved, ${r.errors.length} errors`);
  });
  const runWatch = guard('watch', async () => {
    if (!kc) return;
    const r = await watchOnce(db, cfg, send, kc);
    if (r.events || r.opened.length) log(`watch: ${r.events} events, ${r.opened.length} new findings`);
  });
  runDiscover();
  const timers = [
    setInterval(runDiscover, cfg.discoverMinutes * 60_000),
    cfg.watchSeconds > 0 ? setInterval(runWatch, cfg.watchSeconds * 1000) : null,
  ].filter(Boolean);
  return () => timers.forEach(clearInterval);
}

if (import.meta.url === `file://${process.argv[1]}` || process.argv[1]?.endsWith('server.js')) {
  const cfg = loadConfig();
  const db = openDb(cfg.dbPath);
  const app = createApp({ cfg, db });
  app.listen(cfg.port, cfg.host, () => console.log(`NHI monitor on http://localhost:${cfg.port} (dashboard: localhost only)`));
  startLoops({ cfg, db, send: mailer(cfg) });
}
