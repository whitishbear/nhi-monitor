import assert from 'node:assert/strict';
import { test } from 'node:test';
import { ingestEvents, watchOnce } from '../src/watch.js';
import { setup } from './helpers.js';

const ev = (i, at, clientId, ip, type = 'CLIENT_LOGIN', error = null) =>
  ({ id: `e${i}`, at, time: Date.parse(at), type, clientId, ip, error, grantType: 'client_credentials' });

test('declared networks: an address outside them is critical for an admin-tier client and alerts once', async () => {
  const { cfg, db, send, mails } = setup({ inventory: { nhis: [{ id: 'keycloak:jml-sync', owner: 'erin.walsh', networks: ['home'], permissions: [] }] } });
  const events = [ev(1, '2026-12-18T10:00:00Z', 'jml-sync', '203.0.113.7'), ev(2, '2026-12-18T10:01:00Z', 'jml-sync', '198.51.100.23')];
  const kc = { clientEvents: async (since) => events.filter((e) => e.time >= since) };
  // The latest snapshot gives the watcher names and permissions.
  db.prepare('INSERT INTO snapshots (taken_at, data) VALUES (?, ?)').run('x', JSON.stringify({ nhis: [{ id: 'keycloak:jml-sync', name: 'jml-sync', permissions: ['realm-management:manage-users'] }] }));
  const r = await watchOnce(db, cfg, send, kc, { now: new Date('2026-12-18T10:02:00Z') });
  assert.equal(r.events, 2);
  assert.equal(r.opened.length, 1);
  assert.equal(r.opened[0].severity, 'critical');
  assert.equal(r.opened[0].evidence.ip, '198.51.100.23');
  assert.deepEqual(mails.map((m) => m.to).sort(), ['erin.walsh@gilbertobi.com', 'jamal.wilson@gilbertobi.com']);
  const again = await watchOnce(db, cfg, send, kc, { now: new Date('2026-12-18T10:03:00Z') });
  assert.equal(again.events, 0); // cursor + ids: no double counting
  assert.equal(again.opened.length, 0);
  assert.equal(mails.length, 2);
});

test('no networks declared: learn for learnDays, then alert on new addresses', () => {
  const { cfg, db } = setup({ inventory: { nhis: [{ id: 'keycloak:fb', owner: 'erin.walsh' }] } });
  ingestEvents(db, cfg, [ev(1, '2026-12-01T00:00:00Z', 'fb', '192.0.2.1'), ev(2, '2026-12-03T00:00:00Z', 'fb', '192.0.2.2'), ev(3, '2026-12-20T00:00:00Z', 'fb', '192.0.2.3')]);
  const rows = db.prepare('SELECT ip, learned FROM seen_ips ORDER BY ip').all().map((r) => [r.ip, r.learned]);
  assert.deepEqual(rows, [['192.0.2.1', 1], ['192.0.2.2', 1], ['192.0.2.3', 0]]);
});

test('failed-client-auth: five wrong secrets in ten minutes', async () => {
  const { cfg, db, send } = setup({ inventory: { nhis: [] } });
  const events = [1, 2, 3, 4, 5].map((i) => ev(i, `2026-12-18T10:0${i}:00Z`, 'finance-batch', '127.0.0.1', 'CLIENT_LOGIN_ERROR', 'invalid_client_credentials'));
  const kc = { clientEvents: async () => events };
  const r = await watchOnce(db, cfg, send, kc, { now: new Date('2026-12-18T10:06:00Z') });
  assert.equal(r.opened.length, 1);
  assert.match(r.opened[0].message, /5 failed sign-ins/);
  // Ten minutes later the burst is over: resolved.
  const later = await watchOnce(db, cfg, send, { clientEvents: async () => [] }, { now: new Date('2026-12-18T10:30:00Z') });
  assert.equal(later.resolved.length, 1);
});
