import assert from 'node:assert/strict';
import { test } from 'node:test';
import { verifyAudit } from '../src/audit.js';
import { discover } from '../src/discover.js';
import { writeReport } from '../src/report.js';
import { nhi, setup } from './helpers.js';

const inventory = {
  nhis: [
    { id: 'keycloak:jml-sync', owner: 'erin.walsh', permissions: ['realm-management:manage-users', 'realm-management:view-users'] },
    {
      id: 'keycloak:nhi-monitor', owner: 'jamal.wilson', permissions: ['realm-management:view-clients'],
      acceptedRisks: [{ check: 'dangerous-permission', reason: 'needed', approvedBy: 'jamal.wilson', until: '2027-06-30' }],
    },
  ],
};
const monitor = nhi({ id: 'keycloak:nhi-monitor', name: 'nhi-monitor', permissions: ['realm-management:view-clients'] });

test('a full run: findings open, accepted risks stay quiet, fixed things resolve, a failed source resolves nothing', async () => {
  const { cfg, db, send, mails } = setup({ inventory });
  const shadow = nhi({ id: 'keycloak:quick-test', name: 'quick-test', permissions: ['realm-management:realm-admin'] });
  const kc = (list) => ({ source: 'keycloak', discover: async () => ({ nhis: list, secrets: new Map(), evidence: {} }), clientEvents: async () => [] });

  const r1 = await discover(db, cfg, send, { now: new Date('2026-12-18T00:00:00Z'), scan: false, connectors: [kc([nhi(), monitor, shadow])] });
  const ids = r1.opened.map((f) => `${f.check}|${f.nhiId}|${f.status}`).sort();
  assert.deepEqual(ids, [
    'dangerous-permission|keycloak:nhi-monitor|accepted',
    'dangerous-permission|keycloak:quick-test|open',
    'unowned|keycloak:quick-test|open',
  ]);
  assert.equal(r1.alerts.alerted, 2); // the accepted one doesn't alert
  assert.equal(mails.length, 1); // quick-test has no owner: security inbox only

  // Keycloak fails: nothing resolves.
  const broken = { source: 'keycloak', discover: async () => { throw new Error('down'); } };
  const r2 = await discover(db, cfg, send, { now: new Date('2026-12-18T01:00:00Z'), scan: false, connectors: [broken] });
  assert.equal(r2.resolved.length, 0);
  assert.equal(r2.errors[0].source, 'keycloak');

  // quick-test deleted: its findings resolve.
  const r3 = await discover(db, cfg, send, { now: new Date('2026-12-18T02:00:00Z'), scan: false, connectors: [kc([nhi(), monitor])] });
  assert.equal(r3.resolved.length, 2);

  // The acceptance ends: the finding opens and alerts.
  const r4 = await discover(db, cfg, send, { now: new Date('2027-07-01T00:00:00Z'), scan: false, connectors: [kc([nhi({ credentials: [] }), { ...monitor, credentials: [] }])] });
  assert.ok(r4.opened.length === 0); // status changes from accepted to open on the existing row
  assert.equal(db.prepare("SELECT status FROM findings WHERE fingerprint = 'dangerous-permission|keycloak:nhi-monitor|'").get().status, 'open');

  const rep = writeReport(db, cfg, new Date('2027-07-01T00:00:00Z'));
  assert.ok(rep.chain.ok);
  assert.ok(verifyAudit(db).entries > 5);
});
