import assert from 'node:assert/strict';
import { test } from 'node:test';
import { runChecks, CHECKS } from '../src/checks/index.js';
import { parseHr } from '../src/hr.js';
import { HR_CSV, nhi, setup } from './helpers.js';

const NOW = new Date('2027-01-05T00:00:00Z');
function ctxFor(nhis, inventory, extra = {}) {
  const { cfg, db } = setup({ inventory: { nhis: inventory } });
  return {
    cfg, db, now: NOW, policy: cfg.policy, nhis, scan: null,
    inventory: new Map(inventory.map((e) => [e.id, e])),
    hr: parseHr(HR_CSV), evidenceSince: '2026-11-01T00:00:00Z', ...extra,
  };
}
const only = (id) => CHECKS.filter((c) => c.id === id);
const declared = { id: 'keycloak:jml-sync', owner: 'erin.walsh', permissions: ['realm-management:manage-users', 'realm-management:view-users'] };

test('an identity that matches its inventory entry has no findings', () => {
  const found = runChecks(ctxFor([nhi()], [declared]), CHECKS.filter((c) => !c.scan && !c.events));
  assert.deepEqual(found, []);
});

test('unowned: not in the inventory, severity follows privilege', () => {
  const [f] = runChecks(ctxFor([nhi({ id: 'keycloak:quick-test', name: 'quick-test' })], []), only('unowned'));
  assert.equal(f.severity, 'high'); // manage-users = admin tier
  const [g] = runChecks(ctxFor([nhi({ id: 'keycloak:t2', name: 't2', permissions: [] })], []), only('unowned'));
  assert.equal(g.severity, 'medium');
});

test('orphaned-owner: owner left, or not in HR', () => {
  const left = runChecks(ctxFor([nhi()], [{ ...declared, owner: 'zoe.campbell' }]), only('orphaned-owner'));
  assert.match(left[0].message, /has left/);
  const gone = runChecks(ctxFor([nhi()], [{ ...declared, owner: 'old.contractor' }]), only('orphaned-owner'));
  assert.match(gone[0].message, /not in HR/);
});

test('privilege-drift: an extra tier-0 role is critical; dangerous-permission flags it too', () => {
  const n = nhi({ permissions: [...declared.permissions, 'realm-management:realm-admin'] });
  const [drift] = runChecks(ctxFor([n], [declared]), only('privilege-drift'));
  assert.equal(drift.severity, 'critical');
  assert.deepEqual(drift.evidence.extra, ['realm-management:realm-admin']);
  const [d] = runChecks(ctxFor([n], [declared]), only('dangerous-permission'));
  assert.match(d.message, /full control/);
});

test('stale-secret uses the entry\'s own rotation period', () => {
  const n = nhi({ credentials: [{ type: 'secret', id: 's', createdAt: '2026-11-20T00:00:00Z', expiresAt: null }] });
  assert.equal(runChecks(ctxFor([n], [declared]), only('stale-secret')).length, 0); // 46 days < 90
  const [f] = runChecks(ctxFor([n], [{ ...declared, rotateEveryDays: 30 }]), only('stale-secret'));
  assert.equal(f.evidence.ageDays, 46);
  assert.equal(f.severity, 'high'); // admin tier
});

test('expiring and long-lived Entra secrets', () => {
  const n = nhi({ id: 'entra:app', name: 'app', source: 'entra', kind: 'app-registration', permissions: [], config: null,
    credentials: [
      { type: 'secret', id: 'a', createdAt: '2026-01-01T00:00:00Z', expiresAt: '2027-01-10T00:00:00Z' },
      { type: 'secret', id: 'b', createdAt: '2026-12-01T00:00:00Z', expiresAt: '2028-12-01T00:00:00Z' },
      { type: 'certificate', id: 'c', createdAt: '2025-01-01T00:00:00Z', expiresAt: '2026-12-01T00:00:00Z' },
    ] });
  const inv = [{ id: 'entra:app', owner: 'erin.walsh', permissions: [] }];
  const exp = runChecks(ctxFor([n], inv), only('expiring-secret'));
  assert.deepEqual(exp.map((f) => [f.key, f.severity]).sort(), [['a', 'medium'], ['c', 'low']]);
  const long = runChecks(ctxFor([n], inv), only('long-lived-secret'));
  assert.deepEqual(long.map((f) => f.key).sort(), ['a', 'b']); // 374 and 731 days > 180
});

test('dormant needs enough evidence', () => {
  const n = nhi({ lastUsed: '2026-11-20T00:00:00Z' });
  const [f] = runChecks(ctxFor([n], [declared]), only('dormant')); // 46 days
  assert.match(f.message, /last used 46 days ago/);
  // Events only on for 10 days: unknown, not dormant.
  assert.equal(runChecks(ctxFor([n], [declared], { evidenceSince: '2026-12-26T00:00:00Z' }), only('dormant')).length, 0);
  // Entra: no evidence at all.
  assert.equal(runChecks(ctxFor([nhi({ lastUsed: null, lastUsedKnown: false })], [declared]), only('dormant')).length, 0);
});

test('risky-client-config finds project 3\'s vulnerable settings', () => {
  const n = nhi({ id: 'keycloak:pv', name: 'pv', kind: 'public-client', permissions: [], credentials: [],
    config: { publicClient: true, standardFlow: true, implicitFlow: true, directAccessGrants: true, serviceAccounts: false, redirectUris: ['http://localhost:3000/*'], webOrigins: ['*'] } });
  const keys = runChecks(ctxFor([n], [{ id: 'keycloak:pv', owner: 'jamal.wilson' }]), only('risky-client-config')).map((f) => f.key).sort();
  assert.deepEqual(keys, ['cors-any', 'implicit-flow', 'password-grant', 'wildcard-redirect']);
  // Disabled (the lab default): no findings.
  assert.equal(runChecks(ctxFor([{ ...n, enabled: false }], []), only('risky-client-config')).length, 0);
});
