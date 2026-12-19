// Test fixtures: a tiny Northwind HR file, a config, an in-memory database
// and machine identities shaped like the connectors' output.
import { execFileSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { loadConfig } from '../src/config.js';
import { openDb } from '../src/db.js';

export const HR_CSV = `username,first,last,dept,title,manager,roles,status
erin.walsh,Erin,Walsh,ga,IT Administrator,carol.nguyen,it-admin,active
jamal.wilson,Jamal,Wilson,epd,Security Engineer,sofia.rossi,,active
zoe.campbell,Zoe,Campbell,epd,Data Engineer,sofia.rossi,,leaver
`;

export function setup({ inventory, env = {} } = {}) {
  const dir = mkdtempSync(join(tmpdir(), 'nhi-'));
  const hrCsv = join(dir, 'employees.csv');
  writeFileSync(hrCsv, HR_CSV);
  const base = loadConfig({}, { NETWORK_HOME: '203.0.113.7/32', ...env });
  const cfg = {
    ...base,
    hrCsv,
    dbPath: ':memory:',
    reportsDir: join(dir, 'reports'),
    scanRoots: [join(dir, 'repos')],
    inventory: inventory ?? { nhis: [] },
  };
  mkdirSync(cfg.scanRoots[0], { recursive: true });
  const db = openDb(':memory:');
  const mails = [];
  const send = async (m) => { mails.push(m); return {}; };
  return { dir, cfg, db, mails, send };
}

export function nhi(overrides = {}) {
  return {
    id: 'keycloak:jml-sync', source: 'keycloak', kind: 'service-account', name: 'jml-sync', ref: 'x',
    enabled: true, createdAt: null,
    credentials: [{ type: 'secret', id: 'client-secret', createdAt: '2026-12-01T00:00:00.000Z', expiresAt: null }],
    permissions: ['realm-management:manage-users', 'realm-management:view-users'],
    serviceAccount: 'service-account-jml-sync', owners: [],
    lastUsed: '2026-12-10T00:00:00.000Z', lastUsedHow: 'client credentials', lastUsedKnown: true,
    config: { publicClient: false, standardFlow: false, implicitFlow: false, directAccessGrants: false, serviceAccounts: true, redirectUris: [], webOrigins: [] },
    ...overrides,
  };
}

/** A connector that returns fixed identities (and optionally secrets and events). */
export function fakeConnector(source, nhis, { secrets = new Map(), events = [] } = {}) {
  return {
    source,
    async discover() { return { nhis, secrets, evidence: {} }; },
    ...(source === 'keycloak' ? { async clientEvents(since) { return events.filter((e) => e.time >= since); } } : {}),
  };
}

export function gitRepo(root, name, files, { ignore = '', commitAlso = {} } = {}) {
  const dir = join(root, name);
  mkdirSync(dir, { recursive: true });
  const g = (...a) => execFileSync('git', ['-c', 'user.name=t', '-c', 'user.email=t@t', '-c', 'commit.gpgsign=false', ...a], { cwd: dir, stdio: 'pipe' });
  g('init', '-q', '-b', 'main');
  if (ignore) writeFileSync(join(dir, '.gitignore'), ignore);
  for (const [f, c] of Object.entries(commitAlso)) { mkdirSync(join(dir, f, '..'), { recursive: true }); writeFileSync(join(dir, f), c); }
  writeFileSync(join(dir, 'README.md'), name);
  g('add', '-A');
  g('commit', '-qm', 'init');
  for (const f of Object.keys(commitAlso)) g('rm', '-q', f);
  if (Object.keys(commitAlso).length) g('commit', '-qm', 'remove');
  for (const [f, c] of Object.entries(files)) { mkdirSync(join(dir, f, '..'), { recursive: true }); writeFileSync(join(dir, f), c); }
  return dir;
}

// Built at run time so this file holds no credential-shaped string.
export const fakeSecret = (seed) => `${seed}${'Q7x'.repeat(8)}`.slice(0, 32);
