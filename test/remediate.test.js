import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { test } from 'node:test';
import { setClientEnabled } from '../src/remediate/disable.js';
import { rotate } from '../src/remediate/rotate.js';
import { fakeSecret, gitRepo, setup } from './helpers.js';

// A fake Keycloak token endpoint: accepts the current secret of an enabled client.
function fakeKeycloak(secret) {
  const state = { secret, enabled: true };
  const fetchImpl = async (_url, { body }) => {
    const ok = state.enabled && body.get('client_secret') === state.secret;
    return new Response(JSON.stringify(ok ? { access_token: 't', expires_in: 300 } : { error: 'unauthorized_client', error_description: 'Invalid client or Invalid client credentials' }), { status: ok ? 200 : 401 });
  };
  const rotator = {
    async find() { return { id: 'x', clientId: 'jml-sync', enabled: state.enabled, secret: state.secret, publicClient: false }; },
    async rotateSecret() { const old = state.secret; state.secret = fakeSecret('new'); return { old, fresh: state.secret }; },
    async setEnabled(_c, e) { state.enabled = e; },
  };
  return { state, fetchImpl, rotator };
}

test('rotate writes the new secret to declared locations only and proves the old one dead', async () => {
  const old = fakeSecret('old');
  const { cfg, db } = setup({ inventory: { nhis: [{ id: 'keycloak:jml-sync', owner: 'erin.walsh', secretLocations: ['jml-scim/.env:JML_CLIENT_SECRET', 'gone/.env:X'] }] } });
  const dir = gitRepo(cfg.scanRoots[0], 'jml-scim', { '.env': `# keep me\r\nJML_CLIENT_ID=jml-sync\r\nJML_CLIENT_SECRET=${old}\r\n` }, { ignore: '.env\n' });
  cfg.keycloak.issuer = 'http://kc/realms/northwind';
  const kc = fakeKeycloak(old);
  const r = await rotate(db, cfg, kc.rotator, 'jml-sync', { fetchImpl: kc.fetchImpl });
  assert.equal(r.newAccepted, true);
  assert.equal(r.oldRefused, true);
  assert.deepEqual(r.written.map((w) => w.result), ['updated', 'not found on this machine']);
  const text = readFileSync(join(dir, '.env'), 'utf8');
  assert.equal(text, `# keep me\r\nJML_CLIENT_ID=jml-sync\r\nJML_CLIENT_SECRET=${kc.state.secret}\r\n`);
  const log = db.prepare("SELECT data FROM audit WHERE action = 'remediate.rotate'").get().data;
  assert.ok(!log.includes(old) && !log.includes(kc.state.secret));
});

test('disable is verified with the client\'s own secret; enable undoes it', async () => {
  const { cfg, db } = setup();
  cfg.keycloak.issuer = 'http://kc/realms/northwind';
  const kc = fakeKeycloak(fakeSecret('s'));
  const off = await setClientEnabled(db, cfg, kc.rotator, 'jml-sync', false, { fetchImpl: kc.fetchImpl });
  assert.deepEqual([off.enabled, off.verified, off.probe.accepted], [false, true, false]);
  const on = await setClientEnabled(db, cfg, kc.rotator, 'jml-sync', true, { fetchImpl: kc.fetchImpl });
  assert.deepEqual([on.enabled, on.verified, on.probe.accepted], [true, true, true]);
});
